// Throwaway Groth16 proving key for tests, in the layout of `snarkjs`. One
// process picks every secret, so it can evaluate the circuit's polynomials as
// plain numbers and needs one multiplication per point. That takes a fraction
// of the time and memory of a ceremony. Whoever runs this could forge proofs.
// Never use the key for anything real.
// Usage: node setup.cjs MODULES R1CS THREADS OUT
const { fork } = require("node:child_process");
const { join } = require("node:path");
const { randomBytes } = require("node:crypto");
const fs = require("node:fs");
const child = process.argv[3] === "child";
const load = require("node:module").createRequire(join(process.argv[2], "..", "package.json"));
const { buildBn128 } = load("ffjavascript");
const WINDOW = 12, WINDOWS = 22, PART = 32768;
const order = 21888242871839275222246405745257275088548364400416034343698204186575808495617n;
const mod = v => ((v % order) + order) % order;
function power(b, e) {
    let r = 1n;
    for (b = mod(b); e > 0n; e >>= 1n, b = b * b % order) if (e & 1n) r = r * b % order;
    return r;
}
const invert = v => power(v, order - 2n);

function table(G) {
    const rows = [];
    let base = G.g;
    for (let w = 0; w < WINDOWS; w++) {
        const row = [G.zero];
        for (let i = 1; i < 1 << WINDOW; i++) row.push(G.add(row[i-1], base));
        base = G.toAffine(G.add(row[row.length - 1], base));
        const flat = new Uint8Array(row.length * G.F.n8 * 3);
        row.forEach((p, i) => flat.set(p, i * G.F.n8 * 3));
        rows.push(flat);
    }
    return rows;
}

// The generator times each scalar.
async function multiply({ group, scalars }, curve, tables) {
    const G = curve[group], size = G.F.n8 * 2;
    tables[group] ??= await Promise.all(table(G).map(t => G.batchToAffine(t)));
    const points = new Uint8Array(scalars.length * G.F.n8 * 3);
    scalars.forEach((scalar, i) => {
        let sum = G.zero;
        for (let k = 0; scalar > 0n; k++, scalar >>= BigInt(WINDOW)) {
            const digit = Number(scalar & ((1n << BigInt(WINDOW)) - 1n));
            if (digit) sum = G.add(sum, tables[group][k].subarray(digit * size, (digit + 1) * size));
        }
        points.set(sum, i * G.F.n8 * 3);
    });
    return G.batchToAffine(points);
}

// shift * L_i(tau) for i = first + step*j, j < count, over a domain of 2^bits
// with the generator w.
function lagrange({ bits, w, tau, shift }, first, step, count) {
    const n = 1n << BigInt(bits);
    const scale = mod((power(tau, n) - 1n) * invert(n) % order * shift);
    const stride = power(w, BigInt(step)), roots = [], prefix = [1n], out = Array(count);
    for (let i = 0, root = power(w, BigInt(first)); i < count; i++, root = root * stride % order) {
        roots.push(root);
        prefix.push(prefix[i] * mod(tau - root) % order);
    }
    let inverse = invert(prefix[count]);
    for (let i = count - 1; i >= 0; i--) {
        out[i] = prefix[i] * inverse % order * roots[i] % order * scale % order;
        inverse = inverse * mod(tau - roots[i]) % order;
    }
    return out;
}

// The file is far larger than what is held of it at any time.
class Reader {
    constructor(path) {
        this.file = fs.openSync(path);
        this.buffer = Buffer.alloc(1 << 24);
        this.seek(0);
    }
    seek(at) { this.next = at; this.at = this.end = 0; }
    need(size) {
        if (this.end - this.at >= size) return;
        this.buffer.copyWithin(0, this.at, this.end);
        this.end -= this.at;
        this.at = 0;
        while (this.end < size) {
            const read = fs.readSync(this.file, this.buffer, this.end, this.buffer.length - this.end, this.next);
            if (!read) throw Error("the circuit file is cut short");
            this.end += read;
            this.next += read;
        }
    }
    u32() { this.need(4); return this.buffer.readUInt32LE((this.at += 4) - 4); }
    u64() { this.need(8); return this.buffer.readBigUInt64LE((this.at += 8) - 8); }
    field() { return this.u64() | this.u64() << 64n | this.u64() << 128n | this.u64() << 192n; }
}

class Writer {
    constructor(path) {
        this.file = fs.openSync(path, "w");
        this.buffer = Buffer.alloc(1 << 24);
        this.at = this.done = 0;
    }
    room(size) { if (this.at + size > this.buffer.length) this.flush(); }
    flush() {
        fs.writeSync(this.file, this.buffer, 0, this.at, this.done);
        this.done += this.at;
        this.at = 0;
    }
    u32(v) { this.room(4); this.at = this.buffer.writeUInt32LE(v, this.at); }
    u64(v) { this.room(8); this.at = this.buffer.writeBigUInt64LE(v, this.at); }
    field(v) { for (let i = 0; i < 4; i++, v >>= 64n) this.u64(v & 0xffffffffffffffffn); }
    bytes(b) { this.room(b.length); this.buffer.set(b, this.at); this.at += b.length; }
    // A section starts with its size, which is known once it is written.
    async section(id, write) {
        this.u32(id);
        this.flush();
        const start = this.done, size = Buffer.alloc(8);
        this.u64(0n);
        await write();
        this.flush();
        size.writeBigUInt64LE(BigInt(this.done - start - 8));
        fs.writeSync(this.file, size, 0, 8, start);
    }
}

function circuit(path) {
    const file = new Reader(path), places = {};
    if (file.u32() !== 0x73633172 || file.u32() !== 1) throw Error("no circuit file");
    for (let left = file.u32(), at = 12; left > 0; left--) {
        file.seek(at);
        const id = file.u32(), size = Number(file.u64());
        places[id] = at + 12;
        at += 12 + size;
    }
    file.seek(places[1]);
    if (file.u32() !== 32 || file.field() !== order) throw Error("another field");
    const wires = file.u32(), open = file.u32() + file.u32();
    file.u32(); // Private inputs
    file.u64(); // Labels
    const constraints = file.u32();
    file.seek(places[2]);
    return { file, wires, open, constraints };
}

if (child) {
    (async () => {
        const curve = await buildBn128(true);
        const tables = {};
        process.on("message", async job => process.send(await multiply(job, curve, tables)));
        process.send(null);
    })();
} else (async () => {
    const { file, wires, open, constraints } = circuit(process.argv[3]);
    const curve = await buildBn128(true);
    const random = () => 2n + BigInt("0x" + randomBytes(40).toString("hex")) % (order - 2n);
    const [tau, alpha, beta, delta] = [random(), random(), random(), random()];
    const overDelta = invert(delta);
    const bits = Math.max(1, Math.ceil(Math.log2(constraints + open + 1))), n = 2 ** bits;
    const domain = (b, shift) => ({ bits: b, w: BigInt(curve.Fr.toString(curve.Fr.w[b])), tau, shift });
    const workers = await Promise.all([...Array(Number(process.argv[4]))].map(() => new Promise(done => {
        const worker = fork(__filename, [process.argv[2], "child"], { serialization: "advanced" });
        worker.on("exit", code => { if (code) process.exit(1); });
        worker.once("message", () => done(worker));
    })));

    const out = new Writer(process.argv[5]);
    const point = (group, k) => {
        const G = curve[group], bytes = new Uint8Array(G.F.n8 * 2);
        G.toRprLEM(bytes, 0, G.timesScalar(G.g, k));
        out.bytes(bytes);
    };
    // Section of `count` points. `scalars(at, size)` gives a part of them.
    const points = (id, group, count, scalars) => out.section(id, async () => {
        for (let at = 0; at < count;) {
            const parts = workers.map(worker => {
                const size = Math.min(PART, count - at);
                if (size <= 0) return null;
                const part = new Promise(done => worker.once("message", done));
                worker.send({ group, scalars: scalars(at, size) });
                at += size;
                return part;
            });
            for (const part of await Promise.all(parts)) if (part) out.bytes(part);
        }
    });

    out.bytes(Buffer.from("zkey")); out.u32(1); out.u32(10);
    await out.section(1, () => out.u32(1));
    await out.section(2, () => {
        for (const prime of [BigInt(curve.q), order]) { out.u32(32); out.field(prime); }
        out.u32(wires); out.u32(open); out.u32(n);
        point("G1", alpha); point("G1", beta); point("G2", beta);
        point("G2", 1n); // gamma
        point("G1", delta); point("G2", delta);
    });

    // The three polynomials of each wire at tau, from one pass over the circuit.
    const [a, b, c] = [0, 1, 2].map(() => Array(wires).fill(0n));
    await out.section(4, () => {
        const R2 = power(2n, 512n), start = out.done + out.at;
        let entries = 0, basis = [];
        const entry = (matrix, row, wire, value) => {
            out.u32(matrix); out.u32(row); out.u32(wire); out.field(value * R2 % order);
            entries++;
        };
        const at = row => {
            if (row % PART === 0) basis = lagrange(domain(bits, 1n), row, 1, Math.min(PART, n - row));
            return basis[row % PART];
        };
        out.u32(0);
        for (let row = 0; row < constraints; row++) {
            const here = at(row);
            [a, b, c].forEach((sums, matrix) => {
                for (let left = file.u32(); left > 0; left--) {
                    const wire = file.u32(), value = file.field();
                    sums[wire] = (sums[wire] + value * here) % order;
                    if (matrix < 2) entry(matrix, row, wire, value);
                }
            });
        }
        for (let wire = 0; wire <= open; wire++) {
            a[wire] = (a[wire] + at(constraints + wire)) % order;
            entry(0, constraints + wire, wire, 1n);
        }
        out.flush();
        const count = Buffer.alloc(4);
        count.writeUInt32LE(entries);
        fs.writeSync(out.file, count, 0, 4, start);
    });

    const slice = sums => (at, size) => sums.slice(at, at + size);
    const mixed = (first, scale) => (at, size) => Array.from({ length: size }, (_, i) => {
        const wire = first + at + i;
        return (beta * a[wire] + alpha * b[wire] + c[wire]) % order * scale % order;
    });
    await points(3, "G1", open + 1, mixed(0, 1n));
    await points(5, "G1", wires, slice(a));
    await points(6, "G1", wires, slice(b));
    await points(7, "G2", wires, slice(b));
    await points(8, "G1", wires - open - 1, mixed(open + 1, overDelta));
    // The prover divides at the odd places of the doubled domain.
    const odd = domain(bits + 1, overDelta);
    await points(9, "G1", n, (at, size) => lagrange(odd, 2 * at + 1, 2, size));
    await out.section(10, () => { out.bytes(new Uint8Array(64)); out.u32(0); }); // No contributions
    fs.closeSync(out.file);
    process.exit(0);
})().catch(error => { console.error(error); process.exit(1); });
