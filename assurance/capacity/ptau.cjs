// Throwaway phase-one file for benchmarks, in the layout `snarkjs groth16
// setup` reads. One process picks tau, alpha and beta and evaluates every
// Lagrange basis point directly, which is far faster than a ceremony. Whoever
// runs this could forge proofs. Never use the output for anything real.
// Usage: node ptau.cjs MODULES POWER THREADS OUT
const { fork } = require("node:child_process");
const { join } = require("node:path");
const { randomBytes } = require("node:crypto");
const fs = require("node:fs");
const child = process.argv[3] === "child";
const load = require("node:module").createRequire(join(process.argv[2], "..", "package.json"));
const { buildBn128, Scalar } = load("ffjavascript");
const WINDOW = 12, WINDOWS = 22;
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

// Points for shift * L_i(tau), for i = first + step*j over a domain of 2^bits.
async function work({ group, bits, first, step, count, tau, shift, w }, curve, tables) {
    const G = curve[group];
    tables[group] ??= await Promise.all(table(G).map(t => G.batchToAffine(t)));
    const size = G.F.n8 * 2;
    const n = 1n << BigInt(bits);
    const scale = mod((power(tau, n) - 1n) * invert(n) % order * shift);
    const stride = power(w, BigInt(step));
    const target = new Uint8Array(count * size);
    const CHUNK = 4096;
    let root = power(w, BigInt(first));
    for (let at = 0; at < count; at += CHUNK) {
        const m = Math.min(CHUNK, count - at);
        const roots = [], prefix = [1n];
        for (let i = 0; i < m; i++) {
            roots.push(root);
            prefix.push(prefix[i] * mod(tau - root) % order);
            root = root * stride % order;
        }
        let inverse = invert(prefix[m]);
        const points = new Uint8Array(m * G.F.n8 * 3);
        for (let i = m - 1; i >= 0; i--) {
            let scalar = prefix[i] * inverse % order * roots[i] % order * scale % order;
            inverse = inverse * mod(tau - roots[i]) % order;
            let sum = G.zero;
            for (let k = 0; scalar > 0n; k++, scalar >>= BigInt(WINDOW)) {
                const digit = Number(scalar & ((1n << BigInt(WINDOW)) - 1n));
                if (digit) sum = G.add(sum, tables[group][k].subarray(digit * size, (digit + 1) * size));
            }
            points.set(sum, i * G.F.n8 * 3);
        }
        target.set(await G.batchToAffine(points), at * size);
    }
    return target;
}

if (child) {
    (async () => {
        const curve = await buildBn128(true);
        const tables = {};
        process.on("message", async job => process.send(await work(job, curve, tables)));
        process.send(null);
    })();
} else (async () => {
    const bits = Number(process.argv[3]), threads = Number(process.argv[4]);
    const curve = await buildBn128(true);
    const random = () => 2n + BigInt("0x" + randomBytes(40).toString("hex")) % (order - 2n);
    const [tau, alpha, beta] = [random(), random(), random()];
    const omega = b => BigInt(curve.Fr.toString(curve.Fr.w[b]));
    const G1 = 64, G2 = 128, n = 2 ** bits;
    const file = fs.openSync(process.argv[5], "w");
    const u32 = v => { const b = Buffer.alloc(4); b.writeUInt32LE(v); return b; };
    const u64 = v => { const b = Buffer.alloc(8); b.writeBigUInt64LE(BigInt(v)); return b; };
    let pos = 0;
    const put = data => { fs.writeSync(file, data, 0, data.length, pos); pos += data.length; };
    const prime = new Uint8Array(32);
    Scalar.toRprLE(prime, 0, curve.q, 32);
    const point = (group, k) => {
        const G = curve[group], out = new Uint8Array(G.F.n8 * 2);
        G.toRprLEM(out, 0, G.timesScalar(G.g, k));
        return out;
    };
    const section = (id, data) => { put(u32(id)); put(u64(data.length)); put(data); };
    put(Buffer.from("ptau")); put(u32(1)); put(u32(10));
    section(1, Buffer.concat([u32(32), prime, u32(bits), u32(bits)]));
    section(2, point("G1", 1n));
    section(3, point("G2", 1n));
    section(4, point("G1", alpha));
    section(5, point("G1", beta));
    section(6, point("G2", beta));

    const workers = await Promise.all([...Array(threads)].map(() => new Promise(done => {
        const worker = fork(__filename, [process.argv[2], "child"], { serialization: "advanced" });
        worker.on("exit", code => { if (code) process.exit(1); });
        worker.once("message", () => done(worker));
    })));
    const basis = async (group, size, level, first, step, shift) => {
        const out = Buffer.alloc(n * size), jobs = [];
        const part = Math.min(65536, Math.ceil(n / threads / 4));
        for (let at = 0; at < n; at += part) jobs.push({ group, bits: level, first: first + at * step, step,
            count: Math.min(part, n - at), tau, shift, w: omega(level), at });
        await Promise.all(workers.map(async worker => {
            while (jobs.length) await new Promise(done => {
                const { at, ...job } = jobs.pop();
                worker.once("message", points => { out.set(points, at * size); done(); });
                worker.send(job);
            });
        }));
        return out;
    };
    // Unused smaller domains stay as holes in a sparse file.
    const lagrange = async (id, group, size, shift, extra) => {
        put(u32(id)); put(u64((2 * n - 1 + (extra ? 2 * n : 0)) * size));
        const start = pos;
        pos = start + (n - 1) * size;
        put(await basis(group, size, bits, 0, 1, shift));
        if (extra) {
            // Only odd entries of the doubled domain are read.
            const odd = await basis(group, size, bits + 1, 1, 2, shift);
            const CHUNK = 65536;
            for (let at = 0; at < n; at += CHUNK) {
                const m = Math.min(CHUNK, n - at), row = Buffer.alloc(m * 2 * size);
                for (let i = 0; i < m; i++) odd.copy(row, (2*i + 1) * size, (at + i) * size, (at + i + 1) * size);
                put(row);
            }
        }
    };
    await lagrange(12, "G1", G1, 1n, true);
    await lagrange(13, "G2", G2, 1n, false);
    await lagrange(14, "G1", G1, alpha, false);
    await lagrange(15, "G1", G1, beta, false);
    fs.closeSync(file);
    workers.forEach(worker => worker.kill());
    process.exit(0);
})().catch(error => { console.error(error); process.exit(1); });
