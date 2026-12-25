// The library against the published vectors, and against its own rules in
// test/rules.cjs on random and extreme values.
const { rmSync } = require("node:fs");
const { join } = require("node:path");
const { compile, calculator } = require("./build.cjs");
const crypto = require("./crypto.cjs");
const { FIELD, H, ORDER, rootOf, tree, pathOf } = crypto;
const { award, vested } = require("./rules.cjs");
const { encodings } = require(process.env.VECTORS || "../../protocol/v1/vectors.json");

let checks = 0;
function equal(got, want, name) {
    checks++;
    if (String(got) !== String(want)) throw new Error(`${name}: ${got}, expected ${want}`);
}

// The other tests build whole days from test/crypto.cjs, so it is checked too.
function reference() {
    const hashed = [...encodings.hashes.H, ...encodings.hashes.W, ...Object.values(encodings.records).flatMap(set =>
        Object.values(set).map(item => ({ ...item, fields: item.fields.map(field => field[1]) })))];
    for (const item of hashed) equal(crypto[item.format](item.tag, ...item.fields), item.hash, item.tag);
    for (const item of encodings.trees.cases) {
        const nodes = tree(item.leaves, item.depth);
        equal(nodes.at(-1)[0], item.root, "root");
        equal(pathOf(nodes, item.index), item.path, "path");
    }
    for (const item of encodings.cipher.cases) {
        equal(crypto.encrypt(item.plaintext.map(BigInt), item.key.map(BigInt), BigInt(item.nonce)),
            item.ciphertext, "cipher");
    }
    for (const item of encodings.packing.filter(item => item.word)) {
        equal(crypto.pack(...item.fields.map(field => [field[2], field[1]])), item.word, item.name);
    }
    for (const item of encodings.curve.signatures) {
        equal(crypto.verify(item.key.map(BigInt), BigInt(item.message), [...item.R, item.S].map(BigInt)),
            item.valid, item.name);
    }
}

async function load(name, main) {
    const circuit = compile(name, "lib.circom", `= ${main}`);
    const run = await calculator(circuit);
    // Outputs come first in a witness, in the order they are declared.
    return { circuit, outputs: async input => (await run.witness(input))?.slice(1) };
}

const U64 = (1n << 64n) - 1n;
let state = 0x9e3779b97f4a7c15n;
function random(below) {
    state = (state * 6364136223846793005n + 1442695040888963407n) & ((1n << 128n) - 1n);
    return (state >> 32n) % below;
}

async function main() {
    reference();
    const works = [];
    const records = await load("records", "Records(8)");
    works.push(records.circuit.work);
    const listed = encodings.packing.filter(item => item.name.startsWith("entry"));
    const entries = Array.from({ length: 8 }, () => Array(8).fill(0));
    for (const { fields: [[, , node], ...rest] } of listed) entries[node] = rest.map(field => field[2]);
    for (const [level, set] of Object.entries(encodings.records)) {
        const fields = name => set[name].fields.map(field => field[1]);
        const [accounts] = fields("ledger");
        const out = await records.outputs({ keyLeaf: fields("key leaf"), subject: fields("subject")[0],
            account: fields("account"), grant: fields("grant"), ticket: fields("ticket"),
            snapshot: fields("snapshot"), ledger: [accounts, ...fields("rest")], salt: fields("salt"),
            entry: entries });
        ["key leaf", "subject", "account", "grant", "ticket", "snapshot", "rest"].forEach((name, i) =>
            equal(out[i], set[name].hash, `${level} ${name}`));
        equal(out[7], H("LEDGER", accounts, set.rest.hash), `${level} ledger`);
        equal(out[8], set.salt.hash, `${level} salt`);
        for (const item of listed) equal(out[9 + Number(item.fields[0][2])], H("ENTRY", item.word), item.name);
    }

    const curve = await load("curve_test", "Curve(30)");
    works.push(curve.circuit.work);
    const { signatures, ...agreed } = encodings.curve;
    const long = encodings.cipher.cases.find(item => item.plaintext.length === 30);
    const pair = item => [...item.R, item.S];
    const bad = signatures[0];
    const hostile = [
        ["R off the curve", [5, 7, bad.S]], ["zeros", [0, 0, 0]], ["identity R", [0, 1, bad.S]],
        ["S + 1", [...bad.R, BigInt(bad.S) + 1n]], ["order", [...bad.R, ORDER]],
        ["largest values", [FIELD - 1n, FIELD - 1n, FIELD - 1n]], ["order two R", [0, FIELD - 1n, bad.S]],
    ].map(([name, signature]) => ({ ...bad, name, signature, valid: false }));
    for (const item of [...signatures.map(item => ({ ...item, signature: pair(item) })), ...hostile]) {
        const out = await curve.outputs({ signer: item.key, message: item.message, signature: item.signature,
            secret: agreed["ephemeral secret"], viewer: agreed.public, key: long.key, nonce: long.nonce,
            words: long.plaintext });
        equal(out[0], item.valid ? 1 : 0, `signature, ${item.name}`);
        agreed["ephemeral public"].forEach((x, i) => equal(out[1+i], x, "ephemeral public key"));
        agreed.shared.forEach((x, i) => equal(out[3+i], x, "shared point"));
        long.ciphertext.forEach((x, i) => equal(out[5+i], x, "cipher"));
    }

    const trees = await load("trees", "Trees()");
    works.push(trees.circuit.work);
    const leaves = Array.from({ length: 8 }, () => random(FIELD));
    for (let index = 0; index < 8; index++) {
        const nodes = tree(leaves, 3);
        const out = await trees.outputs({ leaves, index, siblings: pathOf(nodes, index) });
        for (const n of [1, 2, 3, 5, 8]) equal(out[n-1], rootOf(leaves.slice(0, n), 3), `tree of ${n}`);
        equal(out[8], nodes[3][0], "path");
    }

    const [M, N] = [4, 2];
    const rules = await load("rules", `Rules(${M}, ${N})`);
    works.push(rules.circuit.work);
    const hostileValues = [0n, 1n, U64, U64 + 1n, (1n << 253n), FIELD - 1n, FIELD - U64];
    for (let round = 0; round < 200; round++) {
        const extreme = round % 10 === 0;
        const share = () => random(4n) === 0n ? 0n : random(U64 / 8n);
        const input = {
            any: hostileValues[round % 9] ?? random(FIELD),
            small: round % 3 ? [random(U64), random(U64)] : [U64 - BigInt(round % 2), U64],
            pot: extreme ? U64 : random(1n << 40n),
            points: Array.from({ length: M }, () => extreme ? (1n << 32n) - 1n : random(4n) ? random(1n << 32n) : 0n),
            active: Array.from({ length: M }, () => random(4n) ? 1n : 0n),
            owner: round % 5 ? [random(4n) + 1n, 0n] : [2n, 3n],
            payback: [random(10001n), 10000n * random(2n)], duration: [125n + random(676n), 800n],
            elapsed: extreme ? (1n << 32n) - 1n : random(900n),
            durations: Array.from({ length: N + 1 }, () => 1n + random(800n)),
            amounts: Array.from({ length: N + 1 }, () => extreme ? U64 : random(U64)),
        };
        input.lp = input.active.map(on => Array.from({ length: N }, () => on ? share() : 0n));
        const want = award(input);
        const fits = input.any <= U64;
        const out = await rules.outputs(input);
        [fits ? 1 : 0, fits ? input.any : 0, input.small[0] <= input.small[1] ? 1 : 0, ...want.shares.flat(),
            ...want.own, ...want.days, want.carry, want.residue,
            vested(input.elapsed, input.durations, input.amounts),
        ].forEach((x, i) => equal(out[i], x, `rules ${round}, output ${i}`));
    }

    // The hint for a quotient is free, so only the right one may have a witness.
    const quotient = await load("quotient", "Quotient(14)");
    works.push(quotient.circuit.work);
    for (const [a, b] of [[7n * U64, 10000n], [9999n, 10000n], [10000n, 10000n], [0n, 1n], [U64, 1n], [0n, 16383n]]) {
        equal(await quotient.outputs({ a, b, q: a / b }) !== undefined, true, "quotient");
        for (const q of [a / b + 1n, a / b - 1n, a / b + 2n, 0n, U64 + 1n, FIELD - 1n]) {
            const right = q === a / b;
            equal(await quotient.outputs({ a, b, q: (q + FIELD) % FIELD }) !== undefined, right, "wrong quotient");
        }
    }
    for (const work of works) rmSync(work, { recursive: true });
    console.log(`${checks} library checks passed`);
}

main().then(() => process.exit(0), error => {
    console.error(error);
    process.exit(1);
});
