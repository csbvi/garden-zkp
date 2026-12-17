// One synthetic source operation per invocation. Never put source values in argv.
const { readFileSync } = require("node:fs");
const { join } = require("node:path");
const load = require("node:module").createRequire(join(process.argv[2], "..", "package.json"));
const { derivePublicKey, signMessage, verifySignature } = load("@zk-kit/eddsa-poseidon");
const { mulPointEscalar, subOrder } = load("@zk-kit/baby-jubjub");
const { poseidonEncrypt, poseidonDecrypt } = load("@zk-kit/poseidon-cipher");
const { poseidon10, poseidon14 } = load("poseidon-lite");
const input = JSON.parse(readFileSync(0));
function message() {
    const words = input.words.map(BigInt);
    if (words.length !== 53) throw Error();
    const next = words.splice(41, 2, 0n, 0n);
    words.push(0n, 0n, 0n);
    const chunks = [0, 14, 28, 42].map(i => poseidon14(words.slice(i, i + 14)));
    return poseidon10([16n, ...chunks, ...next, ...input.action.map(BigInt)]);
}
function run() {
    if (input.op === "public") return derivePublicKey(Buffer.from(input.seed, "hex"));
    if (input.op === "sign") {
        const { R8, S } = signMessage(Buffer.from(input.seed, "hex"), message());
        return [...R8, S];
    }
    if (input.op === "verify") {
        const signer = input.signer.map(BigInt);
        const [x, y, S] = input.signature.map(BigInt);
        const R8 = [x, y];
        if (!verifySignature(message(), { R8, S }, signer)) throw Error();
        const inverse = (7n * subOrder + 1n) / 8n;
        return [signer, R8].flatMap(p => {
            const q = mulPointEscalar(p, inverse);
            if (p[0] === 0n || mulPointEscalar(q, 8n).some((v, i) => v !== p[i])) throw Error();
            return q;
        });
    }
    const key = input.key.map(BigInt);
    const nonce = BigInt(input.nonce);
    const row = input.row.map(BigInt);
    if (input.op === "seal") return poseidonEncrypt(row, key, nonce);
    if (input.op === "open") return poseidonDecrypt(row, key, nonce, 3);
    throw Error();
}
console.log(JSON.stringify(run().map(String)));
