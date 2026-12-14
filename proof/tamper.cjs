// Pairing checks against a fixed proof, independent of the input generator.
const {join} = require("node:path");
const {readFileSync} = require("node:fs");
const {groth16} = require(join(process.argv[2], "snarkjs"));
const read = file => JSON.parse(readFileSync(file));
const vk = read("vk.json");
const proof = read("proof0.json");
const original = read("public0.json");

async function verify() {
    if (original.length !== 53 || !(await groth16.verify(vk, original, proof))) return false;
    const other = read(process.argv[3]);
    if (other.length !== 53 || await groth16.verify(vk, other, proof)) return false;
    for (let i=0; i<original.length; i++) {
        const altered = original.slice();
        altered[i] = String(BigInt(altered[i]) ^ 1n);
        if (await groth16.verify(vk, altered, proof)) return false;
    }
    return true;
}
verify().then(ok => process.exit(ok ? 0 : 1)).catch(() => process.exit(1));
