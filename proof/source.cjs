// A single source commitment per invocation. Keep all limbs as integers.
const {readFileSync} = require("node:fs");
const {join} = require("node:path");
const {poseidon3, poseidon4, poseidon7, poseidon9, poseidon13, poseidon14} = require(join(process.argv[2], "poseidon-lite"));
const {fields, words} = JSON.parse(readFileSync(0));
const input = fields.map(BigInt);
if (words) {
    if (words.length !== 53) throw new Error("wrong close length");
    const padded = words.map(BigInt);
    padded[41] = padded[42] = 0n;
    padded.push(0n, 0n, 0n);
    const chunks = [0, 14, 28, 42].map(i => poseidon14(padded.slice(i, i+14)));
    input.splice(4, 0, ...chunks);
    console.log(poseidon13(input).toString());
} else {
    const hash = {3: poseidon3, 4: poseidon4, 7: poseidon7, 9: poseidon9, 13: poseidon13}[input.length];
    if (!hash) throw new Error("unsupported commitment length");
    console.log(hash(input).toString());
}
