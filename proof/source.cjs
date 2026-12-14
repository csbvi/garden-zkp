// Each invocation handles one source. BigInt keeps the original limb values.
const {readFileSync} = require("node:fs");
const {join} = require("node:path");
const {poseidon6, poseidon8, poseidon14} = require(join(process.argv[2], "poseidon-lite"));
const {words, input} = JSON.parse(readFileSync(0));
function chunk(index) {
    return poseidon14(Array.from({length: 14}, (_, j) => BigInt(words[14 * index + j] ?? 0)));
}

if (input.holders) {
    const holders = input.holders.map(BigInt);
    const [g1, g2] = input.grant.map(BigInt);
    const salt = BigInt(input.openingSalt);
    const total = BigInt(words[32]);
    const fee = total * 1500n / 10000n;
    const initial = poseidon6([1n, salt, chunk(0), chunk(1), ...holders]);
    const result = poseidon8([3n, salt, chunk(3), total-fee, fee, g1, g2, fee-g1-g2]);
    console.log(initial.toString(), result.toString());
} else {
    const slots = input.mask.reduce((v, bit, i) => v + (BigInt(bit) << BigInt(i)), 0n);
    const total = input.gross.reduce((v, x) => v + BigInt(x), 0n);
    console.log(poseidon6([2n, BigInt(input.entrySalt), chunk(2), slots, total, 1500n]).toString());
}
