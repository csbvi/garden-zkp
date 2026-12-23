// node sample.cjs NAME OUT: writes the input of one valid and busy example.
const { writeFileSync } = require("node:fs");
const { small, full } = require("../sizes.cjs");
const { story } = require("./story.cjs");
const { collect, keys, challenge, exit, late } = require("./member.cjs");

// The day with the most accepted orders.
function busiest(z, days) {
    const accepted = ({ result }) => result.results.filter(order => order.accepted).length;
    return [...story(z, "sample", days)].reduce((a, b) => accepted(b) >= accepted(a) ? b : a).result.input;
}
const samples = { keys: () => keys(small).input };
for (const [size, z, days] of [["small", small, 20], ["full", full, 6]]) {
    samples[`close_${size}`] = () => busiest(z, days);
    samples[`collect_${size}`] = () => collect(z).input;
    samples[`exit_${size}`] = () => exit(z, undefined, 2).input;
    samples[`challenge_${size}`] = () => challenge(z).input;
    samples[`award_${size}`] = () => late(z, 7).input;
}
const [name, out] = process.argv.slice(2);
writeFileSync(out, JSON.stringify(samples[name](), (_, x) => typeof x === "bigint" ? String(x) : x));
process.exit(0);
