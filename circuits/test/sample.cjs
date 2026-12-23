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
const samples = { collect: () => collect().input, keys: () => keys().input, challenge: () => challenge().input,
    exit: () => exit(undefined, 2).input, close_small: () => busiest(small, 20), close_full: () => busiest(full, 6),
    award_small: () => late(small, 7).input, award_full: () => late(full, 7).input };
const [name, out] = process.argv.slice(2);
writeFileSync(out, JSON.stringify(samples[name](), (_, x) => typeof x === "bigint" ? String(x) : x));
process.exit(0);
