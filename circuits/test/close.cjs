// node close.cjs [PART OF]: PART from 0 of OF equal shares of the work.
//
// The close at the small size: random days must be accepted with the result of
// test/day.cjs, and a day that breaks one rule must have no witness.
const { rmSync } = require("node:fs");
const { compile, calculator } = require("./build.cjs");
const { H } = require("./crypto.cjs");
const { close } = require("./day.cjs");
const { story } = require("./story.cjs");
const { small, mains } = require("../sizes.cjs");

// These hold in every day a vault can produce, so only the other side is a lie.
const FIXED = ["enrolment activates", "forced exit is processed"];
const TRIES = 3;
const [part, of] = process.argv.length > 2 ? process.argv.slice(2).map(Number) : [0, 1];

async function run() {
    const circuit = compile("close_small", ...mains.close_small);
    const machine = await calculator(circuit);
    const accepts = async input => await machine.witness(input) !== null;
    console.log(`${circuit.constraints} constraints`);

    // Stories go on until there are enough days and every condition has been
    // seen both ways, and every outcome of an order.
    const days = [], reasons = {}, names = new Set();
    const outcomes = [...[...Array(6).keys()].map(i => `action ${i + 1}`),
        ...[...Array(9).keys()].map(i => `reason ${i + 1}`), "empty",
        // No proven key belongs to these, and the day must still have a witness.
        "sender past the last position", "sender that is no small number", "inactive sender"];
    const count = kind => { reasons[kind] = (reasons[kind] ?? 0) + 1; };
    const missing = () => [...outcomes.filter(kind => !reasons[kind]), ...[...names].filter(name => {
        const [, rule, side] = /^(.*): (yes|no)$/.exec(name) ?? [];
        return rule && !FIXED.includes(rule) && !names.has(`${rule}: ${side === "yes" ? "no" : "yes"}`);
    })];
    for (let s = 0; days.length < 200 || missing().length; s++) {
        if (s === 40) throw new Error(`never seen, or only this way: ${missing().join(", ")}`);
        for (const entry of story(small, `close ${s}`, s % 3 ? 12 : 30)) {
            if (days.length % of === part && !await accepts(entry.result.input)) {
                throw new Error(`story ${s}, day ${entry.day.day} is refused`);
            }
            days.push(entry);
            entry.result.seen.forEach(name => names.add(name));
            for (const { given, reason } of entry.result.results) {
                const { index } = given.order;
                count(given.empty ? "empty" : reason ? `reason ${reason}` : `action ${given.order.action}`);
                if (given.empty) continue;
                if (index >= 1n << 64n) count("sender that is no small number");
                else if (index >= BigInt(small.M)) count("sender past the last position");
                else if (!entry.vault.ledger.accounts[index].active) count("inactive sender");
            }
        }
    }
    console.log(`${days.length} days made, this part accepted`, JSON.stringify(reasons));

    // Each condition the wrong way and each value wrong, on days where it matters.
    const idle = [];
    let refused = 0;
    for (const [i, name] of [...names].sort().entries()) {
        if (i % of !== part) continue;
        let tries = 0;
        for (const { vault, day, result } of days) {
            if (tries === TRIES || !result.seen.has(name)) continue;
            let wrong;
            try {
                wrong = close(small, vault, day, name);
            } catch {
                continue; // the wrong step leaves nothing to compute
            }
            // The same statement is no lie, and may still be refused.
            const lie = wrong.input.statement !== result.input.statement;
            if (!lie && !name.startsWith("opening") && !/points$|snapshot|catalog/.test(name)) continue;
            const accepted = await accepts(wrong.input);
            if (accepted && lie) throw new Error(`accepted a day with a wrong "${name}"`);
            if (accepted) continue;
            tries++;
            refused++;
        }
        if (!tries) idle.push(name);
    }
    console.log(`${refused} days that break one of ${names.size} steps refused`);
    if (idle.length) throw new Error(`never tried: ${idle.join(", ")}`);

    // Every word the vault puts in the statement is bound.
    const busy = days.findLast(({ day, result }) => !day.missed && result.results.every(x => x.accepted));
    for (let i = 0; i < busy.result.statement.length; i++) {
        const words = [...busy.result.statement];
        words[i] += 1n;
        if (await accepts({ ...busy.result.input, statement: H("STATEMENT", ...words) })) throw new Error(`word ${i}`);
    }
    console.log(`${busy.result.statement.length} changed statement words refused`);
    rmSync(circuit.work, { recursive: true });
}

run().then(() => process.exit(0), error => {
    console.error(error);
    process.exit(1);
});
