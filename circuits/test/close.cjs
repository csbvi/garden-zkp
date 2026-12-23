// node close.cjs [PART OF]: PART from 0 of OF equal shares of the work.
//
// The close at the small size: random days must be accepted with the result of
// test/day.cjs, and a day that breaks one rule must have no witness.
const { createHash } = require("node:crypto");
const { rmSync } = require("node:fs");
const { compile, calculator } = require("./build.cjs");
const { H } = require("./crypto.cjs");
const { close, places, MIN_ORDER } = require("./day.cjs");
const { story } = require("./story.cjs");
const { small, mains } = require("../sizes.cjs");

// These hold in every day a vault can produce, so only the other side is a lie.
const FIXED = ["enrolment activates", "forced exit is processed", "sender has a key", "recipient has a key"];

// Orders that break exactly one rule, made by hand so that none is left to
// chance. In each, the day would go on differently if that rule were ignored.
// A change returns false when the day does not allow the case yet.
const B = Math.ceil(Math.log2(places(small)));
const point = (order, slot, person) => {
    order.recipient = BigInt(person.index);
    slot.second = person;
};
// Turns a withdrawal into a seed or an entry, for the first node that fits.
const buy = (action, fits) => (order, slot, { people, catalog, terms, backed }) => {
    const n = catalog.findIndex((entry, n) => entry.owner && fits(entry, backed(n), order));
    if (n < 0 || order.amount < MIN_ORDER) return false;
    Object.assign(order, { action, node: BigInt(n), round: BigInt(catalog[n].round), terms: terms(n), recipient: 0n });
    if (action === 1n) point(order, slot, people[catalog[n].owner - 1]);
};
const seeds = (entry, order) => entry.seeder === Number(order.index) + 1;
const HAND = {
    // Only a member who is active after the close reads the reason, so one who joins today.
    "sender is active: no": { action: 6, change: (order, slot, { joining: [person] }) => {
        if (!person) return false;
        Object.assign(order, { index: BigInt(person.index), epoch: person.epoch });
        slot.signer = person;
    } },
    "amount is small: no": { action: 6, change: order => { order.amount = 1n << 64n; } },
    "node exists: no": { action: 3, change: order => {
        Object.assign(order, { node: BigInt(small.N), round: 0n, terms: 0n });
    } },
    "seed, sender is the seeder: no": { action: 6, change: buy(1n, (entry, backed, order) =>
        entry.phase === 1 && !backed && !seeds(entry, order)) },
    "seed, node has no LP: no": { action: 6, change: buy(1n, (entry, backed, order) =>
        entry.phase === 1 && backed && seeds(entry, order)) },
    "enter, round is open: no": { action: 6, change: buy(2n, (entry, backed) => entry.phase === 2 && backed) },
    "enter, node has LP: no": { action: 6, change: buy(2n, (entry, backed) => entry.phase === 1 && !backed) },
    "recipient is active: no": { action: 4, hold: true, change: (order, slot, { waiting: [person] }) => {
        if (!person) return false;
        point(order, slot, person);
    } },
    "recipient signed: no": { action: 4, change: (order, slot) => {
        if (order.recipient === order.index) return false;
        slot.damageSecond = true;
    } },
    "seed, recipient owns the node: no": { action: 1, change: (order, slot, { active }) => {
        const other = active.find(person => BigInt(person.index) !== order.recipient);
        if (!other) return false;
        point(order, slot, other);
    } },
    "claim, position in range: no": { action: 5, change: (order, slot) => { slot.position += 1n << BigInt(B + small.T); } },
};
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
    const take = async (entry, from) => {
        if (days.length % of === part && !await accepts(entry.result.input)) {
            throw new Error(`${from}, day ${entry.day.day} is refused`);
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
    };
    const made = new Map();
    for (const [name, hand] of Object.entries(HAND)) {
        let last;
        for (const entry of story(small, name, 90, hand)) last = entry;
        if (!hand.done) throw new Error(`no member could make the order for "${name}"`);
        await take(last, name);
        made.set(name, last);
    }
    for (let s = 0; days.length < 200 || missing().length; s++) {
        if (s === 40) throw new Error(`never seen, or only this way: ${missing().join(", ")}`);
        for (const entry of story(small, `close ${s}`, s % 3 ? 12 : 30)) await take(entry, `story ${s}`);
    }
    console.log(`${days.length} days made, this part accepted`, JSON.stringify(reasons));

    // Each condition the wrong way and each value wrong, on days where it matters.
    const idle = [];
    let refused = 0;
    // Every part makes the same days, so the same sorted list. Step i belongs to
    // part i % of and to no other.
    const steps = [...names].sort(), mine = steps.filter((_, i) => i % of === part);
    const list = createHash("sha256").update(steps.join("\n")).digest("hex").slice(0, 16);
    console.log(`part ${part} of ${of} tries ${mine.length} of ${steps.length} steps, list ${list}`);
    for (const name of mine) {
        let tries = 0;
        for (const { vault, day, result } of made.has(name) ? [made.get(name), ...days] : days) {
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
    console.log(`${refused} days that break one of ${mine.length} steps refused`);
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
