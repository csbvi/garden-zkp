// node close.cjs [PART OF]: PART from 0 of OF equal shares of the work.
//
// The close at the small size: random days must be accepted with the result of
// test/day.cjs, and a day that breaks one rule must have no witness.
const { createHash } = require("node:crypto");
const { rmSync } = require("node:fs");
const { compile, calculator } = require("./build.cjs");
const { H, W } = require("./crypto.cjs");
const { close, places, grantNote, MIN_ORDER, U64 } = require("./day.cjs");
const { story } = require("./story.cjs");
const { small, mains } = require("../sizes.cjs");

// These hold in every day a vault can produce, so only the other side is a lie.
const FIXED = ["enrolment activates", "forced exit is processed", "sender has a key", "recipient has a key"];

// Every way to break one rule about an order, made by hand so that none is left
// to chance: a kind of order that passes, and the change that breaks the rule. The
// day would go on differently if that rule alone were ignored. A change returns
// false when the day does not allow the case yet.
const B = Math.ceil(Math.log2(places(small)));
const set = change => order => { Object.assign(order, change); };
// Turns a withdrawal into a seed or an entry of a node with terms made for it.
const buy = (action, backed, entry = {}, rest = {}) => (order, slot, { catalog, terms, backed: has }) => {
    const node = catalog.findIndex((_, n) => has(n) === backed), member = Number(order.index) + 1;
    if (node < 0 || order.amount < MIN_ORDER) return false;
    Object.assign(catalog[node], { owner: member, seeder: member, round: 1, fee: 1000, phase: 1, ...entry });
    const recipient = action === 1n ? order.index : 0n;
    Object.assign(order, { action, node: BigInt(node), round: 1n, terms: terms(node), recipient, ...rest });
    if (action === 1n) slot.second = slot.signer;
};
// A seed whose node belongs to someone else, or that names someone else.
const seedWith = (find, owns, signs) => (order, slot, scene) => {
    const person = find(scene)[0];
    if (!person || buy(1n, false, owns ? { owner: person.index + 1 } : {})(order, slot, scene) === false) return false;
    order.recipient = BigInt(person.index);
    slot.second = person;
    slot.damageSecond = !signs;
};
const [SEED, REDEEM, TRANSFER, CLAIM, WITHDRAW] = [1n, 3, 4, 5, 6], ENTER = 2n;
const HAND = {
    // Orders that pass, and orders of nobody.
    "action 1": { action: WITHDRAW, change: buy(SEED, false) },
    "action 2": { action: WITHDRAW, change: buy(ENTER, true) },
    "action 3": { action: REDEEM },
    "action 4": { action: TRANSFER },
    "action 5": { action: CLAIM },
    "action 6": { action: WITHDRAW },
    "two orders": { action: WITHDRAW, twice: true, change: (order, _, { account }) => {
        if (account.cash < 2n) return false;
        order.amount = 1n;
    } },
    "sender past the last position": { action: WITHDRAW, change: set({ index: BigInt(small.M) }) },
    "sender that is no small number": { action: WITHDRAW, change: set({ index: 1n << 200n }) },

    "action is known: no": { action: WITHDRAW, change: set({ action: 7n }) },
    // Only a member who is active after the close reads the reason, so one who joins today.
    "sender is active: no": { action: WITHDRAW, change: (order, slot, { waiting: [person], vault, day }) => {
        if (!person) return false;
        Object.assign(order, { index: BigInt(person.index), epoch: person.epoch });
        slot.signer = person;
        day.refresh = day.refresh.map((_, i) => i ? null : vault.keys[person.index]);
    } },
    "epoch is current: no": { action: WITHDRAW, change: order => { order.epoch += 1n; } },
    "sender signed: no": { action: WITHDRAW, change: (_, slot) => { slot.damage = ([x, y, S]) => [x, y, S + 1n]; } },

    "day is today: no": { action: WITHDRAW, change: order => { order.day += 1n; } },
    "number is small: no": { action: WITHDRAW, change: set({ number: U64 }) },
    "number is higher: no": { action: WITHDRAW, change: set({ number: 0n }) },

    "amount is small: no": { action: WITHDRAW, change: set({ amount: U64 }) },
    "amount is enough: no": { action: WITHDRAW, change: buy(SEED, false, {}, { amount: MIN_ORDER - 1n }) },
    "fee is above zero: no": { action: WITHDRAW, change: buy(ENTER, true, { fee: 0 }) },
    "LP is above zero: no": { action: WITHDRAW, change: buy(ENTER, true, { fee: 10000 }) },
    "minimum is met: no": { action: WITHDRAW, change: buy(SEED, false, {}, { minimum: U64 - 1n }) },
    "no minimum: no": { action: WITHDRAW, change: set({ minimum: 1n }) },

    "node exists: no": { action: REDEEM, change: set({ node: BigInt(small.N), round: 0n, terms: 0n }) },
    "round matches: no": { action: REDEEM, change: order => { order.round += 1n; } },
    "terms match: no": { action: REDEEM, change: order => { order.terms += 1n; } },
    "no node: no": { action: WITHDRAW, change: set({ node: 1n }) },
    "no round: no": { action: WITHDRAW, change: set({ round: 1n }) },
    "no terms: no": { action: WITHDRAW, change: set({ terms: 1n }) },

    "seed, round is open: no": { action: WITHDRAW, change: buy(SEED, false, { phase: 2 }) },
    "seed, sender is the seeder: no": { action: WITHDRAW, change: buy(SEED, false, { seeder: 0 }) },
    "seed, node has no LP: no": { action: WITHDRAW, change: buy(SEED, true) },
    "seed, first today: no": { action: WITHDRAW, twice: true, change: buy(SEED, false) },
    "enter, round is open: no": { action: WITHDRAW, change: buy(ENTER, true, { phase: 2 }) },
    "enter, node has LP: no": { action: WITHDRAW, change: buy(ENTER, false) },

    "recipient is active: no": { action: WITHDRAW, change: seedWith(scene => scene.waiting, true, true) },
    "recipient signed: no": { action: WITHDRAW, change: seedWith(scene => scene.others, true, false) },
    "recipient signed: yes": { action: WITHDRAW, change: seedWith(scene => scene.others, true, true) },
    "seed, recipient owns the node: no": { action: WITHDRAW, change: seedWith(scene => scene.others, false, true) },
    "no recipient: no": { action: REDEEM, change: set({ recipient: 1n }) },

    "enough cash: no": { action: WITHDRAW, change: (order, _, { account }) => { order.amount = account.cash + 1n; } },
    "enough LP: no": { action: REDEEM, change: (order, _, { account }) => {
        order.amount = account.lp[order.node] + 1n;
    } },

    "claim, position in range: no": { action: CLAIM, change: (_, slot) => {
        slot.position += 1n << BigInt(B + small.T);
    } },
    "claim, note is there: no": { action: CLAIM, change: (order, slot, { vault }) => {
        slot.grant.salt += 1n;
        order.note = grantNote(vault.ctx, slot.grant);
    } },
    "claim, order names the note: no": { action: CLAIM, change: order => { order.note += 1n; } },
    // Someone who holds the note and secret of another member.
    "claim, note is the sender's: no": { action: WITHDRAW, change: (order, slot, scene) => {
        const { others, grants, available, owner, vault } = scene;
        const item = grants.find(({ grant, spent }) =>
            !spent && others.includes(owner(grant)) && available(grant) > 0n);
        if (!item) return false;
        Object.assign(slot, { grant: structuredClone(item.grant), position: item.position, nk: owner(item.grant).nk });
        Object.assign(order, { action: 5n, note: grantNote(vault.ctx, item.grant), amount: 1n, recipient: 0n });
    } },
    "claim, marker key is the owner's: no": { action: CLAIM, change: (_, slot) => { slot.nk += 1n; } },
    "claim, enough vested: no": { action: CLAIM, change: (order, slot, { available }) => {
        order.amount = available(slot.grant) + 1n;
    } },
    "no note: no": { action: WITHDRAW, change: set({ note: 1n }) },

    "claim, marker is unspent: no": { action: CLAIM, change: (order, slot, { vault }) => {
        vault.spent.add(W("MARK", slot.nk, order.note));
    } },
    "claim, marker is not repeated: no": { action: CLAIM, twice: true },
    "destination is short: no": { action: WITHDRAW, change: set({ recipient: 1n << 251n }) },
    "destination is not zero: no": { action: WITHDRAW, change: set({ recipient: 0n }) },
    "destination is not the vault: no": { action: WITHDRAW, change: (order, _, { vault }) => {
        order.recipient = vault.vault;
    } },
    "destination is not the asset: no": { action: WITHDRAW, change: (order, _, { vault }) => {
        order.recipient = vault.asset;
    } },

    "round has ended: yes": { action: REDEEM, change: (order, _, { account, catalog, terms }) => {
        if (account.lp[order.node] < 2n) return false;
        catalog[order.node].phase = 3;
        Object.assign(order, { amount: 1n, terms: terms(Number(order.node)) });
    } },
};
const TRIES = 3;
const [part, of] = process.argv.length > 2 ? process.argv.slice(2).map(Number) : [0, 1];

async function run() {
    const circuit = compile("close_small", ...mains.close_small);
    const machine = await calculator(circuit);
    const accepts = async input => await machine.witness(input) !== null;
    console.log(`${circuit.constraints} constraints`);

    // Every condition must be seen both ways, and every outcome of an order. The
    // cases made by hand see to that for the rules about orders, and the rest is
    // common on random days.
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
    const made = new Map(), cases = new Map(Object.entries(HAND));
    for (let s = 0; days.length - made.size < 200; s++) {
        for (const entry of story(small, `close ${s}`, 40, cases)) {
            await take(entry, entry.name ?? `story ${s}`);
            if (!entry.name) continue;
            made.set(entry.name, entry);
            if (entry.name.includes(": ") ? !entry.result.seen.has(entry.name)
                : /^(action|two)/.test(entry.name) && !entry.result.results.every(x => x.accepted || x.given.empty)) {
                throw new Error(`the day for "${entry.name}" does not show it`);
            }
        }
    }
    if (cases.size) throw new Error(`no day allowed ${[...cases.keys()].join(", ")}`);
    if (missing().length) throw new Error(`never seen, or only one way: ${missing().join(", ")}`);
    console.log(`${days.length} days made, ${made.size} of them by hand, this part accepted`, JSON.stringify(reasons));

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
        const own = made.get(name);
        for (const { vault, day, result } of own ? [own, ...days.filter(entry => entry !== own)] : days) {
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
    const busy = made.get("two orders");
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
