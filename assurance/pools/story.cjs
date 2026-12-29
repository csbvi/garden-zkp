// Writes everything that happens in the measurement: the calls, the inputs of the
// proofs and the totals to expect. All amounts and secrets are made up.
//     node story.cjs CONTEXT MEMO > STORY
// The points of the proofs, the awards' roots and the memo are missing. They need
// Starknet's own hash, so measure.py adds them. MEMO is the hash of the memo.
const { Pool, World, ALWAYS, cash, inner, leafOf, open, reach, right, stake } = require("../../circuits/test/pools.cjs");
const { dice } = require("../../circuits/test/story.cjs");

const { field, below } = dice("one member");
const world = new World(BigInt(process.argv[2])), steps = [];
const MAIN = 7, FILLED = 3, G = 10n ** 6n, WALLET = 0x5afen;
const pools = Array.from({ length: 32 }, (_, i) => new Pool(i + 1, i + 1 === MAIN ? 2 : i % 4, 0));
const main = pools[MAIN - 1];
const member = { secret: field(), lines: [{ zone: 2, from: 0n, until: ALWAYS }] };
const other = { secret: field(), lines: [{ zone: 1, from: 0n, until: ALWAYS }] };
const memo = BigInt(process.argv[3]);

const step = (name, calls, more = {}) => steps.push({ name, calls, ...more });
const totals = ({ node, epoch, zone, g, held, waiting, fees, lp, own, locked }) =>
    ({ node, epoch, totals: [zone, g, held, waiting, fees, lp, own, locked] });
// The contract leaves out the empty places at the end of a batch.
const proof = (circuit, words, input, used) => ({ circuit, words: words.slice(0, used), input,
    digest: open(words, 0n).digest });

function week(which) {
    const epoch = main.epoch + 1, rows = pools.map(p => [p.node, p === main ? 30n * G : G / 10n, p.zone]);
    world.zones([member, other]);
    step("issue", [{ f: "issue", epoch, rows, budget: rows.reduce((sum, r) => sum + r[1], 0n), zones: world.lines.root }],
        { epoch });
    for (const [name, group] of which) {
        step(name, group.map(p => ({ f: "roll", row: rows[p.node - 1], epoch, rows })));
        for (const p of group) {
            p.roll(rows[p.node - 1][1]);
            world.records.add(leafOf(p.record), p.record);
        }
        steps.at(-1).after = group.map(totals);
    }
}
function append(tree, name) {
    const line = tree ? world.records : world.notes, { words, used, input } = line.append();
    step(name, [{ f: "append", tree, root: input.after, words: words.slice(3, used) }],
        { proof: proof(tree ? "pool_records" : "pool_notes", words, input, used) });
}
const pay = (name, payments) => step(name, payments.map(({ node, amount, salt, secret }) => {
    const p = pools[(node ?? 1) - 1];
    if (node === undefined) world.notes.add(cash(secret, salt, amount));
    else world.notes.add(stake(secret, salt, p.order(amount), BigInt(p.epoch + 1), BigInt(node)));
    return { f: node === undefined ? "deposit" : "open", node, amount,
        inner: inner(node === undefined ? "CASH" : "STAKE", secret, salt) };
}));

const wallet = [60n * G, 40n * G].map(amount => ({ secret: member.secret, salt: field(), amount }));
step("open 32 nodes", pools.map(p => ({ f: "add", node: p.node, zone: p.zone })));
pay("deposit", [wallet[0]]);
pay("deposit again", [wallet[1]]);
append(0, "add 2 notes");
week([["roll one node", [main]], ["roll 31 nodes", pools.filter(p => p !== main)]]);
append(1, "add 32 records");

const sent = world.stake(member, wallet, main, 70n * G, memo, 0n);
step("stake from private cash", [{ f: "stake", node: MAIN, amount: 70n * G, root: sent.input.root, markers: sent.marks,
    notes: sent.made }], { proof: proof("pool_stake", sent.words, sent.input) });
main.order(70n * G);
for (const note of sent.made) world.notes.add(note);
pay("stake from a wallet", [{ node: MAIN, amount: 10n * G, salt: field(), secret: other.secret }]);
for (let left = 253; left > 0; left -= 64) {
    pay("fill the line", Array.from({ length: Math.min(64, left) }, () =>
        ({ node: FILLED, amount: 10n + below(90n), salt: field(), secret: other.secret })));
}
append(0, "add 256 notes");
week([["roll again", [main]], ["roll the rest again", pools.filter(p => p !== main)]]);
append(1, "add 32 records again");
week([["third week", [main]]]);
// The member's Zone changes at the end of the third week.
member.lines = [{ zone: 2, from: 0n, until: 3n }, { zone: 0, from: 3n, until: ALWAYS }];
week([["fourth week", [main]]]);
week([["fifth week", [main]]]);
append(1, "add 3 records");

function claim(name, note, part, destination, wrong = []) {
    const view = right(member, note, main), amount = view.free * part / 100n;
    const taken = world.claim(member, note, main, amount, destination, memo, 0n);
    const call = { f: "claim", node: MAIN, amount, roots: [taken.input.noteRoot, taken.input.savedRoot],
        marker: taken.mark, notes: taken.made, destination };
    step(name, [call], { free: view.free, refuse: wrong.map(([why, change, error]) => ({ why, error,
        call: { ...call, ...change(call) } })), again: "spent",
        proof: proof("pool_claim", taken.words, taken.input) });
    main.claim(amount);
    steps.at(-1).after = [totals(main)];
    for (const leaf of taken.made.slice(0, destination ? 1 : 2)) world.notes.add(leaf);
    return taken.rest;
}
const rest = claim("claim to a wallet", sent.note, 60n, WALLET, [
    ["one atom more", c => ({ amount: c.amount + 1n }), "statement"],
    ["another wallet", c => ({ destination: c.destination + 1n }), "statement"],
    ["another node", () => ({ node: FILLED }), "roll the node"],
    ["another marker", c => ({ marker: c.marker + 1n }), "statement"],
    ["another note", c => ({ notes: [c.notes[0] + 1n, c.notes[1]] }), "statement"],
    ["an unknown root", c => ({ roots: [c.roots[0] + 1n, c.roots[1]] }), "root"],
]);
append(0, "add 1 note");
week([["sixth week", [main]]]);
const second = claim("claim to private cash", rest, 100n, 0n);

// Two changes of Zone without a claim between them.
member.lines[1].until = 7n;
member.lines.push({ zone: 1, from: 7n, until: 8n }, { zone: 3, from: 8n, until: ALWAYS });
append(0, "add 2 more notes");
for (const name of ["seventh week", "eighth week", "ninth week"]) week([[name, [main]]]);
append(1, "add 4 records");
const end = reach(member, second, main), carried = world.claim(member, second, main, 0n, 0n, memo, 0n, end);
step("refresh", [{ f: "refresh", record: carried.record, at: world.records.line.indexOf(leafOf(carried.record)) + 1,
    roots: [carried.input.noteRoot, carried.input.savedRoot], marker: carried.mark, notes: carried.made }],
{ proof: proof("pool_claim", carried.words, carried.input), again: "spent" });
world.notes.add(carried.made[0]);
append(0, "add the refreshed note");
claim("last claim", carried.rest, 100n, WALLET);

console.log(JSON.stringify({ steps }, (_, x) => typeof x === "bigint" ? `0x${x.toString(16)}` : x));
