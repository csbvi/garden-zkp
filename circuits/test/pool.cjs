// The pool circuits against random histories. Every proof input is also broken
// in one place at a time, and the circuit must refuse it.
//     node circuits/test/pool.cjs WORK [SEED]
// WORK/NAME holds each circuit, as test/compile.cjs leaves it.
const { join } = require("node:path");
const { built, calculator } = require("./build.cjs");
const { dice } = require("./story.cjs");
const { pool: sizes } = require("../sizes.cjs");
const { ALWAYS, DAYS, Pool, World, cash, leafOf, open, reach, right } = require("./pools.cjs");

const [work, seed = "0"] = process.argv.slice(2);
const { field, below, chance, pick } = dice(`pools ${seed}`);
const G = 10n ** 6n, FINE = 1n << 320n;
const size = () => 10n ** BigInt(6 + Number(below(5))) * (1n + below(9n)) + below(G);
let proofs = 0, refused = 0, refreshed = 0;
const fail = text => { throw new Error(text); };

async function good(circuit, words, input, what) {
    const witness = await circuit.witness(input) ?? fail(`${what} was refused`);
    const { digest, value } = open(words, input.point);
    if (witness[1] !== digest || witness[2] !== value) fail(`${what} proves other words`);
    proofs++;
}
async function bad(circuit, input, what) {
    if (await circuit.witness(input)) fail(`${what} was accepted`);
    refused++;
}
const with_ = (input, change) => {
    const copy = structuredClone(input);
    change(copy);
    return copy;
};

// One member and one node over some epochs, next to an exact ledger.
async function history(circuits, epochs) {
    const world = new World(field()), pool = new Pool(1 + Number(below(1000)), Number(below(4)), Number(below(50)));
    const { stake, claim, notes, records } = circuits;
    const member = { secret: field(), lines: [{ zone: Number(below(4)), from: 0n, until: ALWAYS }] };
    const other = { secret: field(), lines: [{ zone: 0, from: 0n, until: ALWAYS }] };
    const add = async (tree, circuit) => {
        if (!tree.waiting.length) return;
        const point = field(), { input, words } = tree.append();
        await good(circuit, words, { point, ...input }, "a batch");
        if (chance(20)) {
            await bad(circuit, with_({ point, ...input }, x => { x.x[0][0] += 1n; }), "a batch with another leaf");
            await bad(circuit, with_({ point, ...input }, x => { x.after = field(); }), "a batch with another root");
            await bad(circuit, with_({ point, ...input }, x => { x.batch += 1n; }), "a batch at another place");
        }
    };
    const roll = () => {
        pool.roll(chance(80) ? size() : 0n, chance(10) ? Number(below(4)) : pool.zone);
        world.records.add(leafOf(pool.record), pool.record);
        if (!live) return;
        const zone = BigInt(DAYS[lineAt(BigInt(pool.epoch)).zone]);
        for (let i = 0n; i < sizes.STEP; i++) live.locked = live.locked * (zone - 2n) / zone;
        const worth = live.lp ? live.lp * pool.saved.g * FINE / pool.saved.lp : 0n;
        // The gain of this epoch is locked from its end. A stake begins at its net amount.
        live.locked += worth - live.worth;
        live.worth = worth;
    };
    const lineAt = epoch => member.lines.find(l => l.from < epoch && epoch <= l.until);
    let live = null;

    roll(); // the operator's own LP
    const wallet = [0, 1].map(() => ({ salt: field(), amount: size() }));
    for (const n of wallet) world.notes.add(cash(member.secret, n.salt, n.amount));
    world.notes.add(cash(other.secret, field(), size()));
    await add(world.notes, notes);
    const single = chance(50), from = single ? [wallet[0], { salt: field(), amount: 0n }] : wallet;
    const most = from[0].amount + from[1].amount, paid = chance(20) ? most : 5n + below(most - 5n);
    const sent = world.stake(member, from, pool, paid, field(), field());
    await good(stake, sent.words, sent.input, "a stake");
    if (chance(50)) {
        await bad(stake, with_(sent.input, x => { x.paid = most + 1n; }), "a stake above the cash");
        await bad(stake, with_(sent.input, x => { x.amount[0] += 1n; }), "cash of another amount");
        await bad(stake, with_(sent.input, x => { x.amount[1] += 1n; }), "a second note of another amount");
        await bad(stake, with_(sent.input, x => { x.secret = field(); }), "someone else's cash");
        await bad(stake, with_(sent.input, x => { x.root = field(); }), "cash under another root");
    }
    pool.order(paid);
    if (chance(50)) pool.order(size());
    for (const note of sent.made) world.notes.add(note);
    roll();
    const net = sent.note.net, bought = right(member, sent.note, pool);
    // Exact from here on: the net amount and its part of the shared fees are locked.
    const worth = bought.lp * pool.saved.g * FINE / pool.saved.lp;
    live = { lp: bought.lp, worth, locked: worth > net * FINE ? worth : net * FINE };
    let note = sent.note, claims = 0;
    for (let e = 0; e < epochs; e++) {
        if (chance(15) && member.lines.at(-1).from < BigInt(pool.epoch)) {
            member.lines.at(-1).until = BigInt(pool.epoch);
            member.lines.push({ zone: Number(below(4)), from: BigInt(pool.epoch), until: ALWAYS });
        }
        if (chance(30)) pool.order(size());
        roll();
        if (!chance(20) && e + 1 < epochs) continue;
        for (let end; (end = reach(member, note, pool)) < pool.epoch;) {
            world.zones([other, member]);
            await add(world.records, records);
            await add(world.notes, notes);
            const now = world.claim(member, note, pool, 0n, 0n, field(), field(), end);
            await good(claim, now.words, now.input, "a refresh");
            await bad(claim, with_(now.input, x => { x.amount = 1n << 63n; }), "a refresh that pays");
            world.notes.add(now.made[0]);
            note = now.rest;
            refreshed++;
        }
        const view = right(member, note, pool);
        const free = live.worth - live.locked;
        if (view.free * FINE > free) fail("a member is overpaid");
        if (free - view.free * FINE > 1000n * FINE) fail("a member is far below the exact right");
        if (!view.free) continue;
        world.zones([other, member]);
        await add(world.records, records);
        await add(world.notes, notes);
        const amount = chance(30) ? view.free : 1n + below(view.free);
        const args = [chance(50) ? 0n : 1n + below(1n << 250n), field(), field()];
        const taken = world.claim(member, note, pool, amount, ...args);
        await good(claim, taken.words, taken.input, "a claim");
        const lie = async (what, change) => bad(claim, with_(taken.input, change), what);
        await bad(claim, world.claim(member, note, pool, view.free + 1n, ...args).input, "one atom too much");
        const lies = [
            ["someone else's note", x => { x.secret = field(); }],
            ["more LP", x => { x[note.net === undefined ? "held" : "given"] += 1n; }],
            ["a note of another epoch", x => { x.epoch -= 1n; }],
            ["the other kind of note", x => { x.staked = 1n - x.staked; }],
            ["another Zone", x => { x.zone[1] = x.zone[1] % 4n + 1n; }],
            ["a Zone that lasts longer", x => { x.until[0] -= 1n; }],
            ["another note root", x => { x.noteRoot = field(); }],
            ["another list of Zones", x => { x.zoneRoot = field(); }],
            ["another node", x => { x.now[0] += 1n << 160n; }],
        ];
        if (note.net !== undefined) {
            lies.push(["a better price", x => { x.first[1] += 1n << 96n; }]);
            lies.push(["no shared fees", x => { x.first[4] += 1n; }]);
        }
        if (taken.input.changed) {
            lies.push(["a hidden change", x => {
                x.changed = 0n;
                x.middle = [...x.now, 0n];
                for (const key of ["zone", "from", "until", "zonePlace", "zoneSiblings"]) x[key][1] = x[key][0];
            }]);
            lies.push(["another record at the change", x => { x.middle[2] += 1n; }]);
        } else {
            lies.push(["an invented record", x => {
                x.changed = 1n;
                x.middle[2] += 1n;
            }]);
        }
        for (const [what, change] of lies) if (chance(40)) await lie(what, change);
        pool.claim(amount);
        // Everyone else claims at the price of the epoch, so it may only rise.
        if (pool.g * pool.saved.lp < pool.saved.g * pool.lp) fail("the price fell");
        for (const n of taken.made.slice(0, args[0] ? 1 : 2)) world.notes.add(n);
        live.lp = taken.rest.lp;
        live.worth -= amount * FINE;
        note = taken.rest;
        claims++;
    }
    return claims;
}

(async () => {
    const [stake, claim, notes, records] = await Promise.all(["stake", "claim", "notes", "records"]
        .map(name => calculator(built(`pool_${name}`, join(work, `pool_${name}`)))));
    let claims = 0, runs = 0;
    for (const end = Date.now() + 40000; !runs || Date.now() < end; runs++) {
        claims += await history({ stake, claim, notes, records }, 4 + Number(below(16)));
    }
    console.log(`${runs} histories with ${claims} claims and ${refreshed} refreshes: ${proofs} inputs accepted, ${refused} broken ones refused`);
})().catch(error => {
    console.error(error);
    process.exit(1);
});
