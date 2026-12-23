// The relations a member proves alone, and the late award. As in the close test,
// a twist gets one step wrong and carries on, and must be refused.
const { rmSync } = require("node:fs");
const { compile, calculator } = require("./build.cjs");
const { FIELD, H, P, W, tag, tree, rootOf, pathOf, point, sign, encrypt, profile } = require("./crypto.cjs");
const { places, grantNote, keyLeaf, noteLeaf, accountsRoot, restOf, ledgerRoot, catalogRoot, snapshotRoot, scoreRoot,
    table, words64, list, zeros, mod, word } = require("./day.cjs");
const { dice, story } = require("./story.cjs");
const { award, sum, vested, NO_ROUND } = require("./rules.cjs");
const { small, full, mains, batchDepth, settings } = require("../sizes.cjs");

const DAY = 86400n;
const { field, below, chance, pick } = dice("members");
const secret = () => 1n + below((1n << 251n) - 1n);

const place = { chain: 393402133025997798000961n, vault: 1001n, asset: 1002n };
const DAY_AT = profile.rules_order.indexOf("clock.day");
const ctxOf = z => H("CTX", 1n, place.chain, place.vault, place.asset, H("RULES", ...settings(z, "daily")));

function twister(twist) {
    const seen = new Set();
    const note = name => {
        seen.add(name);
        return twist === name;
    };
    return { seen, lie: (name, wrong, right) => note(name) ? wrong : right,
        off: (name, x) => note(name) ? mod(x + 1n) : x };
}
const statement = (ctx, kind, ...words) => ({ ctx, kind, words, hash: H("STATEMENT", ctx, kind, ...words) });

// A note tree with some batches of unknown notes around the ones given.
function noteTree(z, notes) {
    const B = batchDepth(z), { T } = z;
    const batches = list(4, i => ({ exit: i === 2, places: list(i === 2 ? 3 : places(z), () => 0n) }));
    const at = notes.map(({ note, exit }) => {
        for (;;) {
            const leaf = exit ? 2 : pick([0, 1, 3]), spot = below(batches[leaf].places.length);
            if (batches[leaf].places[spot]) continue;
            batches[leaf].places[spot] = note;
            return [leaf, spot];
        }
    });
    const trees = batches.map(batch => tree(batch.places.map(x => x || 5n), B));
    batches.forEach((batch, i) => { batch.root = trees[i].at(-1)[0]; });
    const top = tree(batches.map(noteLeaf), T);
    return { root: top.at(-1)[0], where: at.map(([leaf, spot]) => ({ position: BigInt(leaf * 2**B + spot),
        inner: pathOf(trees[leaf], spot), outer: pathOf(top, leaf), exit: leaf === 2 ? 1 : 0 })) };
}

function collect(z, twist) {
    const ctx = ctxOf(z);
    const { lie, off, seen } = twister(twist);
    const nk = field(), owner = lie("someone else's ticket", field(), nk);
    const ticket = { amount: 1n + below(1n << 60n), destination: below(1n << 251n), sequence: BigInt(below(900)),
        slot: BigInt(below(places(z))), salt: field() };
    const make = (tag, t) => W(tag, ctx, W("SUBJECT", owner), t.amount, t.destination, t.sequence, t.slot, t.salt);
    const note = make("TICKET", ticket);
    const other = lie("a note that is not a ticket", W("BALANCE", ctx, W("SUBJECT", nk), ticket.amount, 0n, ticket.salt),
        note);
    const { root, where: [there] } = noteTree(z, [{ note: other }]);
    const amount = off("amount", ticket.amount), destination = off("destination", ticket.destination);
    const public_ = statement(ctx, 3, root, off("marker", W("MARK", nk, note)), amount, destination);
    return { seen, public_, input: { statement: public_.hash, context: ctx, root, secret: nk, amount, destination,
        sequence: ticket.sequence, place: ticket.slot, salt: ticket.salt, position: off("position", there.position),
        inner: there.inner, outer: there.outer } };
}

function keys(z, twist) {
    const ctx = ctxOf(z);
    const { lie, off, seen } = twister(twist);
    const enrol = twist ? twist.startsWith("enrol") : chance(50);
    const nk = field(), index = BigInt(below(z.M)), epoch = enrol ? 1n : 2n + BigInt(below(9));
    const own = { nk, recovery: field(), old: [secret(), secret()], next: [secret(), secret()] };
    const beneficiary = enrol ? off("enrol: beneficiary", W("SUBJECT", nk)) : W("SUBJECT", nk);
    const leafOf = (epoch, points, recovery) => H("KEY", index, beneficiary, epoch, ...points.flat(), recovery);
    const oldPoints = own.old.map(point), recovery = field();
    const old = enrol ? 0n : leafOf(epoch - 1n, oldPoints, W("RECOVERY", own.recovery));
    let points = own.next.map(point);
    if (enrol) {
        points = lie("enrol: identity as spending key", [[0n, 1n], points[1]], points);
        points = lie("enrol: viewing key off the subgroup",
            [points[0], [FIELD - points[1][0], FIELD - points[1][1]]], points);
        points = lie("enrol: key of someone else", [point(secret()), points[1]], points);
    }
    const guess = enrol ? 0n : lie("change: recovery secret", field(), own.recovery);
    if (!enrol) off("change: skipped epoch", 0n);
    const next = twist === "change: skipped epoch" ? epoch + 1n : epoch;
    const public_ = statement(ctx, 6, index, old, leafOf(next, points, recovery), beneficiary, next);
    if (twist === "enrol: identity as spending key") own.next[0] = 0n;
    return { seen, public_, input: { statement: public_.hash, context: ctx, index, oldLeaf: old, epoch: next,
        secrets: own.next, recovery, marker: enrol ? nk : 0n, beneficiary, oldKeys: oldPoints.flat(),
        oldRecovery: guess } };
}

function challenge(z, twist) {
    const ctx = ctxOf(z), places = 2 ** z.S;
    const { lie, off, seen } = twister(twist);
    const operators = list(3, secret), day = BigInt(below(900)), slot = below(places);
    const leaves = list(places, field), promised = field();
    leaves[slot] = lie("the slot holds the promised leaf", promised, leaves[slot]);
    const nodes = tree(leaves, z.S), inbox = nodes.at(-1)[0];
    const signed = W("PROMISE", ctx, day, lie("promise for another slot", BigInt((slot + 1) % places), BigInt(slot)),
        off("promise for another leaf", promised));
    const other = W("PROMISE", ctx, day + 1n, BigInt(slot), promised);
    const signatures = operators.map((key, i) => i ? sign(key, signed)
        : sign(lie("an operator did not sign", secret(), key), lie("promise for another day", other, signed)));
    const points = operators.map(point);
    const public_ = statement(ctx, 5, day, off("inbox", inbox), ...points.flat());
    return { seen, public_, input: { statement: public_.hash, context: ctx, day, inbox: public_.words[1], keys: points,
        slot, promised, locked: leaves[slot], siblings: pathOf(nodes, slot), signatures } };
}

function exit(z, twist, given) {
    const { M, N, E, T, D } = z, B = batchDepth(z), ctx = ctxOf(z), rules = settings(z, "daily");
    const { lie, off, seen } = twister(twist);
    const source = given ?? 1 + below(3);
    const nk = field(), subject = W("SUBJECT", nk), index = below(M), today = BigInt(1000 + below(5000));
    const clock = today * DAY + below(DAY), spend = secret();
    const key = { index, B: subject, epoch: 1n + BigInt(below(5)), spend: point(spend), view: point(secret()),
        recovery: field() };
    const keyTree = tree(list(M, i => i === index ? keyLeaf(key) : i % 3 ? 7n : 0n), D);

    const account = { active: true, B: source === 1 ? off("account of someone else", subject) : subject, key: field(), cash: below(1n << 40n),
        lp: list(N, () => chance(50) ? below(1n << 40n) : 0n), salt: field() };
    const accountTree = tree(list(M, i => i !== index ? 9n : W("ACCOUNT", index, account.B, account.key, account.cash,
        ...account.lp, account.salt)), D);
    const rest = field(), sequence = source === 1 ? BigInt(below(900)) : 0n;
    const ledger = source === 1 ? off("ledger root", H("LEDGER", accountTree.at(-1)[0], rest)) : 0n;

    const spare = twist === "marker in an unused place" ? E - 1 : E;
    const count = source === 2 ? twist ? Math.min(3, spare) : 1 + below(E) : 0;
    const rights = list(count, i => {
        const B = i || twist !== "note of someone else" ? subject : field();
        const isBalance = twist === "balance before its release" ? i === 1 : twist !== "a day too early" && chance(25);
        const settled = { B, salt: field(), settlement: BigInt(below(9)), balance: isBalance };
        if (isBalance) {
            return { ...settled, day: twist === "balance before its release" ? today + 5n : pick([0n, today]), paid: 0n,
                settlement: 0n, durations: zeros(N + 1), amounts: [1n + below(1n << 40n), ...zeros(N)] };
        }
        const young = twist === "a day too early"; // every day counts
        const grant = { ...settled, day: today - (young ? 9n : BigInt(below(900)) + 2n), paid: 0n,
            durations: list(N + 1, () => young ? 800n : 1n + below(800n)), amounts: list(N + 1, () => below(1n << 40n)) };
        grant.paid = !twist && chance(50) ? below(1n + vested(today - grant.day - 1n, grant.durations, grant.amounts)) : 0n;
        return grant;
    });
    if (source === 2) ["note of someone else", "balance before its release"].forEach(name => seen.add(name));
    const balanceNote = (amount, day, salt) => W("BALANCE", ctx, subject, amount, day, salt);
    const commit = right => right.balance ? W("BALANCE", ctx, right.B, right.amounts[0], right.day, right.salt)
        : grantNote(ctx, right);
    const notes = rights.map(right => ({ note: commit(right), exit: chance(20) }));
    if (source === 2) notes[0].note = lie("a ticket as a note", W("TICKET", ctx, subject, 1n, 2n, 3n, 4n, 5n), notes[0].note);
    const noted = noteTree(z, notes);

    // What can be taken now, and what stays.
    const held = account.cash + sum(account.lp);
    const early = source === 2 ? lie("a day too early", 1n, 0n) : 0n;
    const open = source === 1 ? [held] : rights.map(right => right.balance
        ? twist === "balance before its release" || right.day <= today ? right.amounts[0] : 0n
        : vested(today - right.day - 1n + early, right.durations, right.amounts) - right.paid);
    const all = sum(open);
    const most = ["a day too early", "balance before its release", "more than is available"].includes(twist);
    let amount = source === 3 ? 0n : chance(30) || most || all < 2n ? all : 1n + below(all);
    if (/^(remainder|rights)/.test(twist)) amount = all - 1n; // something must be left
    amount = off(source === 3 ? "amount on a request" : "more than is available", amount);
    const markers = zeros(E), left = zeros(E);
    if (source === 1) markers[0] = W("MARK-ACCOUNT", nk, sequence);
    else rights.forEach((right, i) => { markers[i] = W("MARK", nk, commit(right)); });
    markers[E-1] = lie("marker in an unused place", 77n, markers[E-1]);
    if (source !== 3) markers[0] = off("marker", markers[0]);
    let asked = amount;
    let order = open.map((_, i) => i);
    if (count > 1) order = lie("rights out of order", order.toReversed(), order);
    for (const i of order) {
        const taken = asked < open[i] ? asked : open[i];
        asked -= taken;
        const salt = off("remainder salt", W("SALT-REST", nk, markers[i])), right = rights[i];
        const remains = (right ? sum(right.amounts) - right.paid : held) - taken;
        const kept = off("remainder is larger", remains);
        if (!kept) continue;
        left[i] = right && !right.balance ? grantNote(ctx, { ...right, paid: sum(right.amounts) - kept, salt })
            : balanceNote(kept, right?.day ?? 0n, salt);
    }
    const remainder = lie("remainder is left out", 0n, left.some(Boolean) ? rootOf(left, B) : 0n);
    // The statement names what stays of each right, whatever the root says.
    let told = left.map((x, i) => off(source === 3 ? `request with a remainder ${i}` : `remainder ${i} changed`, x));
    if (source !== 3) {
        const some = left.findIndex(Boolean);
        told = lie("remainder left out of the statement", told.map((x, i) => i === some ? 0n : x), told);
        told = lie("remainders in another order", told.toReversed(), told);
    }
    const shown = source === 3 ? off("index of someone else", BigInt(index + 1)) : off("index is shown", 0n);
    const destination = below(1n << 251n), keyRoot = off("key root", keyTree.at(-1)[0]);
    const message = W("EXIT", ctx, source, sequence, clock, ...markers, amount, destination, remainder, shown);
    const by = lie("signed by someone else", secret(), spend);
    const public_ = statement(ctx, 4, source, ledger, sequence, source === 2 ? noted.root : 0n, keyRoot, clock, ...markers,
        amount, destination, remainder, ...told, shown);
    const pad = make => list(E, i => rights[i] ? make(rights[i], i) : make({ day: 0n, settlement: 0n, paid: 0n, salt: 0n,
        balance: false, durations: zeros(N + 1), amounts: zeros(N + 1) }));
    const spot = noted.where, none = { position: 0n, inner: zeros(B), outer: zeros(T), exit: 0 };
    const digest = rules.slice(0, DAY_AT).reduce(P, P(tag("RULES"), rules.length));
    return { seen, public_, input: { statement: public_.hash, ...place, earlier: digest,
        length: off("length of a day", DAY), settings: rules.slice(DAY_AT + 1), source, ledgerRoot: ledger, sequence,
        noteRoot: public_.words[3], keyRoot, clock, amount, destination, secret: nk, index, epoch: key.epoch,
        keys: [...key.spend, ...key.view], recovery: key.recovery, keySiblings: pathOf(keyTree, index),
        signature: sign(by, lie("signature over another destination", W("EXIT", ctx), message)), key: account.key,
        cash: account.cash, lp: account.lp, accountSalt: account.salt, accountSiblings: pathOf(accountTree, index), rest,
        used: list(E, i => i < count ? 1 : 0), balance: pad(right => right.balance ? 1 : 0), day: pad(right => right.day),
        settlement: pad(right => right.settlement), paid: pad(right => right.paid), salt: pad(right => right.salt),
        durations: pad(right => right.durations), amounts: pad(right => right.amounts),
        position: list(E, i => (spot[i] ?? none).position), exit: list(E, i => (spot[i] ?? none).exit),
        inner: list(E, i => (spot[i] ?? none).inner), outer: list(E, i => (spot[i] ?? none).outer) } };
}
// Late awards take their snapshots from the days of a story.
const pasts = new Map();
function late(z, kind, twist) {
    const { lie, off, seen } = twister(twist);
    const key = JSON.stringify(z);
    if (!pasts.has(key)) pasts.set(key, [...story(z, "late", z === small ? 25 : 2)]);
    const days = pasts.get(key), end = days.at(-1).result, context = days[0].vault.ctx;
    const ready = days.filter(item => item.result.snapshot.accounts.some(a => a.active));
    const unclosed = kind === 7 && (twist ? twist.startsWith("unclosed") : chance(30));
    const { catalog } = days.at(-1).day, last = end.ledger;
    const taken = unclosed ? { day: BigInt(days.at(-1).day.day + 1), accounts: last.accounts, catalog, pot: 0n, salt: 0n }
        : pick(ready).result.snapshot;
    const funding = unclosed ? below(1n << 34n) : 0n, correction = kind === 8 ? below(1n << 34n) : 0n;
    const decision = { day: BigInt(taken.day), basis: field(), salt: field(), points: list(z.M, i =>
        i === 0 || chance(70) ? 1n + below(1n << 31n) : 0n) };
    const number = BigInt(below(500));
    let pot = kind === 8 ? correction : unclosed ? funding + lie("unclosed: final carry", last.carry + (1n << 30n), last.carry) : taken.pot;
    pot = lie(unclosed ? "unclosed: pot" : "pot", pot + (1n << 30n), pot);
    const points = [...decision.points];
    points[0] = off(unclosed ? "unclosed: points" : "points", points[0]);
    const accounts = taken.accounts;
    const shares = award({ pot, points, active: accounts.map(a => a.active), lp: accounts.map(a => a.lp),
        owner: taken.catalog.map(entry => entry.owner), payback: taken.catalog.map(entry => BigInt(entry.payback)),
        duration: taken.catalog.map(entry => BigInt(entry.duration)) });
    if (!unclosed) shares.own[0] = off("own share", shares.own[0]);
    const attempt = field(), size = places(z), unused = list(size, field);
    const batch = unused.map(x => W("DUMMY", x));
    accounts.forEach((a, i) => {
        if (!a.active) return;
        const at = i * (1 + z.P) + 1;
        batch[at] = grantNote(context, { B: a.B, day: decision.day, settlement: number + 1n, paid: 0n,
            salt: W("SALT", last.accounts[i].key, attempt, at),
            durations: [...taken.catalog.map(entry => BigInt(entry.duration)), shares.days[i]],
            amounts: [...shares.shares[i], shares.own[i]] });
    });
    const values = 1 + 2*z.N + z.P*(z.N + 1), length = 3 * Math.ceil((Math.ceil(values / 3) + 2*(z.O + 1)) / 3);
    const records = last.accounts.map((a, i) => {
        const told = zeros(values);
        [...shares.shares[i], shares.own[i]].forEach((x, n) => { told[1 + 2*z.N + n] = x; });
        const plain = [...words64(told), ...zeros(length)].slice(0, length);
        const to = !unclosed && i === 0 ? lie("record for someone else", field(), a.key) : a.key;
        return a.active ? W("ENVELOPE", ...encrypt(plain, [to, attempt], word([number, 64], [kind, 8]))) : 0n;
    });
    const batchRoot = rootOf(batch), snapshot = unclosed ? 0n : snapshotRoot(context, taken);
    const public_ = { ctx: context, kind, words: [number, decision.day, scoreRoot(context, decision), snapshot, ledgerRoot(last),
        catalogRoot(taken.catalog), funding, correction, batchRoot, W("BULLETIN", attempt, restOf(last), 0n,
            rootOf(records), accountsRoot(last.accounts), batchRoot)] };
    public_.hash = H("STATEMENT", context, kind, ...public_.words);
    const shape = (accounts, name) => ({ [name("active")]: accounts.map(a => a.active ? 1 : 0),
        [name("beneficiary")]: accounts.map(a => a.B), [name("key")]: accounts.map(a => a.key),
        [name("cash")]: accounts.map(a => a.cash), [name("lp")]: accounts.map(a => a.lp),
        [name("salt")]: accounts.map(a => a.salt) });
    return { seen, public_, input: { statement: public_.hash, context, correcting: kind - 7, number,
        day: decision.day, scoreRoot: public_.words[2], snapshotRoot: snapshot, ledgerRoot: public_.words[4], funding,
        correction, catalog: table(taken.catalog), ...shape(accounts, name => name), pot: taken.pot,
        snapshotSalt: taken.salt, ...shape(last.accounts, name => `final${name[0].toUpperCase()}${name.slice(1)}`),
        carry: last.carry, residue: last.residue, restSalt: last.salt, basis: decision.basis, scoreSalt: decision.salt,
        points, attempt, unused } };
}

const relations = { keys: { days: 20, makers: [twist => keys(small, twist)] } };
for (const [size, z] of Object.entries({ small, full })) {
    relations[`collect_${size}`] = { days: 20, makers: [twist => collect(z, twist)] };
    relations[`challenge_${size}`] = { days: 10, makers: [twist => challenge(z, twist)] };
    relations[`exit_${size}`] = { days: 40, makers: [1, 2, 3].map(source => twist => exit(z, twist, source)) };
}
relations.award_small = { days: 40, makers: [7, 8].map(kind => twist => late(small, kind, twist)) };

async function run(name) {
    const circuit = compile(name, ...mains[name]);
    const machine = await calculator(circuit);
    const accepts = async input => await machine.witness(input) !== null;
    const { makers, days } = relations[name], names = new Map();
    for (let i = 0; i < days; i++) {
        const maker = makers[i % makers.length], good = maker();
        if (!await accepts(good.input)) throw new Error(`${name} ${i} is refused`);
        good.seen.forEach(twist => names.set(`${i % makers.length} ${twist}`, [maker, twist]));
    }
    for (const [maker, twist] of names.values()) {
        for (let i = 0; i < 2; i++) {
            if (await accepts(maker(twist).input)) throw new Error(`${name} accepted a wrong "${twist}"`);
        }
    }
    const { input, public_ } = makers[0]();
    for (let i = 0; i < public_.words.length; i++) {
        const words = [...public_.words];
        words[i] = BigInt(words[i]) + 1n;
        if (await accepts({ ...input, statement: H("STATEMENT", public_.ctx, public_.kind, ...words) })) {
            throw new Error(`${name} does not bind word ${i}`);
        }
    }
    console.log(`${name}: ${circuit.constraints} constraints, ${days} accepted, ${2 * names.size} `
        + `wrong ones refused, ${public_.words.length} changed words refused`);
    rmSync(circuit.work, { recursive: true });
}

module.exports = { collect, keys, challenge, exit, late };
if (require.main === module) {
    (async () => {
        for (const name of process.argv.length > 2 ? process.argv.slice(2) : Object.keys(relations)) await run(name);
    })().then(() => process.exit(0), error => {
        console.error(error);
        process.exit(1);
    });
}
