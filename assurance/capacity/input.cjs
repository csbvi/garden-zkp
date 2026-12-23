// Synthetic inputs for the cost model and the statement they must produce.
// The statement is computed here without the circuit, and the ciphertexts come
// from the published cipher package.
// Usage: node input.cjs MODULES M O N P K F T ENC E OWN PACK SEED > {"input","words"}
const { join } = require("node:path");
const { createHash } = require("node:crypto");
const load = require("node:module").createRequire(join(process.argv[2], "..", "package.json"));
const { derivePublicKey, signMessage } = load("@zk-kit/eddsa-poseidon");
const { mulPointEscalar, subOrder, Base8 } = load("@zk-kit/baby-jubjub");
const { poseidonEncrypt } = load("@zk-kit/poseidon-cipher");
const lite = load("poseidon-lite");

const [M, O, N, P, K, F, T, ENC, E, OWN, PACK, SEED] = process.argv.slice(3).map(Number);
const H = (...v) => lite["poseidon" + v.length](v.map(BigInt));
const hash = label => createHash("sha256").update(`${SEED}/${label}`);
const big = (label, bits) => BigInt("0x" + hash(label).digest("hex")) & ((1n << BigInt(bits)) - 1n);
const range = n => [...Array(n).keys()];
const sum = v => v.reduce((a, b) => a + b, 0n);
const log = n => Math.ceil(Math.log2(n));
const U = OWN ? N + 1 : N, J = OWN ? N + 1 : 2*N;
const wide = v => {
    if (v.length <= 16) return H(...v);
    let h = H(...v.slice(0, 16));
    for (let at = 16; at < v.length; at += 15) h = H(h, ...v.slice(at, at + 15));
    return h;
};
const places = M*(1+P) + 2*O + F;
const D = log(M), B = log(places);

const blank = [0n];
for (const l of range(40)) blank.push(H(blank[l], blank[l]));
class Tree {
    constructor(leaves, depth) {
        this.levels = [leaves];
        for (const l of range(depth)) this.levels.push(range(Math.ceil(this.levels[l].length / 2))
            .map(i => this.at(l, 2*i) === blank[l] && this.at(l, 2*i+1) === blank[l] ? blank[l+1]
                : H(this.at(l, 2*i), this.at(l, 2*i+1))));
        this.root = this.levels[depth][0];
    }
    at(l, i) { return this.levels[l][i] ?? blank[l]; }
    path(i) { return range(this.levels.length - 1).map(l => this.at(l, (i >> l) ^ 1)); }
}
const chain = words => {
    let state = 0n;
    for (let c = 0; c < words.length; c += 13) {
        const row = words.slice(c, c + 13);
        while (row.length < 13) row.push(0n);
        state = H(state, ...row);
    }
    return state;
};
const pack = v => range(Math.ceil(v.length / 3)).map(w => v.slice(3*w, 3*w + 3).reduce((a, x, j) => {
    if (x < 0n || x >> 64n) throw new Error("packed value is not 64-bit");
    return a + (x << BigInt(64*j));
}, 0n));
const share = (pool, units) => units.map(u => pool * u / sum(units));
const inverse = (7n * subOrder + 1n) / 8n;
const lift = p => mulPointEscalar(p, inverse);

const sequence = 300n, day = 20000n, context = big("context", 250), attempt = big("attempt", 250);
const digest = fields => {
    let h = null;
    for (let at = 0; at < fields.length;) {
        const room = h === null ? 16 : 15;
        const row = fields.slice(at, at + room);
        while (row.length < room) row.push(0n);
        h = h === null ? H(...row) : H(h, ...row);
        at += room;
    }
    return h;
};
const people = range(M).map(i => {
    const seed = hash(`sign${i}`).digest(), secret = big(`nk${i}`, 250);
    return { seed, secret, id: H(12, secret), epoch: BigInt(1 + i % 3), recovery: big(`recovery${i}`, 250),
        keys: [...derivePublicKey(seed), ...derivePublicKey(hash(`view${i}`).digest())] };
});
const keyTree = new Tree(people.map((p, i) => H(13, i, p.id, p.epoch, ...p.keys, p.recovery)), D);
const accountsOf = label => range(M).map(i => ({
    id: people[i].id, key: big(`${label}key${i}`, 250), cash: (1n << 40n) + big(`${label}cash${i}`, 36),
    lp: range(N).map(n => (1n << 36n) + big(`${label}lp${i}/${n}`, 34)), salt: big(`${label}salt${i}`, 250),
}));
const accountRoot = v => new Tree(v.map((a, i) => wide([18, i, a.id, a.key, a.cash, a.salt, ...a.lp])), D).root;
const grantOf = g => wide([19, context, g.id, g.day, g.settlement, g.paid, g.salt, ...g.durations, ...g.amounts]);
const saltOf = (key, position) => H(31, key, attempt, position);
const catalogOf = p => range(N).map(n => [(p + 3*n) % M, 5, n % M, 1500, 2000, 406 + p, 0, 1].map(BigInt));
const entryOf = (e, n) => H(34, n, ...e);
const catalogRoot = c => new Tree(c.map(entryOf), log(N)).root;
const snapshotOf = (d, accounts, terms, pot, salt) => H(32, context, d, accounts, terms, pot, salt);

const opening = accountsOf("now");
const catalog = range(1 + P).map(catalogOf);
const claims = range(O).map(s => ({ who: (s*7 + 1) % M, id: people[(s*7 + 1) % M].id, day: day - 100n, settlement: 0n, paid: 5n,
    salt: big(`claim${s}`, 250), durations: range(U).map(n => 400n + BigInt(n)),
    amounts: range(J).map(j => 400n + big(`claim${s}/${j}`, 30)) }));
const claimBatch = new Tree(claims.map(grantOf), B);
const batches = range(299).map(i => H(23, i === 298 ? claimBatch.root : big(`batch${i}`, 250)));
const noteTree = new Tree(batches, T);
const past = range(P).map(p => ({ number: BigInt(10 + p), day: day - 2n - BigInt(p), pot: big(`pot${p}`, 36), salt: big(`pastSalt${p}`, 250),
    scoreSalt: big(`score${p}`, 250), points: range(OWN ? M : N).map(n => 1n + big(`points${p}/${n}`, 20)), accounts: accountsOf(`past${p}`) }));

const input = {
    context, sequence, day, attempt, funding: 5000000000n, carry: 77n, residue: 9n,
    restSalt: [big("rest0", 250), big("rest1", 250)], snapshotSalt: big("snapshot", 250),
    total: 1n << 60n, beneficiary: people.map(p => p.id), key: opening.map(a => a.key), cash: opening.map(a => a.cash),
    lp: opening.map(a => a.lp), salt: opening.map(a => a.salt), catalog, keyRoot: keyTree.root, noteRoot: noteTree.root,
    pastNumber: past.map(c => c.number), pastDay: past.map(c => c.day), pastPot: past.map(c => c.pot), pastSalt: past.map(c => c.salt),
    scoreSalt: past.map(c => c.scoreSalt), points: past.map(c => c.points),
    pastBeneficiary: past.map(c => c.accounts.map(a => a.id)), pastKey: past.map(c => c.accounts.map(a => a.key)),
    pastCash: past.map(c => c.accounts.map(a => a.cash)), pastLp: past.map(c => c.accounts.map(a => a.lp)),
    pastAccountSalt: past.map(c => c.accounts.map(a => a.salt)),
};
const openingRoot = accountRoot(opening);
const now = opening.map(a => ({ ...a, lp: [...a.lp] }));
const own = range(M).map(() => Array(4*O + 4).fill(0n));
const slots = Object.fromEntries(("index kinds choice number amount minimum destination beneficiaries epochs keys recoveries keySiblings "
    + "consent preimages secret noteDay noteSettlement notePaid noteSalt noteDurations noteAmounts notePosition noteSiblings random")
    .split(" ").map(k => [k, []]));
const pools = range(N).map(() => 0n), leaves = [], markers = [], extra = [];
let tickets = 0n;
for (const s of range(O)) {
    const who = [(s*7 + 1) % M, (s*5 + 2) % M], kind = [2, 4, 3, 5, 6, 2, 4, 0][s % 8], node = s % N, c = claims[s];
    const [a, b] = who.map(i => now[i]), pair = who.map(i => people[i]), claim = kind === 5;
    const amount = kind === 0 ? 0n : claim ? 100n : 1000000n + big(`amount${s}`, 30);
    const destination = big(`destination${s}`, 250), random = range(4).map(i => big(`random${s}/${i}`, 250));
    const note = grantOf(c), terms = catalog[0][node], position = BigInt(s) + (298n << BigInt(B));
    const order = H(29, context, day, s + 1, kind, who[0], pair[0].epoch, node, terms[1], amount, 0,
        kind === 4 ? who[1] : kind === 6 ? destination : 0, claim ? note : 0, entryOf(terms, node));
    const signed = pair.map(p => {
        const { R8, S } = signMessage(p.seed, order);
        return { consent: [...R8, S], preimages: [...lift(p.keys.slice(0, 2)), ...lift(R8)] };
    });
    leaves.push(H(30, order, H(...signed.flatMap(x => x.consent)), H(note, position, pair[0].secret), random[1]));
    markers.push(claim ? H(24, pair[0].secret, note) : H(26, context, sequence, s, random[0]));
    const fee = kind === 2 ? amount * terms[3] / 10000n : 0n;
    pools[node] += fee;
    if (kind === 2) { a.cash -= amount; a.lp[node] += amount - fee; }
    if (kind === 3) { a.lp[node] -= amount; a.cash += amount; }
    if (kind === 4) { a.lp[node] -= amount; b.lp[node] += amount; }
    if (claim) a.cash += amount;
    if (kind === 6) { a.cash -= amount; tickets += amount; }
    const place = M*(1+P) + 2*s;
    extra.push(claim ? grantOf({ ...c, paid: c.paid + amount, salt: saltOf(a.key, place) }) : H(22, random[2]));
    extra.push(kind === 6 ? H(20, context, a.id, amount, destination, sequence, place + 1, saltOf(a.key, place + 1)) : H(22, random[3]));
    [BigInt(kind), 0n, amount, destination].forEach((v, w) => { own[who[0]][4*s + w] = v; });
    const row = { index: who, kinds: range(7).map(i => Number(i === kind)), choice: range(N).map(n => Number(n === node)),
        number: s + 1, amount, minimum: 0, destination, beneficiaries: pair.map(p => p.id), epochs: pair.map(p => p.epoch),
        keys: pair.map(p => p.keys), recoveries: pair.map(p => p.recovery), keySiblings: who.map(i => keyTree.path(i)),
        consent: signed.map(x => x.consent), preimages: signed.map(x => x.preimages), secret: pair[0].secret, noteDay: c.day,
        noteSettlement: c.settlement, notePaid: c.paid, noteSalt: c.salt, noteDurations: c.durations, noteAmounts: c.amounts,
        notePosition: position, noteSiblings: [...claimBatch.path(s), ...noteTree.path(298)], random };
    for (const [k, v] of Object.entries(row)) slots[k].push(v);
}
Object.assign(input, slots);

const forced = range(F).map(f => ({ used: Number(f < M), who: f < M ? f : 0, destination: f < M ? big(`leave${f}`, 250) : 0n, random: big(`leaveRandom${f}`, 250) }));
Object.assign(input, { forcedIndex: forced.map(f => f.who), forcedUsed: forced.map(f => f.used),
    forcedDestination: forced.map(f => f.destination), forcedRandom: forced.map(f => f.random) });
forced.forEach((f, i) => {
    const a = now[f.who], place = M*(1+P) + 2*O + i;
    if (!f.used) { extra.push(H(22, f.random)); return; }
    const amount = a.cash + sum(a.lp);
    a.cash = 0n;
    a.lp.fill(0n);
    tickets += amount;
    extra.push(H(20, context, a.id, amount, f.destination, sequence, place, saltOf(a.key, place)));
    [7n, 0n, amount, f.destination].forEach((v, w) => { own[f.who][4*O + w] = v; });
});

const fees = pools.map((v, n) => share(v, opening.map(a => a.lp[n])));
let dust = sum(pools) - sum(fees.flat()), nextCarry = 0n;
const rewards = past.map((c, p) => {
    const gross = c.points.map(x => c.pot * x / sum(c.points));
    nextCarry += c.pot - sum(gross);
    const ownerAmounts = OWN ? [[...gross]] : range(N).map(() => range(M).map(() => 0n));
    const days = range(M).map(() => 800n);
    const shares = range(N).map(n => {
        const [holder, , , , rate, duration] = catalog[1+p][n], g = gross[OWN ? Number(holder) : n];
        const payback = g * rate / 10000n, grants = share(payback, c.accounts.map(a => a.lp[n]));
        dust += payback - sum(grants);
        if (OWN) {
            ownerAmounts[0][holder] -= payback;
            days[holder] += duration - 800n;
        } else ownerAmounts[n][holder] = g - payback;
        return grants;
    });
    return { columns: [...shares, ...ownerAmounts], days };
});

const lanes = range(ENC === 0 ? M : E).map(e => ({ who: ENC === 0 ? e : (5*e + 1) % M, secret: 1n + big(`lane${e}`, 250) }));
for (const l of lanes) {
    const p = people[l.who], shared = mulPointEscalar(p.keys.slice(2), l.secret);
    l.point = mulPointEscalar(Base8, l.secret);
    now[l.who].key = H(15, ...shared);
}
Object.assign(input, { laneIndex: lanes.map(l => l.who), laneBeneficiary: lanes.map(l => people[l.who].id),
    laneViewer: lanes.map(l => people[l.who].keys.slice(2)), laneSecret: lanes.map(l => l.secret),
    laneSpender: lanes.map(l => people[l.who].keys.slice(0, 2)), laneEpoch: lanes.map(l => people[l.who].epoch),
    laneRecovery: lanes.map(l => people[l.who].recovery) });
const deposits = range(K).map(k => ({ who: (3*k) % M, amount: 1000000n + big(`deposit${k}`, 30), salt: big(`depositSalt${k}`, 250) }));
Object.assign(input, { depositAmount: deposits.map(d => d.amount), depositSalt: deposits.map(d => d.salt),
    depositBeneficiary: deposits.map(d => people[d.who].id) });
deposits.forEach(d => { now[d.who].cash += d.amount; });

const zeros = range(J - N).map(() => 0n), notes = [], rows = [];
now.forEach((a, i) => {
    a.salt = saltOf(a.key, places + i);
    const durations = r => [...catalog[r].map(e => e[5]), ...(OWN ? [r ? rewards[r-1].days[i] : 800n] : [])];
    const issue = (r, more) => notes.push(grantOf({ id: a.id, paid: 0n, salt: saltOf(a.key, i*(1+P) + r), durations: durations(r), ...more }));
    issue(0, { day, settlement: 0n, amounts: [...fees.map(f => f[i]), ...zeros] });
    rewards.forEach((r, p) => issue(p + 1, { day: past[p].day, settlement: past[p].number + 1n,
        amounts: r.columns.map(x => x[i]) }));
    const values = [a.cash, ...a.lp, ...fees.map(f => f[i]), ...rewards.flatMap(r => r.columns.map(x => x[i]))];
    const words = PACK ? [...pack(values), ...range(O + 1).flatMap(s => [...pack(own[i].slice(4*s, 4*s + 3)), own[i][4*s + 3]])]
        : [...values, ...own[i]];
    rows.push(chain(ENC === 9 ? [a.key, attempt, ...words]
        : [...(ENC === 0 ? lanes[i].point : [0n, 0n]), ...poseidonEncrypt(words, [a.key, attempt], sequence)]));
});
const rest = [H(17, input.carry, input.residue, input.restSalt[0]), H(17, nextCarry, input.residue + dust, input.restSalt[1])];
const paidIn = sum(deposits.map(d => d.amount));
const laneRoot = new Tree(lanes.map(l => H(...l.point)), log(lanes.length)).root;
const fields = [
    context, 1, sequence, day, H(16, openingRoot, rest[0]), input.total, catalogRoot(catalog[0]), keyTree.root,
    new Tree(leaves, log(O)).root, noteTree.root, input.funding, H(16, accountRoot(now), rest[1]),
    input.total + paidIn + input.funding - tickets, new Tree([...notes, ...extra], B).root,
    snapshotOf(day, openingRoot, catalogRoot(catalog[0]), input.funding + input.carry, input.snapshotSalt),
    H(38, attempt, rest[1], laneRoot, new Tree(rows, D).root), tickets, 0, 0, 0,
    ...deposits.flatMap(d => [d.amount, H(27, people[d.who].id, d.salt)]),
    ...(ENC === 0 ? [] : lanes.flatMap(l => [l.who + 1, people[l.who].id, ...people[l.who].keys.slice(2)])),
    ...forced.flatMap(f => [f.used * (f.who + 1), f.destination]),
    ...past.flatMap((c, p) => [c.number + 1n, c.day, 0, snapshotOf(c.day, accountRoot(c.accounts), catalogRoot(catalog[1+p]), c.pot, c.salt),
        wide([28, context, c.day, c.scoreSalt, ...c.points]), 0]),
    ...markers,
].map(BigInt);
const text = (_, v) => typeof v === "bigint" || typeof v === "number" ? String(v) : v;
process.stdout.write(JSON.stringify({ input, words: [digest(fields)] }, text));
