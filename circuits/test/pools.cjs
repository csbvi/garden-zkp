// Node Pools in JavaScript, apart from the circuits and the contract: the public
// totals, the private notes and the inputs that prove what a member may do.
const { FIELD, P, W, pack, poseidon, tag, tree, pathOf } = require("./crypto.cjs");
const { pool: sizes } = require("../sizes.cjs");

const DAYS = [125n, 260n, 440n, 800n], PAYBACK = [1200n, 2700n, 4200n, 5600n];
const ONE = 1n << 96n, UNIT = 10n ** 12n, ALWAYS = 2n ** 32n - 1n;
const up = (a, b) => (a + b - 1n) / b;
const shift = x => up(x, ONE);
const min = (a, b) => a < b ? a : b;
const list = (n, f) => Array.from({ length: n }, (_, i) => f(i));

function kept(zone, days, round) {
    let part = ONE;
    for (let i = 0n; i < days; i++) part = (part * (DAYS[zone] - 2n) + (round ? DAYS[zone] - 1n : 0n)) / DAYS[zone];
    return part;
}
const STEP = BigInt(sizes.STEP);
const WEEK = DAYS.map((_, z) => kept(z, STEP, true));
const tables = DAYS.map((_, z) => [false, true].map(round => [1n, 32n].map(unit =>
    list(32, i => kept(z, STEP * unit * BigInt(i), round)))));
function keep(zone, epochs, round) {
    const [low, high] = tables[zone][Number(round)];
    const x = low[epochs % 32] * high[Math.floor(epochs / 32)];
    return round ? shift(x) : x / ONE;
}

// Hashes in format W under names that version 1 does not have.
function hash(name, ...x) {
    const fields = [tag(name), ...x];
    while (fields.length < 3) fields.push(0n);
    let digest = poseidon(fields.splice(0, 16));
    while (fields.length) {
        const next = [digest, ...fields.splice(0, 15)];
        while (next.length < 3) next.push(0n);
        digest = poseidon(next);
    }
    return digest;
}
const subject = secret => W("SUBJECT", secret);
const inner = (kind, secret, salt) => hash(kind, subject(secret), salt);
const cash = (secret, salt, amount) => P(inner("CASH", secret, salt), amount);
const entry = (net, epoch, node) => pack([net, 64], [epoch, 32], [node, 32]);
const stake = (secret, salt, net, epoch, node) => P(inner("STAKE", secret, salt), entry(net, epoch, node));
const position = (secret, salt, node, n) => hash("POSITION", subject(secret), salt, pack([n.epoch, 32], [node, 32]),
    pack([n.lp, 96], [n.locked, 64]), ...n.runs);
const leafOf = record => hash("SAVED", ...record);
const lineOf = ({ secret, zone, from, until }) => hash("ZONE", subject(secret), BigInt(zone + 1), from, until);
const marker = (secret, note) => W("MARK", secret, note);
const next = (secret, mark) => W("SALT-REST", secret, mark);

// The digest a member sends, and the one public input for a point the contract chose.
function open(words, point) {
    let value = 0n;
    for (const word of [...words].reverse()) value = (value + word) * point % FIELD;
    const digest = hash("WORDS", ...words);
    return { digest, statement: P(P(digest, point), value) };
}

class Pool {
    constructor(node, zone, epoch) {
        Object.assign(this, { node, zone, epoch, g: 0n, lp: 0n, held: 0n, waiting: 0n, fees: 0n, own: 0n, locked: 0n,
            run: [0n, 0n, 0n, 0n], records: [] });
        this.save(1n, UNIT, 0n);
    }
    save(price, units, last) {
        const { g, epoch, node, lp, run } = this;
        this.record = [pack([g, 64], [price, 64], [epoch, 32], [node, 32]), pack([lp, 96], [units, 96]),
            pack([run[0], 112], [run[1], 112]), pack([run[2], 112], [run[3], 112]), last];
        this.saved = { g, lp };
        this.records.push(this.record);
    }
    // Value for every LP. All of it is locked, for the operator too.
    rise(amount) {
        if (!amount) return 0n;
        const each = up(amount * ONE, this.lp);
        this.g += amount;
        this.run = this.run.map(x => x + each);
        this.locked += shift(this.own * each);
        return each;
    }
    order(amount) {
        const fee = amount / 5n;
        this.waiting += amount - fee;
        this.fees += fee;
        return amount - fee;
    }
    roll(award, zone = this.zone) {
        this.zone = zone;
        this.epoch++;
        this.run = this.run.map((x, z) => shift(x * WEEK[z]));
        this.locked = shift(this.locked * WEEK[zone]);
        const pay = this.lp ? award * PAYBACK[zone] / 10000n : 0n;
        this.rise(pay);
        const released = min(this.held, award - pay), credit = award - pay + released;
        const [price, units] = this.lp ? [this.g, this.lp] : [1n, UNIT];
        const minted = credit * units / price;
        this.held -= released;
        this.g += credit;
        this.lp += minted;
        this.own += minted;
        this.locked += credit;
        // Everyone who staked in this epoch enters at one price.
        const [at, of] = this.lp ? [this.g, this.lp] : [1n, UNIT];
        this.lp += this.waiting * of / at;
        this.g += this.waiting;
        const half = this.fees / 2n;
        this.held += half;
        const last = this.rise(this.fees - half);
        this.waiting = this.fees = 0n;
        this.save(at, of, last);
    }
    burned(amount) { return up(amount * this.saved.lp, this.saved.g); }
    claim(amount) {
        this.lp -= this.burned(amount);
        this.g -= amount;
    }
}

// Trees of the depth of the circuits. A batch starts at the next whole subtree.
class Leaves {
    constructor(bits) { Object.assign(this, { size: 2 ** bits, bits, leaves: [], waiting: [], line: [] }); }
    add(leaf, record = [leaf]) {
        this.waiting.push({ leaf, record });
        this.line.push(leaf);
    }
    get nodes() { return this.cache ??= tree(this.leaves, sizes.D); }
    get root() { return this.nodes.at(-1)[0] ?? 0n; }
    has(leaf) { return this.leaves.includes(leaf); }
    path(leaf) {
        const place = this.leaves.indexOf(leaf);
        return place < 0 ? { place: 0n, siblings: list(sizes.D, () => 0n) } :
            { place: BigInt(place), siblings: pathOf(this.nodes, place) };
    }
    append() {
        const taken = this.waiting.splice(0, this.size), before = this.root, batch = this.leaves.length / this.size;
        const width = taken[0].record.length;
        const x = list(this.size, i => taken[i]?.record ?? list(width, () => 0n));
        this.leaves = [...this.leaves, ...list(this.size, i => taken[i]?.leaf ?? 0n)];
        this.cache = undefined;
        const siblings = pathOf(this.nodes, batch * this.size).slice(this.bits);
        return { words: [before, this.root, BigInt(batch), ...x.flat()], used: 3 + taken.length * width,
            input: { before, after: this.root, batch: BigInt(batch), x, siblings } };
    }
}

// The end of the longest history one proof can follow: past one change of Zone.
function reach(member, note, pool) {
    const later = member.lines.filter(l => l.from > note.epoch && l.from < BigInt(pool.epoch));
    return later.length > 1 ? Number(later[1].from) : pool.epoch;
}

// What a member may take at an epoch, and the history that shows it.
function right(member, note, pool, end = pool.epoch) {
    const lines = member.lines, n = { ...note };
    if (note.net !== undefined) {
        const [totals, supply, a, b, last] = pool.records.find(r => (r[0] >> 128n & ALWAYS) === note.epoch);
        n.lp = note.net * (supply >> 96n) / (totals >> 64n & (1n << 64n) - 1n);
        n.locked = note.net + shift(n.lp * last);
        n.runs = [a, b];
    }
    const today = BigInt(end);
    const first = lines.find(l => l.from <= n.epoch && n.epoch < l.until) ?? lines.at(-1);
    const second = first.until < today ? lines[lines.indexOf(first) + 1] : first;
    const change = first.until < today ? first.until : today;
    const part = (runs, z) => runs[z >> 1] >> (z & 1 ? 112n : 0n) & (1n << 112n) - 1n;
    const at = epoch => pool.records.find(r => (r[0] >> 128n & ALWAYS) === epoch);
    let from = n.epoch, runs = n.runs, locked = n.locked;
    for (const [line, to] of [[first, change], [second, today]]) {
        const z = line.zone, epochs = Number(to - from), after = at(to).slice(2, 4);
        const faded = part(runs, z) * keep(z, epochs, false) / ONE, now = part(after, z);
        locked = shift(locked * keep(z, epochs, true)) + shift(n.lp * (now > faded ? now - faded : 0n));
        [from, runs] = [to, after];
    }
    const last = at(today), worth = n.lp * (last[0] & (1n << 64n) - 1n) / (last[1] & ONE - 1n);
    return { lp: n.lp, locked, free: worth > locked ? worth - locked : 0n, lines: [first, second],
        middle: change < today ? at(change) : null };
}

// The world of one test: a contract, its trees and the issuer's list of Zones.
class World {
    constructor(context) {
        Object.assign(this, { context, notes: new Leaves(sizes.NOTES), records: new Leaves(sizes.RECORDS), lines: [] });
    }
    zones(members) {
        const leaves = members.flatMap(m => m.lines.map(line => lineOf({ secret: m.secret, ...line })));
        this.lines = Object.assign(new Leaves(0), { leaves });
    }
    stake(member, inputs, pool, paid, memo, point) {
        const { secret } = member, net = paid - paid / 5n, epoch = BigInt(pool.epoch + 1), node = BigInt(pool.node);
        const notes = inputs.map(n => cash(secret, n.salt, n.amount)), marks = notes.map(n => marker(secret, n));
        const salt = next(secret, marks[0]), left = inputs[0].amount + inputs[1].amount - paid;
        const made = [cash(secret, salt, left), stake(secret, salt, net, epoch, node)];
        const paths = notes.map(n => this.notes.path(n));
        const input = { point, context: this.context, root: this.notes.root, node, epoch, paid, net, memo, secret,
            amount: inputs.map(n => n.amount), salt: inputs.map(n => n.salt), place: paths.map(p => p.place),
            siblings: paths.map(p => p.siblings) };
        return { input, marks, made, change: { salt, amount: left }, note: { salt, epoch, net },
            words: [this.context, input.root, node, epoch, paid, net, ...marks, ...made, memo] };
    }
    // An `end` before the latest epoch makes a refresh, for an amount of 0.
    claim(member, note, pool, amount, destination, memo, point, end = pool.epoch) {
        const { secret } = member, node = BigInt(pool.node), staked = note.net !== undefined;
        const today = BigInt(end), record = pool.records.find(r => (r[0] >> 128n & ALWAYS) === today);
        const now = record.slice(0, 4), { lp, locked, lines, middle } = right(member, note, pool, end);
        const old = staked ? stake(secret, note.salt, note.net, note.epoch, node) :
            position(secret, note.salt, node, note);
        const mark = marker(secret, old), salt = next(secret, mark), burned = amount ? pool.burned(amount) : 0n;
        const rest = { salt, epoch: today, lp: lp - burned, locked, runs: now.slice(2) };
        const first = staked ? pool.records.find(r => (r[0] >> 128n & ALWAYS) === note.epoch) : [1n << 64n, 0n, 0n, 0n, 0n];
        const made = [rest.lp < 0n ? 0n : position(secret, salt, node, rest), cash(secret, salt, amount)];
        const there = this.notes.path(old), one = this.records.path(leafOf(first));
        const other = this.records.path(leafOf(middle ?? record));
        const rows = lines.map(line => this.lines.path(lineOf({ secret, ...line })));
        const input = { point, context: this.context, noteRoot: this.notes.root, savedRoot: this.records.root,
            zoneRoot: this.lines.root, now, amount, burned, destination, memo, secret, staked: BigInt(staked),
            salt: note.salt, epoch: note.epoch, given: staked ? note.net : note.locked, held: staked ? 0n : note.lp,
            runs: staked ? [0n, 0n] : note.runs, place: there.place, siblings: there.siblings,
            first, firstPlace: one.place, firstSiblings: one.siblings,
            changed: BigInt(middle !== null), middle: middle ?? [...now, 0n], middlePlace: other.place,
            middleSiblings: other.siblings, zone: lines.map(l => BigInt(l.zone + 1)), from: lines.map(l => l.from),
            until: lines.map(l => l.until), zonePlace: rows.map(r => r.place), zoneSiblings: rows.map(r => r.siblings) };
        return { input, mark, made, rest, record, cash: { salt, amount }, words: [this.context, input.noteRoot, input.savedRoot,
            input.zoneRoot, ...now, amount, burned, mark, ...made, destination, memo] };
    }
}

module.exports = { ALWAYS, DAYS, ONE, STEP, UNIT, WEEK, Pool, World, cash, inner, leafOf, open, reach, right, stake, subject };
