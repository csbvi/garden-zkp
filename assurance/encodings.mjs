// Recomputes the encodings in protocol/v1/vectors.json with published JavaScript
// packages. Field orders are typed here from the specification, not from the model.
import assert from "node:assert/strict"
import { readFileSync } from "node:fs"
import { createRequire } from "node:module"
import { addPoint, inCurve, mulPointEscalar, subOrder } from "@zk-kit/baby-jubjub"
import { poseidonDecrypt, poseidonEncrypt } from "@zk-kit/poseidon-cipher"
import * as lite from "poseidon-lite"

// This package publishes an ES build that Node cannot load.
const { verifySignature } = createRequire(import.meta.url)("@zk-kit/eddsa-poseidon")

const read = (path) => JSON.parse(readFileSync(new URL(path, import.meta.url)))
const vectors = read(process.argv[2] ? `file://${process.argv[2]}` : "../protocol/v1/vectors.json")
const profile = read("../protocol/v1/profile.json")
const e = vectors.encodings
const r = 21888242871839275222246405745257275088548364400416034343698204186575808495617n
const { nodes, members, slots, deposits, refresh, forced, decisions, exit_notes } = profile.capacity
let checks = 0
const same = (actual, expected, what) => {
    checks += 1
    assert.deepEqual(actual, expected, what)
}
const ints = (xs) => xs.map(BigInt)

const P = (...xs) => lite[`poseidon${xs.length}`](xs)
const ascii = (s) => BigInt("0x" + Buffer.from(s, "ascii").toString("hex"))
const H = (tag, xs) => xs.reduce((h, x) => P(h, x), P(tag, BigInt(xs.length)))
const W = (tag, xs) => {
    const step = (ys) => P(...ys, ...Array(Math.max(0, 3 - ys.length)).fill(0n))
    let digest = step([tag, ...xs.slice(0, 15)])
    for (let i = 15; i < xs.length; i += 15) digest = step([digest, ...xs.slice(i, i + 15)])
    return digest
}
const format = { H, W }
const tagFormat = Object.fromEntries(["H", "W"].flatMap((f) => profile.tags[f].map((t) => [t, f])))
const pack = (fields) => {
    let [word, shift] = [0n, 0n]
    for (const [, bits, value] of fields) {
        if (BigInt(value) >> BigInt(bits)) return null
        word |= BigInt(value) << shift
        shift += BigInt(bits)
    }
    return shift > 253n ? null : word
}

for (const c of e.field.cases) same(BigInt(c.value) < r, c.accepted, c.value)
same(BigInt(e.field.modulus), r)
for (const c of e.hashes.P) same(P(...ints(c.inputs)), BigInt(c.hash))
for (const f of ["H", "W"])
    for (const c of e.hashes[f]) same(format[f](ascii(c.tag), ints(c.fields)), BigInt(c.hash))
same(Object.keys(e.tags).sort(), Object.keys(tagFormat).sort())
for (const [tag, t] of Object.entries(e.tags)) {
    same([t.format, BigInt(t.value)], [tagFormat[tag], ascii(tag)])
    if (t.format === "H") same(ints(t.seeds), t.lengths.map((n) => P(ascii(tag), BigInt(n))), tag)
}
for (const c of e.packing) same(pack(c.fields), c.refused ? null : BigInt(c.word), c.name)

const empty = [0n]
while (empty.length <= 32) empty.push(P(empty.at(-1), empty.at(-1)))
same(ints(e.trees.empty), empty)
for (const c of e.trees.cases) {
    let level = ints(c.leaves)
    for (let d = 0; d < c.depth; d += 1) {
        const next = []
        for (let i = 0; i < level.length; i += 2) next.push(P(level[i], level[i + 1] ?? empty[d]))
        level = next
    }
    const climbed = ints(c.path).reduce(
        (n, s, d) => ((c.index >> d) & 1 ? P(s, n) : P(n, s)), BigInt(c.leaves[c.index]))
    same([level[0], climbed], [BigInt(c.root), BigInt(c.root)])
}

const curve = e.curve
const G = ints(curve.generator)
same(BigInt(curve["subgroup order"]), subOrder)
for (const m of curve.multiples) same(mulPointEscalar(G, BigInt(m.scalar)), ints(m.point))
same(mulPointEscalar(G, BigInt(curve.secret)), ints(curve.public))
same(mulPointEscalar(G, BigInt(curve["ephemeral secret"])), ints(curve["ephemeral public"]))
const shared = mulPointEscalar(ints(curve["ephemeral public"]), BigInt(curve.secret))
same(shared, ints(curve.shared))
same(W(ascii("RECORD"), shared), BigInt(curve["record key"]))
for (const s of curve.signatures) {
    // The package leaves the range of S to its caller.
    const good = BigInt(s.S) < subOrder &&
        verifySignature(BigInt(s.message), { R8: ints(s.R), S: BigInt(s.S) }, ints(s.key))
    same(good, s.valid, s.name)
}
for (const k of curve["key points"]) {
    const p = ints(k.point)
    const identity = (q) => q[0] === 0n && q[1] === 1n
    same(inCurve(p) && !identity(p) && identity(mulPointEscalar(p, subOrder)), k.accepted, k.name)
}
same(addPoint(G, G), ints(curve.multiples[1].point))
for (const c of e.cipher.cases) {
    const [key, nonce, message, sealed] = [ints(c.key), BigInt(c.nonce), ints(c.plaintext), ints(c.ciphertext)]
    same(poseidonEncrypt(message, key, nonce), sealed)
    same(poseidonDecrypt(sealed, key, nonce, message.length), message)
    assert.throws(() => poseidonDecrypt([...sealed.slice(0, -1), sealed.at(-1) + 1n], key, nonce, message.length))
}

const count = (n, name) => Array.from({ length: n }, (_, i) => name(i))
const list = (name, n) => count(n, (i) => `${name}[${i}]`)
const xy = (name) => [`${name}.x`, `${name}.y`]
const signature = (name) => [...xy(`${name}.R`), `${name}.S`]
const grant = ["B", "day", "settlement", "paid", "salt",
    ...list("durations", nodes + 1), ...list("amounts", nodes + 1)]
const exit = [...list("marker", exit_notes), "amount", "destination", "remainder root"]
const roots = ["previous ledger root", "catalog root", "key root", "inbox root", "note root",
    "next ledger root", "batch root", "snapshot root", "bulletin root"]
const close = ["[sequence:64, day:32, tickets issued:64, returned mask:16, spent mask:8]",
    "[previous total:64, day funding:64, next total:64]", ...roots,
    "deposits", "refresh", "forced", "decisions", "markers"]
const award = ["decision number", "day", "score root", "snapshot root", "final ledger root", "catalog root",
    "day funding", "correction amount", "batch root", "bulletin root"]
const statement = (words) => ["STATEMENT", "ctx", "kind", ...words]
const recordWords = Math.ceil((1 + 2 * nodes + decisions * (nodes + 1)) / 3) + 2 * slots + 2
same(e.cipher["record words"], recordWords)
const orders = {
    "ctx": ["CTX", "version", "chain", "vault", "asset", "rules"],
    "subject": ["SUBJECT", "nk"],
    "recovery": ["RECOVERY", "secret"],
    "key leaf": ["KEY", "index", "B", "epoch", ...xy("spend"), ...xy("view"), "recovery"],
    "record key": ["RECORD", ...xy("shared")],
    "rest": ["REST", "carry", "residue", "salt"],
    "ledger": ["LEDGER", "accounts root", "rest"],
    "account": ["ACCOUNT", "index", "B", "record key", "cash", ...list("lp", nodes), "salt"],
    "salt": ["SALT", "record key", "attempt", "position"],
    "remainder salt": ["SALT-REST", "nk", "spent marker"],
    "grant": ["GRANT", "ctx", ...grant],
    "ticket": ["TICKET", "ctx", "B", "amount", "destination", "sequence", "slot", "salt"],
    "balance": ["BALANCE", "ctx", "B", "amount", "release day", "salt"],
    "dummy": ["DUMMY", "random"],
    "batch": ["BATCH", "batch root"],
    "exit batch": ["EXIT-BATCH", "remainder root"],
    "note marker": ["MARK", "nk", "commitment"],
    "account marker": ["MARK-ACCOUNT", "nk", "final sequence"],
    "filler": ["FILLER", "ctx", "sequence", "slot", "random"],
    "catalog entry": ["ENTRY", "entry"],
    "credit": ["CREDIT", "B", "salt"],
    "scores": ["SCORES", "ctx", "day", "basis", "salt", ...list("points", members)],
    "order": ["ORDER", "ctx", "day", "number", "action", "index", "epoch", "node", "round", "amount",
        "minimum", "recipient", "note", "terms hash"],
    "slot": ["SLOT", "order", ...signature("signature"), ...signature("second signature"),
        ...grant.map((n) => `grant ${n}`), "position", "nk", "random"],
    "empty slot": ["EMPTY", "random"],
    "promise": ["PROMISE", "ctx", "day", "slot", "leaf"],
    "snapshot": ["SNAPSHOT", "ctx", "day", "opening accounts root", "catalog root", "pot", "salt"],
    "envelope": ["ENVELOPE", ...list("word", Math.ceil(recordWords / 3) * 3 + 1)],
    "bulletin": ["BULLETIN", "attempt", "rest", "K root", "record root", "accounts root", "batch root"],
    "deposits list": ["DEPOSITS", ...list("amounts", Math.ceil(deposits / 3)), ...list("target", deposits)],
    "refresh list": ["REFRESH", "indexes", ...count(refresh, (i) => [`B[${i}]`, ...xy(`view[${i}]`)]).flat()],
    "forced list": ["FORCED", "indexes", ...list("destination", forced)],
    "decisions list": ["DECISIONS",
        ...count(decisions, (i) => [`head[${i}]`, `snapshot root[${i}]`, `score root[${i}]`]).flat()],
    "markers list": ["MARKERS", ...list("marker", slots)],
    "statement 1 seal": statement(close),
    "statement 2 missed": statement(close),
    "statement 3 collect": statement(["note root", "marker", "amount", "destination"]),
    "exit message": ["EXIT", "ctx", "source", "final sequence", "clock", ...exit, "index + 1"],
    "statement 4 exit": statement(["source", "final ledger root", "final sequence", "note root", "key root",
        "clock", ...exit, ...list("remainder", exit_notes), "index + 1"]),
    "statement 5 challenge": statement(["day", "inbox root", ...count(3, (i) => xy(`promise key[${i}]`)).flat()]),
    "statement 6 keys": statement(["index", "old leaf", "new leaf", "B", "new epoch"]),
    "statement 7 late award": statement(award),
    "statement 8 late correction": statement(award),
}
const check = (record, name) => {
    same(record.format, tagFormat[record.tag], name)
    same(format[record.format](ascii(record.tag), record.fields.map((f) => BigInt(f[1]))), BigInt(record.hash), name)
}
for (const [group, records] of Object.entries(e.records)) {
    same(Object.keys(records).sort(), Object.keys(orders).sort())
    for (const [name, record] of Object.entries(records)) {
        check(record, `${group} ${name}`)
        same([record.tag, ...record.fields.map((f) => f[0])], orders[name], name)
    }
}
for (const [clock, rules] of Object.entries(e.rules)) {
    check(rules, "rules")
    const setting = (name) => {
        const [group, key] = name.split(".")
        return BigInt((group === "clock" ? profile.clocks[clock] : profile[group])[key])
    }
    same(rules.fields.map(([n, v]) => [n, BigInt(v)]), profile.rules_order.map((n) => [n, setting(n)]))
}


// Every record in the histories, and what ties their steps together.
const field = (record, name) => record.fields.find((f) => f[0] === name)[1]
const walk = (x) => {
    if (x === null || typeof x !== "object") return
    if (x.tag && x.hash) check(x, x.tag)
    Object.values(x).forEach(walk)
}
walk([vectors.story, vectors.rejections, vectors.challenge])
same(e.rules[vectors.vault.clock].hash, vectors.vault.rules)
same(H(ascii("CTX"), [1n, ascii("SN_SEPOLIA"), ...["vault", "asset", "rules"].map((k) => BigInt(vectors.vault[k]))]),
    BigInt(vectors.vault.ctx))
for (const { after, name } of [...vectors.story, ...vectors.rejections]) {
    const p = after.private
    const held = p.accounts.flatMap((a) => [a.cash, ...a.lp])
    const all = [...held, p["unpaid grants"], p["balance notes"], p["undecided pots"], p.carry, p.residue]
    same(ints([...all, after["paid out"]]).reduce((a, b) => a + b), BigInt(after.total), name)
}
let last = vectors.story[0].after
same(BigInt(last["ledger root"]), H(ascii("LEDGER"), [empty[7], H(ascii("REST"), [0n, 0n, 0n])]))
for (const step of vectors.story.slice(1)) {
    const s = step.statement
    if (step.lists) {
        const word = BigInt(field(s, "[previous total:64, day funding:64, next total:64]"))
        same(String(word >> 128n), step.after.total, step.name)
        same(String(word & ((1n << 64n) - 1n)), last.total, step.name)
        same(field(s, "previous ledger root"), last["ledger root"], step.name)
        same(field(s, "next ledger root"), step.after["ledger root"], step.name)
        same(field(s, "bulletin root"), step.bulletin.root, step.name)
        const digests = ["deposits", "refresh", "forced", "decisions", "markers"]
        same(digests.map((d) => field(s, d)), step.lists.map((l) => l.hash), step.name)
    }
    if (step.message) {
        same(field(s, "amount"), String(BigInt(step.after["paid out"]) - BigInt(last["paid out"])), step.name)
        same(BigInt(step.signature[2]) < subOrder, true)
    }
    last = step.after
}
const reasons = new Set(vectors.rejections.flatMap((c) => c.orders.map((o) => o.reason)))
same([...reasons].sort(), [0, 1, 2, 3, 4, 5, 6, 7, 8, 9])
for (const c of vectors.rejections) {
    same(c.orders.map((o) => o.marker), c.lists[4].fields.slice(0, c.orders.length).map((f) => f[1]), c.name)
}

console.log(`${checks} vector checks passed`)
