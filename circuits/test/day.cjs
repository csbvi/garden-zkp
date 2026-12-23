// The daily close for the tests, written from protocol/v1 and not from the
// circuit. It returns the inputs of the circuit and the statement.
//
// `twist` names one step to get wrong. Everything after that step follows from
// the wrong value, as it would in a dishonest close, so only one rule is broken.
const crypto = require("./crypto.cjs");
const { FIELD, H, P, W, tree, rootOf, pathOf, depth, point, verify, shared, encrypt, profile } = crypto;
const { share, award, vested, sum, NO_ROUND } = require("./rules.cjs");

const MIN_ORDER = BigInt(profile.asset.min_order);
const U64 = 1n << 64n;
const mod = x => ((x % FIELD) + FIELD) % FIELD;
const zeros = n => Array(n).fill(0n);
const list = (n, make) => Array.from({ length: n }, (_, i) => make(i));

// The order of the circuit and of the catalog entry, without the node.
const FIELDS = ["owner", "round", "seeder", "fee", "payback", "duration", "release", "phase"];
const BITS = [8, 32, 8, 16, 16, 16, 32, 8];

// Packs as the circuit does: a bad value wraps instead of failing.
function word(...fields) {
    let total = 0n, shift = 0n;
    for (const [value, bits] of fields) {
        total += BigInt(value) << shift;
        shift += BigInt(bits);
    }
    return mod(total);
}
const words64 = values => list(Math.ceil(values.length / 3), i =>
    word(...values.slice(3*i, 3*i + 3).map(x => [x, 64])));

const table = catalog => catalog.map(entry => FIELDS.map(name => entry[name]));
const terms = (entry, n) => H("ENTRY", word([n, 8], ...FIELDS.map((name, i) => [entry[name], BITS[i]])));
const catalogRoot = catalog => rootOf(catalog.map(terms));
const keyLeaf = key => H("KEY", key.index, key.B, key.epoch, ...key.spend, ...key.view, key.recovery);
const accountLeaf = (a, i) => a.active ? W("ACCOUNT", i, a.B, a.key, a.cash, ...a.lp, a.salt) : 0n;
const accountsRoot = accounts => rootOf(accounts.map(accountLeaf));
const restOf = ledger => H("REST", ledger.carry, ledger.residue, ledger.salt);
const ledgerRoot = ledger => H("LEDGER", accountsRoot(ledger.accounts), restOf(ledger));
const snapshotRoot = (ctx, s) =>
    W("SNAPSHOT", ctx, s.day, accountsRoot(s.accounts), catalogRoot(s.catalog), s.pot, s.salt);
const scoreRoot = (ctx, d) => W("SCORES", ctx, d.day, d.basis, d.salt, ...d.points);
const grantNote = (ctx, g) =>
    W("GRANT", ctx, g.B, g.day, g.settlement, g.paid, g.salt, ...g.durations, ...g.amounts);
const orderHash = (ctx, o) => W("ORDER", ctx, o.day, o.number, o.action, o.index, o.epoch, o.node, o.round, o.amount,
    o.minimum, o.recipient, o.note, o.terms);
const slotLeaf = (ctx, s) => W("SLOT", orderHash(ctx, s.order), ...s.signatures.flat(), s.grant.B, s.grant.day,
    s.grant.settlement, s.grant.paid, s.grant.salt, ...s.grant.durations, ...s.grant.amounts, s.position, s.nk,
    s.random);
const places = z => z.M * (1 + z.P) + 2 * z.O + z.F;
const noteLeaf = batch => H(batch.exit ? "EXIT-BATCH" : "BATCH", batch.root);

const ORDER = ["day", "number", "action", "index", "epoch", "node", "round", "amount", "minimum", "recipient", "note",
    "terms"];
const emptyGrant = z => ({ B: 0n, day: 0n, settlement: 0n, paid: 0n, salt: 0n, durations: zeros(z.N + 1),
    amounts: zeros(z.N + 1) });
const emptySlot = (z, random) => ({ empty: true, random, order: Object.fromEntries(ORDER.map(name => [name, 0n])),
    signatures: [zeros(3), zeros(3)], grant: emptyGrant(z), position: 0n, nk: 0n });

function close(z, vault, day, twist) {
    const { M, N, O, R, F, P: DECISIONS, T } = z;
    const B = depth(places(z)), D = depth(M);
    const seen = new Set();
    // One condition of the rules, and one computed value. A twist flips the
    // condition or moves the value.
    const is = (name, truth) => {
        const key = `${name}: ${truth ? "yes" : "no"}`;
        seen.add(key);
        return twist === key ? !truth : truth;
    };
    const value = (name, x, wrong = typeof x === "bigint" ? mod(x + 1n) : x + 1) => {
        if (wrong !== x) seen.add(name);
        return twist === name ? wrong : x;
    };

    const { ctx } = vault;
    const sequence = BigInt(vault.sequence), today = BigInt(day.day), funding = BigInt(day.funding);
    const opening = structuredClone(vault.ledger);
    opening.accounts[0].cash = value("opening balance", opening.accounts[0].cash);
    opening.carry = value("opening carry", opening.carry);
    const catalog = structuredClone(day.catalog);
    catalog[0].fee = value("catalog fee", catalog[0].fee);
    const accounts = structuredClone(opening.accounts);
    const free = accounts.map(a => ({ cash: a.cash, lp: [...a.lp], last: 0n }));
    const seeds = zeros(N), pools = zeros(N);
    const backing = list(N, n => sum(opening.accounts.map(a => a.lp[n])));
    const keyTree = tree(vault.keys.map(key => key ? keyLeaf(key) : 0n), D);
    const noteTree = tree(vault.batches.map(noteLeaf), T);

    // What the operators open for a slot: two key records and the note's place.
    function openKey(index, name) {
        const at = index < BigInt(M) ? Number(index) : 0;
        const real = vault.keys[at];
        // A position without a key is never active, which has the same reason. So
        // only hiding a key can change a day.
        return { at, real, exists: Boolean(real) && is(`${name} has a key`, true), siblings: pathOf(keyTree, at),
            key: real ?? { B: 0n, epoch: 0n, spend: [0n, 0n], view: [0n, 0n], recovery: 0n } };
    }
    function openNote(position) {
        const inside = is("claim, position in range", position < 1n << BigInt(B + T));
        const at = inside ? position % (1n << BigInt(B + T)) : 0n;
        const place = Number(at & ((1n << BigInt(B)) - 1n)), leaf = Number(at >> BigInt(B));
        const batch = vault.batches[leaf];
        return { inside, none: !batch, exit: Boolean(batch?.exit), found: batch?.places[place] ?? 0n,
            inner: batch ? pathOf(tree(batch.places, B), place) : zeros(B), outer: pathOf(noteTree, leaf) };
    }

    const markers = [], results = [], slots = [], claimed = new Set();
    day.slots.forEach((given, s) => {
        const empty = is("slot is empty", Boolean(given.empty));
        const { order: o, signatures, grant, position, nk } = given;
        const [from, to] = [openKey(o.index, "sender"), openKey(o.recipient, "recipient")];
        const sender = o.index < BigInt(M) ? Number(o.index) : -1;
        const target = o.recipient < BigInt(M) ? Number(o.recipient) : -1;
        const node = o.node < BigInt(N) ? Number(o.node) : -1;
        const entry = catalog[node];
        const signed = (who, i) => Boolean(who.real) && verify(who.key.spend, orderHash(ctx, o), signatures[i]);
        const [SEED, ENTER, REDEEM, TRANSFER, CLAIM, WITHDRAW] = [1n, 2n, 3n, 4n, 5n, 6n].map(x => o.action === x);
        const small = x => x < U64;
        const sized = is("amount is small", small(o.amount)), amount = sized ? o.amount : 0n;
        const fee = ENTER ? amount * BigInt(entry?.fee ?? 0) / 10000n : 0n;
        const active = i => i >= 0 && opening.accounts[i].active;
        const commitment = grantNote(ctx, grant);
        const marker = W("MARK", nk, commitment);
        const note = openNote(position);
        // Nothing is found where no batch was appended.
        const there = is("claim, note is there", note.found === commitment);
        if (there) Object.assign(note, { none: false, found: commitment });
        const real = CLAIM && [
            note.inside, there,
            is("claim, order names the note", o.note === commitment),
            is("claim, note is the sender's", grant.B === from.key.B),
            is("claim, marker key is the owner's", grant.B === W("SUBJECT", nk)),
        ].every(Boolean);
        const available = real ? vested(today - grant.day, grant.durations.map(x => x || 1n), grant.amounts)
            - grant.paid : 0n;
        const rules = [
            () => is("action is known", o.action >= 1n && o.action <= 6n) && from.exists
                && is("sender is active", active(sender)) && is("epoch is current", o.epoch === from.key.epoch)
                && is("sender signed", signed(from, 0)),
            () => is("day is today", o.day === today) && is("number is small", small(o.number))
                && is("number is higher", o.number > (free[sender]?.last ?? 0n)),
            () => sized && is("amount is enough", amount >= (SEED || ENTER || TRANSFER ? MIN_ORDER : 1n))
                && (!ENTER || is("fee is above zero", fee > 0n) && is("LP is above zero", amount > fee))
                && (SEED || ENTER ? is("minimum is met", small(o.minimum) && amount - fee >= o.minimum)
                    : is("no minimum", o.minimum === 0n)),
            () => SEED || ENTER || REDEEM || TRANSFER
                ? is("node exists", Boolean(entry)) && is("round matches", o.round === BigInt(entry?.round ?? 0))
                    && is("terms match", o.terms === (entry ? terms(entry, node) : 0n))
                : is("no node", o.node === 0n) && is("no round", o.round === 0n) && is("no terms", o.terms === 0n),
            () => SEED ? is("seed, round is open", entry?.phase === 1)
                    && is("seed, sender is the seeder", BigInt(entry.seeder) === o.index + 1n)
                    && is("seed, node has no LP", backing[node] === 0n) && is("seed, first today", seeds[node] === 0n)
                : !ENTER || is("enter, round is open", entry?.phase === 1) && is("enter, node has LP", backing[node] > 0n),
            () => SEED || TRANSFER
                ? to.exists && is("recipient is active", active(target))
                    && (o.recipient === o.index || is("recipient signed", signed(to, 1)))
                    && (!SEED || is("seed, recipient owns the node", BigInt(entry.owner) === o.recipient + 1n))
                : WITHDRAW || is("no recipient", o.recipient === 0n),
            () => SEED || ENTER || WITHDRAW ? is("enough cash", amount <= (free[sender]?.cash ?? 0n))
                : REDEEM || TRANSFER ? is("enough LP", amount <= (free[sender]?.lp[node] ?? 0n)) : true,
            () => CLAIM ? real && is("claim, enough vested", amount <= available) : is("no note", o.note === 0n),
            () => CLAIM ? is("claim, marker is unspent", !vault.spent.has(marker))
                    && is("claim, marker is not repeated", !claimed.has(marker))
                : !WITHDRAW || is("destination is short", o.recipient < 1n << 251n)
                    && is("destination is not zero", o.recipient !== 0n)
                    && is("destination is not the vault", o.recipient !== vault.vault)
                    && is("destination is not the asset", o.recipient !== vault.asset),
        ];
        const failed = empty ? -1 : rules.findIndex(rule => !rule());
        const accepted = !empty && failed < 0;
        const sound = CLAIM && !empty && (accepted || failed === 8);
        // The marker of a claim belongs to reason 8.
        const reason = value("reason", BigInt(CLAIM && failed === 8 ? 8 : failed + 1));
        const filler = W("FILLER", ctx, value("sequence in a filler", sequence), s, day.fillers[s]);
        markers.push(value("marker", is("slot shows a true marker", sound) ? marker : filler));

        const result = { sender, accepted, reason, amount, given, record: [0n, 0n] };
        results.push(result);
        if (!empty && sender >= 0) {
            result.record = [word([o.action >= 1n && o.action <= 6n ? o.action : 0n, 64], [reason, 64], [amount, 64]),
                WITHDRAW ? o.recipient : CLAIM ? o.note : 0n];
        }
        if (accepted) {
            const paid = value("amount taken", amount), got = value("amount given", amount);
            const a = accounts[sender], f = free[sender];
            f.last = o.number;
            if (SEED || ENTER || WITHDRAW) {
                a.cash -= paid;
                f.cash -= paid;
                if (SEED) seeds[node]++;
                if (SEED || ENTER) a.lp[node] += value("LP bought", got - fee);
                pools[Math.max(node, 0)] += value("fee pot", fee);
            } else if (CLAIM) {
                claimed.add(marker);
                a.cash += got;
            } else {
                a.lp[node] -= paid;
                f.lp[node] -= paid;
                if (REDEEM) a.cash += got;
                else accounts[value("transfer, receiver", target, sender)].lp[node] += got;
            }
        }
        slots.push({ given, empty, from, to, note });
    });

    const leaving = day.forced.map(entry => {
        if (!entry || !is("forced exit is processed", true)) return { amount: 0n };
        const a = accounts[entry.index], amount = value("forced amount", a.cash + sum(a.lp));
        a.cash = 0n;
        a.lp = zeros(N);
        return { ...entry, amount };
    });

    catalog.forEach((entry, n) => {
        if (!is("round has ended", entry.phase === 3)) return;
        for (const a of accounts) {
            a.cash += a.lp[n];
            a.lp[n] = 0n;
        }
    });

    let residue = opening.residue, carry = 0n;
    const fees = accounts.map(() => []);
    pools.forEach((pool, n) => {
        const split = share(pool, opening.accounts.map(a => a.lp[n]));
        split.grants.forEach((x, i) => fees[i].push(value("fee grant", x)));
        residue += value("fee residue", split.left);
    });

    const snapshot = { day: today, accounts: opening.accounts, catalog, salt: day.snapshotSalt,
        pot: value("pot", funding + opening.carry) };
    let corrections = 0n;
    const settled = day.decisions.map(given => {
        if (!given) return null;
        const past = structuredClone(given.snapshot), points = [...given.points];
        points[0] = value("points", points[0]);
        past.accounts[0].lp[0] = value("snapshot LP", past.accounts[0].lp[0]);
        past.pot = value("snapshot pot", past.pot);
        corrections += value("correction", given.correction);
        const pot = is("decision is a correction", given.type === 1n) ? given.correction : past.pot;
        const active = past.accounts.map((a, i) => points[i] ? is("points count", a.active) : a.active);
        const result = award({ pot, points, active, lp: past.accounts.map(a => a.lp),
            owner: past.catalog.map(entry => entry.owner), payback: past.catalog.map(entry => BigInt(entry.payback)),
            duration: past.catalog.map(entry => BigInt(entry.duration)) });
        carry += value("carry", result.carry);
        residue += value("payback residue", result.residue);
        result.own[0] = value("own share", result.own[0]);
        result.shares[0][0] = value("LP share", result.shares[0][0]);
        result.days[0] = value("own duration", result.days[0]);
        return { ...result, given, past, points,
            roots: [snapshotRoot(ctx, given.snapshot), scoreRoot(ctx, given)] };
    });

    const exchanged = day.refresh.map((entry, e) => {
        if (!entry) return 0n;
        const a = accounts[entry.index], k = day.exchange[e];
        a.key = W("RECORD", ...shared(value("viewing key", entry.view, vault.stranger), k));
        a.B = value("new beneficiary", entry.B);
        a.active = is("enrolment activates", true);
        return P(...point(value("exchange key", k)));
    });

    let deposits = 0n, returned = 0n;
    const credits = day.deposits.map((deposit, k) => {
        if (!deposit) return null;
        // `open` is false when nobody can open the target.
        let who = accounts.findIndex(a => a.active && a.B === deposit.B && deposit.open);
        if (who < 0 && twist === "bad deposit is credited") who = accounts.findIndex(a => a.active);
        else if (who < 0) {
            seen.add("bad deposit is credited");
            returned += 1n << BigInt(k);
            return null;
        }
        deposits += deposit.amount;
        accounts[value("deposit, receiver", who, (who + 1) % M)].cash += deposit.amount;
        return { who, salt: deposit.salt };
    });

    // Notes, accounts and records.
    const { attempt } = day, size = places(z);
    const salt = (key, position) => W("SALT", key, value("attempt in salts", attempt), position);
    const batch = [], opens = [];
    const put = (at, note) => {
        batch[at] = note ?? W("DUMMY", day.unused[at]);
    };
    const grantAt = (at, key, fields) => {
        opens[at] = { ...fields, salt: salt(key, at) };
        return grantNote(ctx, opens[at]);
    };
    const records = accounts.map((a, i) => {
        const base = i * (1 + DECISIONS), held = opening.accounts[i];
        put(base, is("fee note is used", held.active) ? grantAt(base, a.key, { B: held.B, day: today, settlement: 0n,
            paid: 0n, durations: [...catalog.map(entry => BigInt(entry.duration)), NO_ROUND],
            amounts: [...fees[i], 0n] }) : undefined);
        const told = [a.cash, ...a.lp, ...fees[i]];
        settled.forEach((result, p) => {
            const at = base + 1 + p, was = result?.past.accounts[i];
            put(at, result && is("reward note is used", was.active) ? grantAt(at, a.key, { B: was.B,
                day: result.past.day, settlement: value("settlement number", result.given.number + 1n),
                paid: value("new note is unpaid", 0n), amounts: [...result.shares[i], result.own[i]],
                durations: [...result.past.catalog.map(entry => BigInt(entry.duration)), result.days[i]],
            }) : undefined);
            told.push(...(result ? [...result.shares[i], result.own[i]] : zeros(N + 1)));
        });
        told[0] = value("cash in the record", told[0]);
        const plain = words64(told);
        for (const result of results) plain.push(...(result.sender === i ? result.record : [0n, 0n]));
        const left = leaving.find(entry => entry.index === i);
        plain.push(...(left ? [word([7, 64], [0, 64], [left.amount, 64]), left.destination] : [0n, 0n]));
        while (plain.length % 3) plain.push(0n);
        const cipher = encrypt(plain, [value("record key", a.key, W("RECORD", 1n, 2n)), attempt],
            word([sequence, 64], [day.missed ? 2 : 1, 8]));
        return { plain, cipher, leaf: a.active ? W("ENVELOPE", ...cipher) : 0n };
    });
    let issued = 0n;
    const ticket = (at, a, amount, destination) => W("TICKET", ctx, value("ticket owner", a.B),
        value("ticket amount", amount), value("ticket destination", destination), sequence, at, salt(a.key, at));
    results.forEach(({ accepted, given, amount, sender }, s) => {
        const at = M * (1 + DECISIONS) + 2*s, a = accounts[sender];
        const claims = accepted && given.order.action === 5n, leaves = accepted && given.order.action === 6n;
        put(at, claims ? grantAt(at, a.key, { ...given.grant,
            paid: value("claim, paid", given.grant.paid + amount) }) : undefined);
        put(at + 1, leaves ? ticket(at + 1, a, amount, given.order.recipient) : undefined);
        if (leaves) issued += amount;
    });
    leaving.forEach((entry, f) => {
        const at = M * (1 + DECISIONS) + 2*O + f;
        put(at, entry.amount ? ticket(at, accounts[entry.index], entry.amount, entry.destination) : undefined);
        issued += entry.amount;
    });
    accounts.forEach((a, i) => {
        a.salt = a.active ? salt(a.key, size + i) : 0n;
        a.cash = mod(a.cash);
        a.lp = a.lp.map(mod);
    });
    accounts[0].cash = value("closing balance", accounts[0].cash);

    const ledger = { accounts, carry: mod(carry), residue: mod(residue), salt: day.restSalt };
    const batchRoot = rootOf(batch, B);
    const bulletinRoot = W("BULLETIN", attempt, restOf(ledger), rootOf(exchanged, depth(R)),
        rootOf(records.map(record => record.leaf), D), accountsRoot(accounts), batchRoot);
    issued = value("tickets issued", issued);
    const total = value("next total", vault.total + deposits + funding + corrections - issued);
    const spent = markers.map(marker => vault.spent.has(marker) ? 1 : 0);
    const bytes = entries => word(...entries.map(entry => [entry ? entry.index + 1 : 0, 8]));
    const statement = [
        ctx, day.missed ? 2n : 1n,
        word([sequence, 64], [today, 32], [issued, 64], [returned, 16], ...spent.map(bit => [bit, 1])),
        word([vault.total, 64], [funding, 64], [total, 64]),
        ledgerRoot(vault.ledger), catalogRoot(day.catalog), day.missed ? 0n : keyTree.at(-1)[0],
        day.missed ? 0n : rootOf(day.slots.map(slot => slot.empty ? W("EMPTY", slot.random) : slotLeaf(ctx, slot))),
        day.missed ? 0n : noteTree.at(-1)[0],
        ledgerRoot(ledger), batchRoot, snapshotRoot(ctx, snapshot), bulletinRoot,
        H("DEPOSITS", ...words64(day.deposits.map(x => x?.amount ?? 0n)), ...day.deposits.map(x => x?.target ?? 0n)),
        H("REFRESH", bytes(day.refresh), ...day.refresh.flatMap(x => x ? [x.B, ...x.view] : zeros(3))),
        H("FORCED", bytes(day.forced), ...day.forced.map(x => x?.destination ?? 0n)),
        H("DECISIONS", ...settled.flatMap(x => x ? [word([x.given.number + 1n, 32], [x.given.day, 32],
            [x.given.type, 8], [x.given.correction, 64]), ...x.roots] : zeros(3))),
        H("MARKERS", ...markers),
    ];

    // The inputs of the circuit, under its names.
    const flag = x => x ? 1n : 0n;
    const nothing = { active: false, B: 0n, key: 0n, cash: 0n, lp: zeros(N), salt: 0n };
    const past = make => settled.map(x => list(M, i => make(x ? x.past.accounts[i] : nothing)));
    const decided = make => settled.map(x => x ? make(x) : 0n);
    const input = {
        statement: H("STATEMENT", ...statement), chain: vault.chain, vault: vault.vault, asset: vault.asset,
        rules: vault.rules, missed: flag(day.missed), sequence, day: today, funding, previousTotal: vault.total,
        keyRoot: statement[6], inboxRoot: statement[7], noteRoot: statement[8], spentMask: spent,
        active: opening.accounts.map(a => flag(a.active)), beneficiary: opening.accounts.map(a => a.B),
        key: opening.accounts.map(a => a.key), cash: opening.accounts.map(a => a.cash),
        lp: opening.accounts.map(a => a.lp), salt: opening.accounts.map(a => a.salt),
        carry: opening.carry, residue: opening.residue, restSalt: [opening.salt, ledger.salt],
        snapshotSalt: day.snapshotSalt,
        catalog: [table(catalog), ...settled.map(x => x ? table(x.past.catalog) : list(N, () => zeros(8)))],
        empty: slots.map(x => flag(x.empty)),
        ...Object.fromEntries(ORDER.map(name => [{ day: "dated", terms: "seen" }[name] ?? name,
            slots.map(x => x.given.order[name])])),
        signature: slots.map(x => x.given.signatures), noteOwner: slots.map(x => x.given.grant.B),
        noteDay: slots.map(x => x.given.grant.day), noteSettlement: slots.map(x => x.given.grant.settlement),
        notePaid: slots.map(x => x.given.grant.paid), noteSalt: slots.map(x => x.given.grant.salt),
        noteDurations: slots.map(x => x.given.grant.durations), noteAmounts: slots.map(x => x.given.grant.amounts),
        position: slots.map(x => x.given.position), secret: slots.map(x => x.given.nk),
        random: slots.map(x => x.given.random),
        keyExists: slots.map(x => [flag(x.from.exists), flag(x.to.exists)]),
        keyBeneficiary: slots.map(x => [x.from.key.B, x.to.key.B]),
        keyEpoch: slots.map(x => [x.from.key.epoch, x.to.key.epoch]),
        keys: slots.map(x => [x.from, x.to].map(({ key }) => [...key.spend, ...key.view])),
        keyRecovery: slots.map(x => [x.from.key.recovery, x.to.key.recovery]),
        keySiblings: slots.map(x => [x.from.siblings, x.to.siblings]),
        noteExit: slots.map(x => flag(x.note.exit)), noteNone: slots.map(x => flag(x.note.none)),
        noteFound: slots.map(x => x.note.found), noteInner: slots.map(x => x.note.inner),
        noteOuter: slots.map(x => x.note.outer), filler: day.fillers,
        forcedIndex: day.forced.map(x => x ? x.index + 1 : 0),
        forcedDestination: day.forced.map(x => x?.destination ?? 0n),
        decisionNumber: decided(x => x.given.number + 1n), decisionDay: decided(x => x.given.day),
        decisionType: decided(x => x.given.type), correction: decided(x => x.given.correction),
        decisionSnapshot: decided(x => x.roots[0]), decisionScore: decided(x => x.roots[1]),
        pastActive: past(a => flag(a.active)), pastBeneficiary: past(a => a.B), pastKey: past(a => a.key),
        pastCash: past(a => a.cash), pastLp: past(a => a.lp), pastSalt: past(a => a.salt),
        pastPot: decided(x => x.past.pot), pastSnapshotSalt: decided(x => x.past.salt),
        basis: decided(x => x.given.basis), scoreSalt: decided(x => x.given.salt),
        points: settled.map(x => x?.points ?? zeros(M)),
        refreshIndex: day.refresh.map(x => x ? x.index + 1 : 0), refreshBeneficiary: day.refresh.map(x => x?.B ?? 0n),
        refreshView: day.refresh.map(x => x?.view ?? zeros(2)), exchangeSecret: day.exchange,
        depositAmount: day.deposits.map(x => x?.amount ?? 0n), depositTarget: day.deposits.map(x => x?.target ?? 0n),
        depositCredited: credits.map(flag), depositIndex: credits.map(x => x?.who ?? 0),
        depositSalt: credits.map(x => x?.salt ?? 0n), attempt, unused: day.unused,
    };
    return { input, statement, seen, results, ledger, snapshot, total, markers, records,
        batch: { root: batchRoot, places: batch, opens } };
}

module.exports = { close, places, terms, table, word, words64, mod, list, zeros, keyLeaf, accountsRoot, restOf,
    ledgerRoot, catalogRoot, snapshotRoot, scoreRoot, grantNote, orderHash, noteLeaf, emptySlot, emptyGrant, MIN_ORDER,
    U64 };
