// Random days that follow each other, for the tests. The keys and amounts are
// made up. A day can jump ahead and a catalog can hold terms the vault would
// refuse, because the relation must hold for them as well.
const { createHash } = require("node:crypto");
const { H, W, FIELD, ORDER, rootOf, depth, point, sign } = require("./crypto.cjs");
const { close, places, terms, orderHash, grantNote, emptySlot, emptyGrant, list, zeros, MIN_ORDER, U64 } =
    require("./day.cjs");
const { sum, vested } = require("./rules.cjs");

function dice(seed) {
    let count = 0;
    const field = () => BigInt("0x" + createHash("sha256").update(`${seed} ${count++}`).digest("hex"));
    const below = n => typeof n === "bigint" ? field() % n : Number(field() % BigInt(n));
    return { field: () => field() % FIELD, below, chance: percent => below(100) < percent,
        pick: items => items[below(items.length)] };
}

const turns = new Map();

// `cases` maps names to orders made by hand: a kind of order and a change to it.
// Each is tried on every day until one allows it and then removed. It gives a day
// of its own next to that day, with no effect on what the vault holds later.
function* story(z, seed, days, cases = new Map()) {
    const { M, N, O, K, R, F, P: DECISIONS, T } = z;
    const { field, below, chance, pick } = dice(seed);
    const B = depth(places(z));
    const secret = () => 1n + below((1n << 251n) - 1n);
    const people = list(M, index => ({ index, nk: field(), epoch: 0n }));
    const fresh = person => {
        person.epoch++;
        person.spend = secret();
        person.view = secret();
        return { index: person.index, B: W("SUBJECT", person.nk), epoch: person.epoch, spend: point(person.spend),
            view: point(person.view), recovery: W("RECOVERY", field()) };
    };
    const vault = { chain: 393402133025997798000961n, vault: 1001n, asset: 1002n, rules: field(), sequence: 1,
        total: 0n, keys: Array(M).fill(null), batches: [], spent: new Set(), stranger: point(secret()),
        ledger: { carry: 0n, residue: 0n, salt: field(), accounts: list(M, () =>
            ({ active: false, B: 0n, key: 0n, cash: 0n, lp: zeros(N), salt: 0n })) } };
    vault.ctx = H("CTX", 1n, vault.chain, vault.vault, vault.asset, vault.rules);
    const grants = [], history = [], queue = [], delayed = [], requests = [];
    let catalog = list(N, () => ({ owner: 0, round: 0, seeder: 0, fee: 0, payback: 0, duration: 800, release: 0,
        phase: 0 }));
    let today = 1, paidOut = 0n, decisions = 0n;

    const append = (batch, opens) => {
        const leaf = vault.batches.push(batch) - 1;
        opens.forEach((grant, place) => grant && grants.push({ grant, spent: false,
            position: BigInt(leaf * 2**B + place) }));
    };
    const owner = grant => people.find(person => W("SUBJECT", person.nk) === grant.B);
    const available = grant => vested(BigInt(today) - grant.day, grant.durations, grant.amounts) - grant.paid;

    function nextCatalog() {
        const taken = new Set();
        catalog = catalog.map(old => {
            const entry = { ...old };
            if (old.phase === 3) Object.assign(entry, { owner: 0, seeder: 0, fee: 0, payback: 0, duration: 800,
                phase: 0 });
            else if (old.phase && chance(8)) entry.phase++;
            return entry;
        });
        for (const entry of catalog) if (entry.owner) taken.add(entry.owner);
        for (const entry of catalog) {
            if (entry.phase || !chance(60)) continue;
            const free = vault.ledger.accounts.flatMap((a, i) => a.active && !taken.has(i + 1) ? [i + 1] : []);
            if (!entry.owner && !free.length) continue;
            entry.owner ||= pick(free);
            taken.add(entry.owner);
            entry.seeder = chance(50) ? entry.owner : pick(vault.ledger.accounts.flatMap((a, i) => a.active ? [i+1] : []));
            entry.fee = chance(12) ? 10000 : 800 + below(1201);
            entry.duration = entry.fee > 2000 ? 125 : 125 + Math.floor(((2000 - entry.fee) * 675 + 600) / 1200);
            entry.payback = below(10001);
            entry.round++;
            entry.phase = 1;
        }
    }

    // An order that should pass, for a member and what they still hold.
    function honest(who, free, number, want) {
        const person = people[who], held = free[who];
        const order = { day: BigInt(today), number, action: 0n, index: BigInt(who), epoch: person.epoch, node: 0n,
            round: 0n, amount: 0n, minimum: 0n, recipient: 0n, note: 0n, terms: 0n };
        const slot = { empty: false, random: field(), order, signer: person, second: null, grant: emptyGrant(z),
            position: 0n, nk: 0n };
        const at = n => Object.assign(order, { node: BigInt(n), round: BigInt(catalog[n].round),
            terms: terms(catalog[n], n) });
        const some = (max, least = 1n) => max < least ? least : chance(30) ? max : least + below(max - least + 1n);
        const backing = n => sum(vault.ledger.accounts.map(a => a.lp[n]));
        const mine = grants.filter(item => !item.spent && item.grant.B === W("SUBJECT", person.nk)
            && available(item.grant) > 0n);
        const seedable = catalog.flatMap((e, n) => e.phase === 1 && e.seeder === who + 1 && !backing(n) ? [n] : []);
        const enterable = catalog.flatMap((e, n) => e.phase === 1 && backing(n) ? [n] : []);
        const stocked = held.lp.flatMap((x, n) => x ? [n] : []);
        const others = vault.ledger.accounts.flatMap((a, i) => a.active ? [i] : []);
        const kinds = [];
        if (seedable.length && held.cash >= MIN_ORDER) kinds.push(1, 1, 1);
        if (enterable.length && held.cash >= MIN_ORDER) kinds.push(2, 2);
        if (stocked.length) kinds.push(3);
        if (stocked.some(n => held.lp[n] >= MIN_ORDER)) kinds.push(4, 4);
        if (mine.length) kinds.push(5, 5);
        if (held.cash || !kinds.length && !want) kinds.push(6);
        if (want && !kinds.includes(want)) return null;
        const kind = want ?? pick(kinds);
        order.action = BigInt(kind);
        if (kind === 1 || kind === 2) {
            at(pick(kind === 1 ? seedable : enterable));
            order.amount = some(held.cash, MIN_ORDER);
            const fee = kind === 2 ? order.amount * BigInt(catalog[order.node].fee) / 10000n : 0n;
            order.minimum = chance(50) ? order.amount - fee : 0n;
            if (kind === 1) order.recipient = BigInt(catalog[order.node].owner - 1);
        } else if (kind === 3) {
            at(pick(stocked));
            order.amount = some(held.lp[order.node]);
        } else if (kind === 4) {
            at(pick(stocked.filter(n => held.lp[n] >= MIN_ORDER)));
            order.amount = some(held.lp[order.node], MIN_ORDER);
            order.recipient = BigInt(pick(others));
        } else if (kind === 5) {
            const { grant, position } = pick(mine);
            Object.assign(slot, { grant: structuredClone(grant), position, nk: person.nk });
            order.note = grantNote(vault.ctx, grant);
            order.amount = some(available(grant));
        } else {
            order.amount = some(held.cash);
            order.recipient = 2000n + below(1n << 200n);
        }
        if (kind === 1 || kind === 4) slot.second = people[order.recipient];
        return slot;
    }

    // One thing wrong with an order. The members then sign the wrong order.
    function spoil(slot, free, s) {
        const { order } = slot, wrong = [FIELD - 1n, U64, below(1n << 200n)];
        const other = people[(Number(order.index) + 1 + below(M - 1)) % M];
        const inactive = people.filter(person => !vault.ledger.accounts[person.index].active);
        const idle = (inactive.find(person => person.epoch) ?? inactive[0])?.index ?? -1;
        const ways = [
            () => { order.action = pick([0n, 7n, ...wrong]); },
            () => { order.index = pick([BigInt(M), 128n, 129n, 255n, ...wrong]); },
            () => { if (idle >= 0) Object.assign(order, { index: BigInt(idle), epoch: people[idle].epoch });
                if (idle >= 0 && people[idle].epoch) slot.signer = people[idle]; },
            () => { order.epoch = pick([order.epoch + 1n, 0n, ...wrong]); },
            () => { slot.signer = other; },
            () => { slot.damage = ([x, y, S]) => pick([zeros(3), [x, y, S + 1n], [x, y, S + ORDER], [0n, 1n, S],
                [0n, FIELD - 1n, 0n], wrong, [7n, y, S]]); },
            () => { order.day += pick([1n, -1n]); },
            () => { order.number = pick([0n, ...wrong]); },
            () => { order.amount = pick([0n, 1n, MIN_ORDER - 1n, ...wrong]); },
            () => { const held = free[order.index];
                if (order.action === 3n || order.action === 4n) order.amount = held.lp[order.node] + 1n;
                else if (order.action !== 5n) order.amount = held.cash + 1n;
                else order.amount = available(slot.grant) + 1n; },
            () => { order.minimum = pick([order.amount + 1n, order.amount || 1n, ...wrong]); },
            () => { order.node = pick([BigInt(N), order.node + 1n, ...wrong]); },
            () => { order.round += 1n; },
            () => { order.terms += 1n; },
            () => { order.recipient = pick([0n, 1n, BigInt(M), 128n, 1n << 251n, vault.vault, vault.asset, order.index,
                BigInt(other.index), ...wrong]);
                if (order.recipient < BigInt(M) && people[order.recipient].epoch) slot.second = people[order.recipient]; },
            () => { slot.damageSecond = true; },
            () => { order.note += 1n; },
            () => { slot.position = pick([slot.position + 1n, 0n, 1n << BigInt(B + T), (1n << BigInt(B + T)) - 1n,
                ...wrong]); },
            () => { slot.nk = other.nk; },
            () => { if (!grants.length) return;
                const { grant, position } = pick(grants);
                Object.assign(slot, { grant: structuredClone(grant), position, nk: owner(grant).nk });
                const max = available(grant);
                Object.assign(order, { action: 5n, note: grantNote(vault.ctx, grant), amount: max > 0n ? max : 1n,
                    node: 0n, round: 0n, minimum: 0n, terms: 0n, recipient: 0n }); },
            () => { const name = pick(["paid", "day", "settlement", "salt"]);
                slot.grant[name] += 1n;
                if (chance(50)) order.note = grantNote(vault.ctx, slot.grant); },
            () => { slot.grant.amounts[below(N + 1)] += pick([1000n, ...wrong]);
                slot.grant.durations[below(N + 1)] = pick([0n, 1n, ...wrong]);
                slot.grant = { ...slot.grant, amounts: slot.grant.amounts.map(x => x % FIELD) };
                order.note = grantNote(vault.ctx, slot.grant); },
        ];
        // Wrong in the way that matters for this action, with all else right.
        const point = to => {
            order.recipient = BigInt(to);
            slot.second = people[to];
        };
        const round = () => { // any node, whoever may use it
            const n = below(N);
            const held = free[order.index];
            Object.assign(order, { action: BigInt(pick([1, 1, 2])), node: BigInt(n), round: BigInt(catalog[n].round),
                terms: terms(catalog[n], n), minimum: 0n, note: 0n, amount: held.cash > MIN_ORDER ? held.cash : MIN_ORDER,
                recipient: 0n });
            if (order.action === 1n && catalog[n].owner) point(catalog[n].owner - 1);
        };
        const less = () => { order.minimum = order.amount + 1n; };
        const stale = () => { order.number = 0n; };
        const gone = () => Object.assign(order, { node: BigInt(N), round: 0n, terms: 0n });
        const ended = () => { // an entry after the round has closed
            const n = catalog.findIndex(entry => entry.phase > 1);
            if (n >= 0) Object.assign(order, { action: 2n, node: BigInt(n), round: BigInt(catalog[n].round),
                terms: terms(catalog[n], n), minimum: 0n, recipient: 0n, note: 0n });
        };
        const aimed = {
            1: [ended, round, () => { slot.damageSecond = true; }, () => point(other.index), less, stale, () => {
                order.round += 1n; }, () => { order.terms += 1n; }, () => idle >= 0 && point(idle)],
            2: [ended, round, () => { order.round += 1n; }, gone, less, stale, () => { order.recipient = 1n; }],
            3: [() => { order.recipient = 1n; }, round, gone, stale, () => { order.round += 1n; }],
            4: [gone, () => { slot.damageSecond = true; }, () => idle >= 0 && point(idle), () => { order.terms += 1n; }],
            5: [() => { order.recipient = 1n; }, () => { order.note += 1n; }, () => { slot.position = pick([1n << BigInt(B + T), (1n << BigInt(B + T)) - 1n]); }, () => {
                const old = grants.filter(item => item.spent && available(item.grant) > 0n);
                if (!old.length) return;
                const { grant, position } = pick(old), by = owner(grant);
                Object.assign(slot, { grant: structuredClone(grant), position, nk: by.nk, signer: by });
                Object.assign(order, { note: grantNote(vault.ctx, grant), index: BigInt(by.index), epoch: by.epoch,
                    amount: 1n, number: BigInt(s + 1) * 100n });
            }],
            6: [() => { order.recipient = pick([0n, 1n << 251n, vault.vault, vault.asset]); }, round, ended],
        }[order.action];
        // Taken in turn, so that a few hundred orders reach every one.
        const kind = chance(60) && aimed ? order.action : 0n, turn = turns.get(kind) ?? 0;
        turns.set(kind, turn + 1);
        const choice = kind ? aimed : ways;
        choice[turn % choice.length]();
        for (const name in order) order[name] = ((order[name] % FIELD) + FIELD) % FIELD;
    }

    const seal = slot => {
        const hash = orderHash(vault.ctx, slot.order);
        const by = person => person?.spend ? sign(person.spend, hash) : zeros(3);
        let first = by(slot.signer);
        if (slot.damage) first = slot.damage(first);
        slot.signatures = [first, slot.second && !slot.damageSecond ? by(slot.second) : zeros(3)];
        return { empty: false, random: slot.random, order: slot.order, signatures: slot.signatures, grant: slot.grant,
            position: slot.position, nk: slot.nk };
    };

    function* byHand(day) {
        const accounts = vault.ledger.accounts, able = people.filter(person => accounts[person.index].active);
        for (const [name, { action, change, twice }] of cases) {
            for (const { index } of able) {
                const slot = honest(index, accounts, 1n, action);
                if (!slot) continue;
                // What a change can look at, and also change.
                const own = structuredClone(vault), today = structuredClone(day), account = accounts[index];
                const scene = { vault: own, day: today, catalog: today.catalog, account, people, grants, available, owner,
                    others: able.filter(person => person.index !== index), terms: n => terms(today.catalog[n], n),
                    backed: n => accounts.some(a => a.lp[n]),
                    // In the key tree, and not active yet.
                    waiting: people.filter(person => person.epoch && !accounts[person.index].active) };
                if (change?.(slot.order, slot, scene) === false) continue;
                const again = twice && { ...slot, order: { ...slot.order, number: 2n }, random: field() };
                today.slots = [seal(slot), ...(again ? [seal(again)] : [])];
                while (today.slots.length < O) today.slots.push(emptySlot(z, field()));
                cases.delete(name);
                yield { name, vault: own, day: today, result: close(z, own, today) };
                break;
            }
        }
    }

    function orders() {
        const free = structuredClone(vault.ledger.accounts), numbers = Array(M).fill(0n), slots = [];
        const able = free.flatMap((a, i) => a.active ? [i] : []);
        let last;
        for (let s = 0; s < O; s++) {
            if (!able.length || chance(6)) {
                slots.push(emptySlot(z, field()));
                continue;
            }
            let slot;
            if (last && chance(25)) { // the same again, under a new number or not
                slot = structuredClone({ ...last, damage: undefined });
                slot.signer = last.signer;
                slot.second = last.second;
                slot.random = field();
                if (chance(80)) slot.order.number = (slot.order.number + 1n) % FIELD;
            } else {
                const who = pick(able);
                numbers[who] += 1n + below(5n);
                slot = honest(who, free, numbers[who]);
                if (chance(50)) spoil(slot, free, s);
            }
            last = slot;
            const { action, index, amount, node } = slot.order, held = free[index];
            if (held && [1n, 2n, 6n].includes(action) && held.cash >= amount) held.cash -= amount;
            if (held && [3n, 4n].includes(action) && held.lp[node] >= amount) held.lp[node] -= amount;
            slots.push(seal(slot));
        }
        return slots;
    }

    for (let count = 0; count < days; count++) {
        const accounts = vault.ledger.accounts;
        nextCatalog();
        for (const person of people) {
            const waiting = [...queue, ...delayed].some(entry => entry.index === person.index);
            if (waiting || !(person.epoch ? accounts[person.index].active && chance(12) : chance(35))) continue;
            vault.keys[person.index] = fresh(person);
            // The last member waits: in the key tree, and not active for days, unlike the others.
            if (person.index === M - 1 && person.epoch === 1n) delayed.push(vault.keys[person.index]);
            else queue.push(vault.keys[person.index]);
        }
        if (delayed.length && count >= 8) queue.push(delayed.pop());
        for (const person of people) {
            const waiting = requests.some(entry => entry.index === person.index);
            if (!waiting && accounts[person.index].active && chance(3)) {
                requests.push({ index: person.index, destination: 3000n + below(1n << 100n) });
            }
        }
        const slotsOf = (from, size) => list(size, () => from.shift() ?? null);
        const deposit = () => {
            const person = pick(people), key = W("SUBJECT", person.nk), salt = field(), open = chance(85);
            return { amount: chance(10) ? 1n : 100000n + below(1n << 34n), B: key, salt, open,
                target: open ? W("CREDIT", key, salt) : field() };
        };
        const missed = chance(10);
        const settle = list(DECISIONS, () => {
            const waiting = history.filter(item => !item.settled);
            const late = history.filter(item => item.settled);
            const correct = late.length && chance(20);
            if (!correct && (!waiting.length || chance(20))) return null;
            const item = correct ? pick(late) : waiting[0];
            item.settled = true;
            return { number: decisions++, day: BigInt(item.snapshot.day), type: correct ? 1n : 0n, snapshot: item.snapshot,
                correction: correct ? below(1n << 30n) : 0n, basis: field(), salt: field(),
                points: list(M, () => chance(65) ? below(1n << 32n) : 0n) };
        });
        const day = { day: today, missed, funding: chance(80) ? below(1n << 34n) : 0n, catalog: structuredClone(catalog),
            slots: missed ? list(O, () => emptySlot(z, field())) : orders(), fillers: list(O, field),
            forced: slotsOf(requests, F), decisions: settle, refresh: slotsOf(queue, R), exchange: list(R, secret),
            deposits: list(K, () => chance(75) ? deposit() : null), attempt: field(), snapshotSalt: field(),
            restSalt: field(), unused: list(places(z), field) };
        if (!missed) yield* byHand(day);
        const at = structuredClone(vault);
        const result = close(z, vault, day);

        // What the vault keeps, and what a member learns.
        const spent = new Set(vault.spent);
        for (const marker of result.markers) vault.spent.add(marker);
        for (const item of grants) {
            const marker = W("MARK", owner(item.grant).nk, grantNote(vault.ctx, item.grant));
            if (!spent.has(marker) && result.results.some((r, s) => r.accepted && result.markers[s] === marker)) {
                item.spent = true;
            }
        }
        vault.ledger = result.ledger;
        vault.total = result.total;
        append({ root: result.batch.root, places: result.batch.places }, result.batch.opens);
        history.push({ snapshot: result.snapshot, settled: false });
        vault.sequence++;

        // A member collects rewards directly, which leaves a remainder batch.
        const open = grants.filter(item => !item.spent && available(item.grant) > 0n);
        if (open.length && chance(15)) {
            const item = pick(open), amount = 1n + below(available(item.grant));
            item.spent = true;
            const { nk } = owner(item.grant), marker = W("MARK", nk, grantNote(vault.ctx, item.grant));
            vault.spent.add(marker);
            const grant = { ...item.grant, paid: item.grant.paid + amount, salt: W("SALT-REST", nk, marker) };
            const left = [grantNote(vault.ctx, grant)];
            append({ exit: true, root: rootOf(left, B), places: left }, [grant]);
            paidOut += amount;
        }

        // Every unit of the total is held somewhere.
        const held = sum(vault.ledger.accounts.map(a => a.cash + sum(a.lp))) + vault.ledger.carry + vault.ledger.residue
            + sum(history.filter(item => !item.settled).map(item => item.snapshot.pot))
            + sum(grants.filter(item => !item.spent).map(({ grant }) => sum(grant.amounts) - grant.paid)) + paidOut;
        if (held !== vault.total) throw new Error(`day ${today} loses ${vault.total - held}`);
        yield { vault: at, day, result };
        today += chance(20) ? 1 + below(120) : 1;
    }
}

module.exports = { story, dice };
