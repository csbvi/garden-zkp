"""The money rules of protocol version 1, written from the specification alone.

Nothing here comes from the Rust model. Members, nodes and days count from 0.
Refused operations raise `Refused` and change nothing.
"""
from collections import namedtuple

BOUND = 2**64
VAULT, ASSET = 1_000_001, 1_000_002  # stand-ins for two addresses
SEED, ENTER, REDEEM, TRANSFER, CLAIM, WITHDRAW = range(1, 7)
Entry = namedtuple("Entry", "node owner round seeder fee payback duration release phase")
Day = namedtuple("Day", "accounts catalog pot")


class Refused(Exception):
    pass


def need(condition, why):
    if not condition:
        raise Refused(why)


def vacant(node, owner=0, round=0):
    return Entry(node, owner, round, 0, 0, 0, 800, 0, 0)


def opened(node, owner, round, seeder, fee, payback):
    # 125 days at 20% and 800 at 8%, rounded to the nearest day.
    return Entry(node, owner, round, seeder, fee, payback, 125 + ((2000 - fee) * 675 + 600) // 1200, 0, 1)


class Note:
    def __init__(self, member, day, settlement, amounts, durations):
        self.member, self.day, self.settlement = member, day, settlement
        self.amounts, self.durations, self.paid = amounts, durations, 0

    def vested(self, ended):
        age = max(0, ended - self.day - 1)
        return sum(a * min(age, t) // t for a, t in zip(self.amounts, self.durations))

    def available(self, ended):
        return max(0, self.vested(ended) - self.paid)

    def left(self):
        return sum(self.amounts) - self.paid


class Reference:
    def __init__(self, members, nodes, min_order=1000, closing_days=30):
        self.members, self.nodes = members, nodes
        self.min_order, self.closing_days = min_order, closing_days
        self.accounts = [None] * members  # [cash, LP of node 0, …]
        self.catalog = [vacant(n) for n in range(nodes)]
        self.closing = [0] * nodes  # catalog days spent in phase 2
        self.yesterday = self.catalog, self.closing
        self.days, self.settled, self.numbers = [], set(), set()
        self.notes, self.balances = {}, {}
        self.corrections = {}  # funded and waiting: number to (day, amount)
        self.carry = self.residue = self.total = self.paid_out = 0
        self.frozen, self.waiting, self.left = None, 0, set()

    def active(self, member):
        return 0 <= member < self.members and self.accounts[member] is not None

    def publish(self, entries):
        """Sets the catalog of the oldest open day."""
        catalog, closing = self.yesterday
        now = [vacant(e.node, 0, e.round) if e.phase == 3 else e for e in catalog]
        for e in entries:
            old = catalog[e.node]
            if e.phase == 0:
                need(old.phase in (0, 3), "phase")
                need(old.phase == 0 or e.owner == 0, "owner")
                need(e == vacant(e.node, e.owner, old.round), "vacant node")
            elif e.phase == 1 and old.phase != 1:
                need(old.phase in (0, 3), "phase")
                need(e.owner and e.seeder and (old.phase == 0 or e.owner == old.owner), "owner")
                need(e.round > old.round and 800 <= e.fee <= 2000, "round")
                need(1000 <= e.payback <= 5000, "payback")
                need(e == opened(e.node, e.owner, e.round, e.seeder, e.fee, e.payback), "terms")
            else:
                need((old.phase, e.phase) in ((1, 1), (1, 2), (2, 2), (2, 3)), "phase")
                need(e.phase != 3 or closing[e.node] >= self.closing_days, "closing days")
                need(e._replace(phase=old.phase) == old, "terms")
            now[e.node] = e
        owners = [e.owner for e in now if e.owner]
        need(len(owners) == len(set(owners)), "one node per owner")
        need(all(self.active(i - 1) for e in now for i in (e.owner, e.seeder) if i), "active")
        self.closing = [c + 1 if e.phase == 2 else 0 for e, c in zip(now, closing)]
        self.catalog = now

    # A close

    def reason(self, o, day, opening, spendable, last, seeded, claimed):
        """The first check that fails, or 0."""
        who, action, amount, node = o["index"], o["action"], o["amount"], o["node"]
        active = lambda m: m < self.members and opening[m] is not None
        if action not in range(1, 7) or not active(who) or not o["signed"]:
            return 1
        if o["day"] != day or not last[who] < o["number"] < BOUND:
            return 2
        entry = self.catalog[node] if node < self.nodes else None
        if not 0 < amount < BOUND or (action in (SEED, ENTER, TRANSFER) and amount < self.min_order):
            return 3
        fee = amount * entry.fee // 10000 if entry and action == ENTER else 0
        if action == ENTER and not 0 < fee < amount:
            return 3
        if o["minimum"] > (amount - fee if action in (SEED, ENTER) else 0):
            return 3
        if action in (SEED, ENTER, REDEEM, TRANSFER):
            if entry is None or o["round"] != entry.round or not o["terms"]:
                return 4
        elif node or o["round"] or o["terms"]:
            return 4
        backed = sum(a[1 + node] for a in opening if a) if entry else 0
        if action == SEED and (entry.phase != 1 or entry.seeder != who + 1 or backed or node in seeded):
            return 5
        if action == ENTER and (entry.phase != 1 or not backed):
            return 5
        to = o["recipient"]
        agreed = active(to) and (to == who or o["cosigned"])
        if action == SEED and not (agreed and entry.owner == to + 1):
            return 6
        if action == TRANSFER and not agreed:
            return 6
        if action in (ENTER, REDEEM, CLAIM) and to:
            return 6
        if action in (SEED, ENTER, WITHDRAW) and amount > spendable[who][0]:
            return 7
        if action in (REDEEM, TRANSFER) and amount > spendable[who][1 + node]:
            return 7
        if action == CLAIM:
            note = self.notes.get(o["note"])
            if note is None or note.member != who or amount > note.available(day + 1) or o["note"] in claimed:
                return 8
        elif o["note"]:
            return 8
        if action == WITHDRAW and (not 0 < to < 2**251 or to in (VAULT, ASSET)):
            return 9
        return 0

    def close(self, funding, orders, forced, decisions, enrol, deposits):
        need(self.frozen is None, "frozen")
        day = len(self.days)
        numbers = sorted(self.numbers)[-1:] + [d["number"] for d in decisions]
        need(numbers == sorted(set(numbers)), "order of decisions")
        settled = set(self.settled)
        for d in decisions:
            need(0 <= d["day"] <= day, "day is not closed")
            self.ready(d, settled)
            settled.add(d["day"])
        need(all(self.active(m) for m in forced), "forced exit")

        opening = [a and list(a) for a in self.accounts]
        spendable = [a and list(a) for a in self.accounts]
        last, seeded, claimed, pools = [0] * self.members, set(), [], [0] * self.nodes
        reasons, tickets = [], 0
        for o in orders:
            if o is None:
                reasons.append(None)
                continue
            r = self.reason(o, day, opening, spendable, last, seeded, claimed)
            reasons.append(r)
            if r:
                continue
            who, action, amount, node = o["index"], o["action"], o["amount"], o["node"]
            mine, free = self.accounts[who], spendable[who]
            last[who] = o["number"]
            if action in (SEED, ENTER):
                fee = amount * self.catalog[node].fee // 10000 if action == ENTER else 0
                mine[0] -= amount
                free[0] -= amount
                mine[1 + node] += amount - fee
                pools[node] += fee
                if action == SEED:
                    seeded.add(node)
            elif action in (REDEEM, TRANSFER):
                mine[1 + node] -= amount
                free[1 + node] -= amount
                if action == REDEEM:
                    mine[0] += amount
                else:
                    self.accounts[o["recipient"]][1 + node] += amount
            elif action == CLAIM:
                mine[0] += amount
                claimed.append(o["note"])
                self.notes[o["note"]].paid += amount
            else:
                mine[0] -= amount
                free[0] -= amount
                tickets += amount

        left = []
        for member in forced:
            left.append(sum(self.accounts[member]))
            self.accounts[member] = [0] * (1 + self.nodes)
        tickets += sum(left)

        for node, entry in enumerate(self.catalog):
            if entry.phase == 3:
                for account in filter(None, self.accounts):
                    account[0] += account[1 + node]
                    account[1 + node] = 0

        shares = [[0] * (self.nodes + 1) for _ in opening]
        for node, pool in enumerate(pools):
            backing = sum(a[1 + node] for a in opening if a)
            for member, account in enumerate(opening):
                if pool and account:
                    shares[member][node] = pool * account[1 + node] // backing
            self.residue += pool - sum(s[node] for s in shares)
        durations = [e.duration for e in self.catalog]
        issued = self.issue(day, 0, opening, shares, [durations + [800]] * self.members)

        self.days.append(Day(opening, self.catalog, funding + self.carry))
        self.carry = 0
        imported = funding
        for d in decisions:
            imported += d["correction"] or 0
            issued += self.settle(d)

        for member in enrol:
            self.accounts[member] = self.accounts[member] or [0] * (1 + self.nodes)
        returned = []
        for amount, member in deposits:
            credited = member is not None and self.active(member)
            returned.append(not credited)
            if credited:
                self.accounts[member][0] += amount
                imported += amount
        self.total += imported - tickets
        self.yesterday = self.catalog, self.closing
        return {"reasons": reasons, "forced": left, "tickets": tickets, "returned": returned, "notes": issued}

    # Awards

    def fund_correction(self, number, day, amount):
        need(self.frozen is None, "frozen")
        need(day in self.settled, "day is not settled")
        need(amount > 0 and number not in self.numbers | set(self.corrections), "correction")
        self.corrections[number] = day, amount

    def ready(self, d, settled):
        """An ordinary decision needs an unsettled day, a correction its money."""
        if d["correction"] is None:
            need(d["day"] not in settled, "settled")
        else:
            need(d["day"] in settled and self.corrections.get(d["number"]) == (d["day"], d["correction"]), "funded")

    def issue(self, day, settlement, accounts, shares, durations):
        out = []
        for member, account in enumerate(accounts):
            if account is not None:
                note = Note(member, day, settlement, shares[member], durations[member])
                self.notes[f"{settlement}:{day}:{member}"] = note
                out.append([member, day, settlement, note.amounts, note.durations])
        return out

    def settle(self, d):
        self.settled.add(d["day"])
        self.corrections.pop(d["number"], None)
        day = self.days[d["day"]]
        return self.award(d, day, day.pot if d["correction"] is None else d["correction"])

    def award(self, d, day, pot):
        self.numbers.add(d["number"])
        points = [p if a else 0 for p, a in zip(d["points"], day.accounts)]
        everyone = sum(points)
        shares = [[0] * (self.nodes + 1) for _ in points]
        durations = [[e.duration for e in day.catalog] + [800] for _ in points]
        node_of = {e.owner - 1: n for n, e in enumerate(day.catalog) if e.owner}
        used = residue = 0
        for member, p in enumerate(points):
            node = node_of.get(member)
            if node is not None:
                durations[member][-1] = day.catalog[node].duration
            gross = pot * p // everyone if everyone else 0
            used += gross
            backing = sum(a[1 + node] for a in day.accounts if a) if node is not None else 0
            payback = gross * day.catalog[node].payback // 10000 if backing else 0
            shares[member][-1] = gross - payback
            if backing:
                parts = [payback * a[1 + node] // backing if a else 0 for a in day.accounts]
                for backer, part in enumerate(parts):
                    shares[backer][node] = part
                residue += payback - sum(parts)
        self.carry += pot - used
        self.residue += residue
        return self.issue(d["day"], d["number"] + 1, day.accounts, shares, durations)

    # After a freeze

    def freeze(self, funding):
        need(self.frozen is None, "frozen")
        accounts = [a and list(a) for a in self.accounts]
        self.frozen, self.waiting = Day(accounts, self.catalog, self.carry), funding

    def late(self, d):
        need(self.frozen is not None, "not frozen")
        need(d["number"] not in self.numbers, "decision number")
        unclosed = len(self.days)
        need(0 <= d["day"] <= unclosed, "day")
        self.ready(d, self.settled)
        if d["day"] < unclosed:
            self.total += d["correction"] or 0
            return self.settle(d)
        self.settled.add(unclosed)
        imported, self.waiting = self.waiting, 0
        self.total += imported
        self.carry -= self.frozen.pot
        return self.award(d, self.frozen, self.frozen.pot + imported)

    def refund(self):
        need(self.frozen is not None, "not frozen")
        amount, self.waiting = self.waiting, 0
        return amount

    # Exits

    def exit_account(self, member, amount):
        need(self.frozen is not None and self.active(member) and member not in self.left, "account")
        value = sum(self.accounts[member])
        need(0 < amount <= value, "amount")
        self.left.add(member)
        self.accounts[member] = [0] * (1 + self.nodes)
        self.balances[f"balance:{member}"] = value - amount
        self.paid_out += amount
        return value - amount

    def exit_balance(self, name, amount):
        need(0 < amount <= self.balances[name], "amount")
        self.balances[name] -= amount
        self.paid_out += amount
        return self.balances[name]

    def exit_notes(self, names, amount, ended):
        available = [self.notes[n].available(ended) for n in names]
        need(0 < len(names) <= 8 and 0 < amount <= sum(available), "amount")
        due, paid = amount, []
        for name, most in zip(names, available):
            taken = min(due, most)
            due -= taken
            self.notes[name].paid += taken
            paid.append(self.notes[name].paid)
        self.paid_out += amount
        return paid

    def state(self):
        """Every balance, after checking that they add up to the total."""
        undecided = sum(d.pot for i, d in enumerate(self.days) if i not in self.settled)
        grants = sum(n.left() for n in self.notes.values())
        balances = sum(self.balances.values())
        waiting = self.waiting + sum(amount for _, amount in self.corrections.values())
        owed = sum(sum(a) for a in self.accounts if a) + grants + balances + undecided
        assert self.total == owed + self.carry + self.residue + self.paid_out, "conservation"
        values = [self.carry, self.residue, self.total, self.paid_out, undecided, grants, balances, waiting]
        assert min(values + [x for a in self.accounts if a for x in a]) >= 0, "negative amount"
        return {"values": values, "accounts": [a and list(a) for a in self.accounts]}
