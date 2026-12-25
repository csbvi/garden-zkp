"""Compares the Rust model with `reference.py` on random histories.

    python3 -B assurance/histories.py MODEL [--histories N] [--first N] [--faults]

MODEL is the built `vault-model`. With --faults, every deliberate mistake in the
reference has to be found instead.
"""
import argparse
import json
import subprocess
import sys
import types
from collections import Counter
from pathlib import Path
from random import Random

SOURCE = (Path(__file__).resolve().parent / "reference.py").read_text()

# Name, correct text and mistaken text.
FAULTS = [
    ("a late decision uses the last catalog",
     'day = self.days[d["day"]]\n', 'day = self.days[d["day"]]._replace(catalog=self.catalog)\n'),
    ("an owner without backing loses the payback",
     "// 10000 if backing else 0", "// 10000 if node is not None else 0"),
    ("every round shares a fifth with its backers", "day.catalog[node].payback // 10000", "2000 // 10000"),
    ("an owner's own share always vests over 800 days",
     "durations[member][-1] = day.catalog[node].duration", "pass"),
    ("inactive positions keep their points",
     'points = [p if a else 0 for p, a in zip(d["points"], day.accounts)]', 'points = d["points"]'),
    ("rewards use the closing LP",
     "Day(opening, self.catalog, funding", "Day([a and list(a) for a in self.accounts], self.catalog, funding"),
    ("phase 3 loses one unit", "account[0] += account[1 + node]\n", "account[0] += max(0, account[1 + node] - 1)\n"),
    ("the remainder of a payback goes to the carry", "self.residue += residue\n", "self.carry += residue\n"),
    ("an exit does not count as paid out", "        self.paid_out += amount\n        return paid", "        return paid"),
    ("availability can be negative",
     "return max(0, self.vested(ended) - self.paid)", "return self.vested(ended) - self.paid"),
    ("a deposit needs a member from before today",
     "credited = member is not None and self.active(member)",
     "credited = member is not None and self.active(member) and member not in enrol"),
    ("a seed does not need the owner",
     "if action == SEED and not (agreed and entry.owner == to + 1):", "if action == SEED and False:"),
    ("a node with backers can be seeded", "!= who + 1 or backed or", "!= who + 1 or"),
    ("a second seed is accepted the same day", "or backed or node in seeded)", "or backed)"),
    ("claimed cash can be spent the same day",
     "mine[0] += amount\n                claimed", "mine[0] += amount\n                free[0] += amount\n                claimed"),
    ("a note can be claimed twice in one close", ' or o["note"] in claimed', ""),
    ("the balance is checked before the recipient",
     "if action in (ENTER, REDEEM, CLAIM) and to:\n            return 6",
     "if action in (ENTER, REDEEM, CLAIM) and to:\n"
     "            return 7 if action == ENTER and amount > spendable[who][0] else 6"),
    ("a node keeps its owner after phase 3", "vacant(e.node, 0, e.round) if", "vacant(e.node, e.owner, e.round) if"),
    ("vesting counts the earning day", "ended - self.day - 1)", "ended - self.day)"),
    ("the remainder of a fee is lost", "self.residue += pool - sum(s[node] for s in shares)", "pass"),
    ("a correction can be funded for an unsettled day", 'need(day in self.settled, "day is not settled")', "pass"),
]


def load(source):
    module = types.ModuleType("reference")
    exec(compile(source, "reference.py", "exec"), module.__dict__)
    return module


class History:
    """One random history. The reference guides it so that most orders make sense."""

    def __init__(self, rules, seed, counts):
        self.random = r = Random(seed)
        self.rules, self.counts = rules, counts
        self.nodes = r.choice([1, 2, 3, 8])
        self.members = r.randint(self.nodes + 1, self.nodes + 5)
        self.big = r.choice([50, 1000, 10**6, 10**12])
        self.min_order = r.choice([1, 5])
        self.book = rules.Reference(self.members, self.nodes, self.min_order, closing_days=2)
        self.steps, self.expected = [], []
        self.number = self.decision = 0
        self.joins = [0 if i <= self.members // 2 else r.randint(1, 9) for i in range(self.members)]
        self.run()

    def do(self, step, **values):
        """Runs a step on the reference and records it for the model."""
        self.steps.append({"do": step, **values})
        try:
            result = getattr(self.book, step)(**values)
        except self.rules.Refused as why:
            self.counts[f"refused {step}: {why}"] += 1
            result = "refused"
        self.expected.append({"result": result, "state": self.book.state()})
        return result

    def publish(self):
        r, rules = self.random, self.rules
        catalog, closing = self.book.yesterday
        members = [m + 1 for m in range(self.members) if self.book.active(m)]
        if r.random() < 0.05:
            old = r.choice(catalog)
            self.do("publish", entries=[r.choice([
                old._replace(fee=old.fee + 1, phase=1), old._replace(payback=old.payback + 1, phase=1), old._replace(phase=3), old._replace(release=1),
                old._replace(round=old.round + 1, phase=0), old._replace(owner=r.randint(0, self.members))])])
        taken = {e.owner for e in catalog if e.owner and e.phase != 3}
        entries = []
        for old in catalog:
            free = [m for m in members if m not in taken]
            fee, payback = r.randint(800, 2000), r.randint(1000, 5000)
            seeder, new = r.choice(members or [0]), None
            if old.phase == 0 and r.random() < 0.5 and (free or old.owner):
                if r.random() < 0.3:
                    new = rules.vacant(old.node, r.choice(free or [old.owner]), old.round)
                else:
                    owner = old.owner or r.choice(free)
                    new = rules.opened(old.node, owner, old.round + r.randint(1, 3), seeder, fee, payback)
                taken.discard(old.owner)
            elif old.phase == 1 and r.random() < 0.12:
                new = old._replace(phase=2)
            elif old.phase == 2 and closing[old.node] >= 2 and r.random() < 0.5:
                new = old._replace(phase=3)
            elif old.phase == 3 and old.owner not in taken and r.random() < 0.3:
                new = rules.opened(old.node, old.owner, old.round + 1, seeder, fee, payback)
            if new:
                taken.add(new.owner)
                entries.append(new)
                self.counts[f"phase {old.phase} to {new.phase}"] += 1
        if self.do("publish", entries=entries) == "refused":
            self.do("publish", entries=[])

    def order(self, day):
        r, book, rules = self.random, self.book, self.rules
        members = [m for m in range(self.members) if book.active(m)]
        cash = lambda m: book.accounts[m][0]
        who, node = r.choice(members), r.randrange(self.nodes)
        action = r.choice([1, 1, 2, 2, 2, 3, 4, 5, 5, 6])
        backing = [sum(a[1 + n] for a in book.accounts if a) for n in range(self.nodes)]
        if action in (1, 2) and r.random() < 0.8:
            fit = [e for e in book.catalog if e.phase == 1 and (backing[e.node] > 0) == (action == 2)]
            if fit:
                entry = r.choice(fit)
                node = entry.node
                who = entry.seeder - 1 if action == 1 else max(members, key=lambda m: cash(m) * r.random())
        if action in (3, 4) and r.random() < 0.7:
            held = [(m, n) for m in members for n in range(self.nodes) if book.accounts[m][1 + n]]
            who, node = r.choice(held or [(who, node)])
        entry, note, to, minimum = book.catalog[node], None, 0, 0
        notes = [k for k, n in book.notes.items() if n.left()] if action == 5 else []
        if notes:
            note = r.choice(notes)
            who, most = book.notes[note].member, book.notes[note].available(day + 1)
            amount = max(1, r.choice([most, most, most + 1, r.randint(0, max(0, most))]))
        else:
            action = 6 if action == 5 else action
            most = max(1, book.accounts[who][1 + node] if action in (3, 4) else cash(who))
            amount = r.choice([most, r.randint(1, most), r.randint(1, most), r.randint(1, self.big)])
        if action == 1:
            to, minimum = max(0, entry.owner - 1), r.choice([0, amount])
        elif action == 2:
            minimum = r.choice([0, 0, 0, amount - amount * entry.fee // 10000, amount])
        elif action == 4:
            to = r.randrange(self.members)
        elif action == 6:
            to = r.randint(1, 1000)
        placed = action <= 4
        self.number += 1
        order = {
            "day": day, "number": self.number, "action": action, "index": who, "node": node if placed else 0,
            "round": entry.round if placed else 0, "amount": amount, "minimum": minimum, "recipient": to,
            "note": note, "terms": placed, "signed": True, "cosigned": r.random() < 0.85,
        }
        # A few orders are wrong in one place or more.
        while r.random() < 0.12:
            name, value = r.choice([
                ("day", day + 1), ("day", max(0, day - 1)), ("number", 0), ("number", max(1, self.number - 5)),
                ("number", 2**64), ("action", 0), ("action", 7), ("index", self.members), ("signed", False),
                ("index", r.randrange(self.members)), ("node", self.nodes), ("node", r.randrange(self.nodes)),
                ("round", entry.round + 1), ("amount", 0), ("amount", 2**64), ("minimum", 1), ("minimum", 2**64),
                ("recipient", 0), ("recipient", r.randrange(self.members)), ("recipient", rules.ASSET),
                ("recipient", rules.VAULT), ("recipient", 2**251), ("terms", not order["terms"]),
                ("note", "none:0:0"), ("amount", self.big * 10),
            ])
            order[name] = value
        return order

    def orders(self, day):
        """Up to eight slots. Some try to use the result of an earlier one."""
        r, out = self.random, []
        for _ in range(r.randint(0, 8)):
            order = self.order(day) if r.random() < 0.9 else None
            source = r.choice(out or [None])
            if source and source["action"] in (3, 5) and self.book.active(source["index"]) and r.random() < 0.4:
                # Spend cash received today, or claim the same note again.
                self.number += 1
                order = {**source, "number": self.number}
                if source["action"] == 3 or r.random() < 0.6:
                    cash = self.book.accounts[source["index"]][0]
                    order.update(action=6, amount=cash + r.randint(0, min(source["amount"], self.big)), node=0,
                                 round=0, minimum=0, recipient=r.randint(1, 1000), note=None, terms=False)
            elif order and order["action"] == 2 and r.random() < 0.05:
                order.update(recipient=1, amount=self.big * 100)
            out.append(order)
        return out

    def decide(self, day, correction=None):
        r, points = self.random, [0] * self.members
        kind = r.choice("zoeeurrr")
        if kind == "o":
            points[r.randrange(self.members)] = r.randint(1, 9)
        elif kind == "e":
            points = [1] * self.members
        elif kind == "u":
            points = [r.choice([0, r.randrange(2**32)]) for _ in points]
        elif kind == "r":
            points = [r.randint(0, 5) for _ in points]
        self.decision += 1
        return {"number": self.decision - 1, "day": day, "correction": correction, "points": points}

    def collect(self, ended, member=None):
        """One exit over several notes of a member, sometimes for too much."""
        r, book = self.random, self.book
        member = r.randrange(self.members) if member is None else member
        names = [k for k, n in book.notes.items() if n.member == member and n.left()]
        r.shuffle(names)
        names = names[:r.randint(1, 8)]
        most = max(0, sum(book.notes[n].available(ended) for n in names))
        if names:
            amount = r.choice([most, most, r.randint(0, most), most + 1])
            self.do("exit_notes", names=names, amount=amount, ended=ended)

    def run(self):
        r, book, counts = self.random, self.book, self.counts
        waiting, forced = [], []  # decisions with the day they arrive, and the exit queue
        length = r.randint(4, 40)
        for day in range(length):
            self.publish()
            for _ in range(r.choice([0, 0, 1, 2])):
                self.collect(day)
            unsettled = [d for d in range(day + 1) if d not in book.settled]
            if r.random() < 0.05:
                self.do("fund_correction", number=self.decision + 1000, day=r.choice(unsettled), amount=5)
            enrol = [m for m in range(self.members) if self.joins[m] == day]
            deposits = []
            for _ in range(r.choice([0, 1, 2, 4]) if day else 12):
                member = r.choice(enrol) if enrol and r.random() < 0.3 else r.randrange(self.members)
                deposits.append([r.randint(1, self.big), member if r.random() < 0.9 else None])
            forced += [m for m in range(self.members) if book.active(m) and m not in forced and r.random() < 0.03]
            served = forced[:r.choice([1, 2, 19])]
            forced = forced[len(served):]
            ready = [d for due, d in waiting if due <= day][:r.choice([0, 1, 2, 2])]
            waiting = [(due, d) for due, d in waiting if d not in ready]
            missed = r.random() < 0.1 or not any(book.accounts)
            orders = [] if missed else self.orders(day)
            values = dict(funding=r.choice([0, 0, 1, 7, self.big, r.randint(1, self.big)]), orders=orders,
                          forced=served, decisions=ready, enrol=enrol, deposits=deposits)
            if r.random() < 0.03:
                early = {"number": self.decision, "day": day + 1, "correction": None, "points": [1] * self.members}
                self.do("close", **{**values, "decisions": [early]})
            result = self.do("close", **values)
            counts["closes"] += 1
            counts["forced exits"] += len(served)
            counts["awards"] += len(ready)
            for order, reason in zip(orders, result["reasons"]):
                if order:
                    counts[f"action {order['action']}, reason {reason}"] += 1
            if r.random() < 0.3:
                # The evening after the close, before the day has ended.
                claims = [o["index"] for o, x in zip(orders, result["reasons"]) if o and o["action"] == 5 and x == 0]
                self.collect(day, r.choice(claims) if claims else None)
            # Decisions settle in the order of their numbers. Some arrive late.
            latest = waiting[-1][0] if waiting else 0
            waiting.append((max(latest, day + r.choice([1, 1, 1, 2, 5])), self.decide(day)))
            if book.settled and r.random() < 0.2:
                d = self.decide(r.choice(sorted(book.settled)), r.randint(1, self.big))
                self.do("fund_correction", number=d["number"], day=d["day"], amount=d["correction"])
                waiting.append((waiting[-1][0], d))

        self.publish()
        self.do("freeze", funding=r.choice([0, 5, r.randint(1, self.big)]))
        if book.settled:
            self.do("fund_correction", number=self.decision + 1000, day=min(book.settled), amount=5)
        late = [d for _, d in waiting]
        if r.random() < 0.7:
            late.append(self.decide(length))
        else:
            self.do("refund")
        r.shuffle(late)
        ended = length
        for _ in range(3 * len(late) + 2 * self.members):
            ended += r.choice([0, 0, 1, 20, 90])
            kind = r.choice(["late", "late", "account", "balance", "notes"])
            if kind == "late" and late:
                decision = late.pop(0)
                if self.do("late", d=decision) == "refused":
                    late.append(decision)
                else:
                    counts["late awards"] += 1
            elif kind == "account":
                member = r.randrange(self.members)
                value = sum(book.accounts[member] or [0])
                self.do("exit_account", member=member, amount=r.choice([value, r.randint(0, value), value + 1]))
            elif kind == "balance" and book.balances:
                name = r.choice(sorted(book.balances))
                most = book.balances[name]
                self.do("exit_balance", name=name, amount=r.choice([most, r.randint(0, most), most + 1]))
            else:
                self.collect(ended)
        # Everybody leaves once everything has vested.
        ended += 900
        for member in range(self.members):
            value = sum(book.accounts[member] or [0])
            if value:
                self.do("exit_account", member=member, amount=value)
        for name, most in list(book.balances.items()):
            if most:
                self.do("exit_balance", name=name, amount=most)
        for member in range(self.members):
            names = [k for k, n in book.notes.items() if n.member == member and n.left()]
            for i in range(0, len(names), 8):
                part = names[i:i + 8]
                self.do("exit_notes", names=part, amount=sum(book.notes[n].left() for n in part), ended=ended)
        final = book.state()
        assert not any(map(sum, filter(None, final["accounts"]))) and final["values"][5:7] == [0, 0], "not empty"
        counts["histories"] += 1

    def line(self):
        shape = {"members": self.members, "nodes": self.nodes, "min_order": self.min_order, "closing_days": 2}
        # An order can hold any number, so its fields travel as text.
        text = lambda o: o and {k: str(v) if type(v) is int else v for k, v in o.items()}
        steps = [{**s, "orders": [text(o) for o in s["orders"]]} if "orders" in s else s for s in self.steps]
        return json.dumps({"shape": shape, "steps": steps})


def compare(model, rules, seeds, counts):
    """The number of histories that differ, and the first difference."""
    histories, broken, first = [], 0, None
    for seed in seeds:
        try:
            histories.append((seed, History(rules, seed, counts)))
        except (AssertionError, ArithmeticError, LookupError, TypeError, ValueError) as error:
            # A mistaken reference can also fail its own checks.
            broken += 1
            first = first or f"history {seed}: the reference failed: {type(error).__name__} {error}"
    text = "".join(h.line() + "\n" for _, h in histories)
    run = subprocess.run([model, "replay"], input=text, capture_output=True, text=True)
    lines = run.stdout.splitlines()
    if run.returncode or len(lines) != len(histories):
        raise SystemExit(f"the model stopped: {run.stderr[-2000:]}")
    for (seed, history), line in zip(histories, lines):
        observed, expected = json.loads(line), json.loads(json.dumps(history.expected))
        counts["steps"] += len(expected)
        for e in expected:
            counts["amounts"] += len(e["state"]["values"]) + sum(map(len, filter(None, e["state"]["accounts"])))
            if isinstance(e["result"], dict):
                counts["amounts"] += sum(len(note[3]) for note in e["result"]["notes"])
        if observed != expected:
            broken += 1
            at = next(i for i, (a, b) in enumerate(zip(observed, expected)) if a != b)
            show = lambda x: json.dumps(x)[:900]
            first = first or (f"history {seed}, step {at}: {show(history.steps[at])}\n"
                              f"  model     {show(observed[at])}\n  reference {show(expected[at])}")
    return broken, first


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("model")
    parser.add_argument("--histories", type=int, default=300)
    parser.add_argument("--first", type=int, default=0)
    parser.add_argument("--faults", action="store_true")
    options = parser.parse_args()
    seeds = range(options.first, options.first + options.histories)
    if options.faults:
        missed = 0
        for name, right, wrong in FAULTS:
            assert SOURCE.count(right) == 1, f"{name}: the text occurs {SOURCE.count(right)} times"
            broken, _ = compare(options.model, load(SOURCE.replace(right, wrong)), seeds, Counter())
            print(f"{broken:5} of {len(seeds)} histories find: {name}")
            missed += not broken
        print(f"{len(FAULTS) - missed} of {len(FAULTS)} deliberate faults found")
        sys.exit(missed > 0)
    counts, broken = Counter(), 0
    for start in range(0, len(seeds), 100):
        broken, first = compare(options.model, load(SOURCE), seeds[start:start + 100], counts)
        if broken:
            print(first)
            break
    print(json.dumps(dict(sorted(counts.items())), indent=1))
    print(f"{counts['histories']} histories, {counts['steps']} steps, {counts['amounts']} amounts, {broken} mismatches")
    sys.exit(broken > 0)


if __name__ == "__main__":
    main()
