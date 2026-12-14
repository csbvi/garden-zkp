"""Transparent local checks of possessors, immutable rights and one-time spending."""
from dataclasses import dataclass, replace
from secrets import token_hex

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey

from integration.records import (DAY, PROFILE, canonical, digest, opened, record,
                                 require, sign, uint, verify_score)
from .archive import Archive, identity
from .shares import recover
from poseidon_py.poseidon_hash import poseidon_hash_many


@dataclass(frozen=True)
class Keys:
    spend: Ed25519PrivateKey
    recovery: Ed25519PrivateKey
    view: X25519PrivateKey
    epoch: int = 0


def right(kind, amount, **fields):
    return dict(kind=kind, amount=uint(amount), paid=0, serial=token_hex(16), **fields)


def marker(note):
    serial = uint(int(note['serial'], 16), 256)
    tag = int.from_bytes(b'NULLIFIER', 'big')
    chain = int.from_bytes(PROFILE['chain'].encode(), 'big')
    return poseidon_hash_many([tag, chain, 1, serial % 2**128, serial >> 128])


def authorize(keys, note, amount, to=71):
    return sign(keys.spend, record('exit', epoch=keys.epoch, marker=marker(note), amount=amount, to=to))


def rotation(keys):
    new = replace(keys, epoch=keys.epoch+1, spend=Ed25519PrivateKey.generate(),
                  view=X25519PrivateKey.generate())
    body = record('rotate', epoch=keys.epoch, spend=identity(new.spend.public_key()),
                  view=identity(new.view.public_key()))
    return new, sign(keys.recovery, body)


class Terminal:
    """One bounded rehearsal with a single exit subject (holder 3)."""

    def __init__(self, base, replicas, authority, views, pinned, issuer, treasury, observer, ledger, tickets, budget):
        self.base, self.replicas = base, replicas
        self.roots = {base.root: base}
        self.views = dict(views)
        self.spend_key, self.recovery_key = authority
        self.epoch = 0
        self.pinned, self.issuer, self.treasury = pinned, issuer, treasury
        self.observer, self.unimported = observer, {}
        self.ledger, self.tickets, self.budget = ledger, tickets, budget
        self.carry = self.residue = 0
        self.spent, self.adjustments, self.funding = set(), set(), set()
        self.settled = None
        self.activation = 4 * DAY
        self.due = self.activation + DAY + PROFILE['seconds']['freeze_grace']
        self.frozen = False
        self.time = self.activation

    def custody(self):
        return self.ledger, self.tickets, uint(self.ledger + self.tickets + sum(self.unimported.values()))

    def confirm(self, receipt):
        """Recognize a separately authenticated synthetic receipt before import."""
        item = opened(receipt, self.observer, 'funding')
        ref, value = uint(item['funding']), uint(item['amount'])
        require(item['day'] == 3 and ref > 0 and value > 0)
        require(ref not in self.funding and ref not in self.unimported)
        uint(self.custody()[2]+value)
        self.unimported[ref] = value

    def advance(self, clock):
        require(uint(clock) >= self.time)
        self.time = clock

    def freeze(self, clock):
        require(not self.frozen and uint(clock) >= max(self.time, self.due))
        self.time, self.frozen = clock, True

    def rotate(self, request):
        body = opened(request, self.recovery_key, 'rotate')
        require(self.frozen and body['epoch'] == self.epoch)
        spend = Ed25519PublicKey.from_public_bytes(bytes.fromhex(body['spend']))
        view = X25519PublicKey.from_public_bytes(bytes.fromhex(body['view']))
        require(identity(spend) not in (identity(self.spend_key), identity(self.recovery_key)))
        require(identity(view) != identity(self.views[3]))
        self.epoch += 1
        self.spend_key, self.views[3] = spend, view

    def _append(self, tag, entries, replicas):
        # Never derive the trusted signers from caller input.
        trusted = {identity(k) for k in self.base.authorities}
        require(all(identity(r.public) in trusted for r in replicas))
        core = digest('terminal', [self.base.digest, self.epoch, tag])
        return Archive.publish(core, entries, {i: self.views[i] for i in entries}, replicas,
                               trusted=self.base.authorities)

    def spend(self, package, note, request, clock, *, transfer_ok=True, replicas=None):
        require(uint(clock) >= self.time)
        require(package['who'] == 3)
        tree = fold_package(package)
        require(tree in self.roots)
        contents = self.roots[tree].check(package)
        require(any(canonical(note) == canonical(r) for r in contents['rights']))
        payment = opened(request, self.spend_key, 'exit')
        serial = marker(note)
        require(serial != 0 and payment['epoch'] == self.epoch and payment['marker'] == serial and serial not in self.spent)
        require(uint(payment['to']) > 1)
        x = uint(payment['amount'])
        is_ticket = note['kind'] == 'ticket'
        require(is_ticket or self.frozen)
        if is_ticket:
            require(payment['to'] == note['to'] and x == note['amount'])
        due = note['amount']
        if note['kind'] == 'grant':
            days = max(0, clock - note['start']) // DAY
            due = due * min(days, note['duration']) // note['duration']
        require(0 < x <= due - note['paid'] and x <= (self.tickets if is_ticket else self.ledger))
        child = None
        paid = note['paid']+x
        if paid < note['amount']:
            next_serial = digest('successor', [note['serial'], paid])
            change = dict(note, paid=paid, serial=f'{next_serial:064x}')
            child = self._append(['spend', serial, x, payment['to']], {3: dict(rights=[change])},
                                 self.replicas if replicas is None else replicas)
        # A rejected transfer may leave an unreferenced encrypted candidate at
        # storage. Only a committed root may ever spend.
        require(transfer_ok is True)
        if child:
            self.roots[child.root] = child
        self.spent.add(serial)
        self.time = clock
        if is_ticket:
            self.tickets -= x
        else:
            self.ledger -= x
        return child

    def complete(self, backups, evidence, adjustment=None):
        require(self.frozen)
        signed, openings = evidence
        info = signed['body']
        require(info['day'] == 3 and info['purpose'] == 'decision' and info['status'] == 'final')
        require(info['eligible'] == digest('eligible', [1, 2]) and self.time >= uint(info['issued']) >= uint(info['deadline']) >= 4*DAY)
        require(len(openings) == 2)
        scores = [verify_score(o, signed, self.issuer, node) for node, o in enumerate(openings, 1)]
        commitment = digest('decision', signed)
        if adjustment is None:
            require(self.settled is None)
            budget = self.budget
            origin = 0
        else:
            body = opened(adjustment, self.treasury, 'correction')
            require(self.settled == commitment == body['basis'] and body['day'] == 3)
            origin, funding = uint(body['adjustment']), uint(body['funding'])
            require(origin and funding and origin not in self.adjustments and funding not in self.funding)
            budget = uint(body['amount'])
            require(budget > 0 and self.unimported.get(funding) == budget)
            uint(self.ledger + self.tickets + budget)
        positions = recover(3, self.pinned, backups)
        total = sum(scores)
        a, b = [budget*x//total if total else 0 for x in scores]
        pot = a*PROFILE['policy']['payback_bps']//10000
        grants = [pot*x//sum(positions) for x in positions] + [a-pot, b]
        entries = {}
        for who, value in enumerate(grants, 1):
            note = right('grant', value, start=4*DAY, duration=800 if who == 5 else 406,
                         source='owner' if who > 3 else 'payback', adjustment=origin)
            entries[who] = dict(rights=[note] if value else [])
        result = self._append(['award', commitment, budget, origin], entries, self.replicas)
        self.roots[result.root] = result
        self.carry += budget-a-b
        self.residue += pot-sum(grants[:3])
        if adjustment is None:
            self.settled = commitment
            self.budget = 0
        else:
            self.adjustments.add(origin)
            self.funding.add(funding)
            self.ledger += self.unimported.pop(funding)
        return result


def fold_package(package):
    from integration.receipts import fold
    note = {key: package[key] for key in ('who', 'recipient', 'salt', 'contents')}
    return fold(digest('entitlement', note), package['who']-1, package['path'])
