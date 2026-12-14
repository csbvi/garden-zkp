"""Disposable encrypted archives for the shared synthetic scenario."""
import json
from types import SimpleNamespace

from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from integration.fixture import rehearse as intake
from integration.records import DAY, PROFILE, Account, Scores, digest, record, require, sign
from scripts.envelope import ROOT
from .archive import Archive, Replica, identity
from .terminal import Keys, Terminal, right
from .shares import preserve


def rehearse():
    """Return the signed integration fixture with a real encrypted bulletin."""
    replicas = [Replica() for _ in range(PROFILE['archive']['replicas'])]
    trusted = tuple(r.public for r in replicas)
    other_views = {i: X25519PrivateKey.generate() for i in (1, 2, 4, 5, 6)}
    views = {i: k.public_key() for i, k in other_views.items()}
    spend, recovery = Ed25519PrivateKey.generate(), Ed25519PrivateKey.generate()
    source = json.loads((ROOT / PROFILE['fixture']).read_bytes())['rehearsal']
    holders = list(map(int, source['holders']))
    positions = list(holders)

    def publish(core, view, outcome):
        nonlocal entry, accounts, pinned, backups
        views[3] = view
        require(outcome['accepted'] is True and outcome['effective'] == 3*DAY)
        principal = outcome['principal']
        positions.append(principal)
        pinned, backups = preserve(3, positions)
        accounts = {i: dict(rights=[]) for i in views}
        for who, stake in enumerate(positions, 1):
            accounts[who]['rights'].append(right('lp', stake))
        for who, stake in enumerate(holders, 1):
            fee = outcome['fee'] * stake // sum(holders)
            accounts[who]['rights'].append(right('grant', fee, source='fee', start=3*DAY, duration=406))
        enrollment = digest('exit-keys', [identity(spend.public_key()), identity(recovery.public_key())])
        accounts[3].update(entry=digest('state', outcome), authority=enrollment)
        bound = digest('core', [core, pinned, enrollment])
        entry = Archive.publish(bound, accounts, views, replicas, trusted=trusted)
        return entry.root, entry.digest

    entry = accounts = pinned = backups = None
    f = intake(archive=publish)
    f.archive, f.replicas = entry, replicas
    f.exit_keys = Keys(spend, recovery, f.view)
    f.opening, f.backups = pinned, backups
    f.views, f.accounts, f.other_views = views, accounts, other_views
    return f


def outage():
    """The third holder disconnects before the next archived opening."""
    f = rehearse()
    source = json.loads((ROOT / PROFILE['fixture']).read_bytes())['rehearsal']
    issuer = Account()
    treasury = Ed25519PrivateKey.generate()
    observer = Ed25519PrivateKey.generate()
    holder = f.exit_keys
    accounts = f.accounts
    rights = accounts[3]['rights']
    prior = rights.pop()
    redeemed = int(source['entry']) // 5
    ticket = redeemed * 3 // 5
    rights.extend([right('lp', prior['amount']-redeemed), right('cash', redeemed-ticket),
                   right('ticket', ticket, to=71)])
    budget = int(source['budget'])
    ledger = int(f.public['statement']['next_ledger_total']) + budget - ticket
    core = digest('next-opening', [f.public['digest'], f.opening, 4, 4*DAY, ledger, ticket, budget])
    base = Archive.publish(core, accounts, f.views, f.replicas, trusted=f.archive.authorities)
    authority = holder.spend.public_key(), holder.recovery.public_key()
    vault = Terminal(base, f.replicas, authority, f.views, f.opening, issuer.public,
                     treasury.public_key(), observer.public_key(), ledger, ticket, budget)

    # The issuer and treasury survive. No function closes over f or accounts.
    def score(points=(1000, 99000), *, issued=7*DAY):
        scores = Scores(issuer, [1, 2])
        for i, value in enumerate(points, 1):
            scores.add(3, i, i, value)
        scores.propose(3, [1, 2], 7*DAY)
        signed = scores.finalize(3, issued)
        return signed, [scores.opening(3, i) for i in (1, 2)]

    def funding(receipt, amount):
        return sign(observer, record('funding', day=3, funding=receipt, amount=amount))

    def adjust(adjustment, funding, amount):
        return sign(treasury, record('correction', day=3, basis=vault.settled, adjustment=adjustment,
                                     funding=funding, amount=amount))

    return SimpleNamespace(vault=vault, holder=holder, entry=f.archive, backups=f.backups,
                           replicas=f.replicas, other_views=f.other_views, score=score,
                           adjust=adjust, funding=funding)
