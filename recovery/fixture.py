"""Disposable encrypted archives for the shared synthetic scenario."""
import json
from types import SimpleNamespace

from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from integration.fixture import rehearse as intake
from integration.records import DAY, PROFILE, Account, Scores, digest, record, require, sign
from scripts.envelope import ROOT
from .archive import Archive, Replica, identity
from .terminal import Keys, Terminal, right, grant_entries
from .shares import preserve


def rehearse(*, index=2, bind=None):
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
        nonlocal entry, accounts, pinned, backups, entry_core
        views[3] = view
        require(outcome['accepted'] is True and outcome['effective'] == 3*DAY)
        principal = outcome['principal']
        positions.append(principal)
        pinned, backups = preserve(3, positions, blind=binding.snapshot_salt if binding else None)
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
        if binding is not None:
            # Only this opaque hash needs to survive alongside encrypted shares.
            record = dict(core, recovery_root=str(entry.root), archive_digest=str(entry.digest))
            entry_core = binding.core(record, int(core['next_root']), outcome)
        return entry.root, entry.digest

    entry = accounts = pinned = backups = None
    entry_core = 0
    binding = bind(tuple(holders)) if bind is not None else None
    f = intake(archive=publish, index=index, binding=binding)
    f.archive, f.replicas = entry, replicas
    f.exit_keys = Keys(spend, recovery, f.view)
    f.opening, f.backups, f.entry_core = pinned, backups, entry_core
    f.views, f.accounts, f.other_views = views, accounts, other_views
    return f


def reference_award(positions, scores, budget):
    """Clear oracle for tests and seeding a previously settled opening only."""
    total = sum(scores)
    a, b = [budget*x//total if total else 0 for x in scores]
    pot = a*PROFILE['policy']['payback_bps']//10000
    grants = [pot*x//sum(positions) for x in positions] + [a-pot, b]
    return grants, budget-a-b, pot-sum(grants[:3])


def outage(*, settled=False, before_disconnect=None, bind=None, award_keys=None):
    """The third holder disconnects before the next archived opening."""
    f = rehearse(bind=bind)
    if before_disconnect is not None:
        before_disconnect(f)
    source = json.loads((ROOT / PROFILE['fixture']).read_bytes())['rehearsal']
    issuer = Account()
    treasury = Ed25519PrivateKey.generate()
    observer = Ed25519PrivateKey.generate()
    holder = f.exit_keys
    accounts = f.accounts
    rights = accounts[3]['rights']
    prior_principal = rights.pop()['amount']
    redeemed = int(source['entry']) // 5
    ticket = redeemed * 3 // 5
    rights.extend([right('lp', prior_principal-redeemed), right('cash', redeemed-ticket),
                   right('ticket', ticket, to=71)])
    budget = int(source['budget'])
    ledger = int(f.public['statement']['next_ledger_total']) + budget - ticket
    points_default = tuple(map(int, source['scores']))

    def score(points=points_default, *, issued=7*DAY):
        scores = Scores(issuer, [1, 2])
        for i, value in enumerate(points, 1):
            scores.add(3, i, i, value)
        scores.propose(3, [1, 2], min(issued, 7*DAY))
        signed = scores.finalize(3, issued)
        return signed, [scores.opening(3, i) for i in (1, 2)]

    # The correction branch starts after a separate ordinary settlement.
    # Its overnight grant notes belong to the same authenticated day-3 owners.
    prior, basis, active_day = None, None, 4
    if settled:
        prior = score(issued=4*DAY+1000)
        basis = digest('decision', prior[0])
        positions = list(map(int, source['holders'])) + [prior_principal]
        grants, carry, residue = reference_award(positions, points_default, budget)
        require(carry == residue == 0)
        del accounts[3]['entry']
        for who, result in grant_entries(grants, 0).items():
            accounts[who]['rights'].extend(result['rights'])
        active_day, budget = 5, 0
    core = digest('next-opening', [f.public['digest'], f.opening, active_day, active_day*DAY,
                                   ledger, ticket, budget, basis])
    base = Archive.publish(core, accounts, f.views, f.replicas, trusted=f.archive.authorities)
    authority = holder.spend.public_key(), holder.recovery.public_key()
    vault = Terminal(base, f.replicas, authority, f.views, f.opening, issuer.public,
                     treasury.public_key(), observer.public_key(), ledger, ticket, budget,
                     settled=basis, award_keys=award_keys, core=f.entry_core,
                     entry_root=int(f.public['statement']['next_root']) if f.binding else None)

    # The issuer and treasury survive. No function closes over f or accounts.
    def funding(receipt, amount, *, adjustment=1, day=3):
        return sign(observer, record('funding', day=day, basis=vault.settled,
                                     funding=receipt, adjustment=adjustment, amount=amount))

    def adjust(adjustment, funding, amount):
        return sign(treasury, record('correction', day=3, basis=vault.settled, adjustment=adjustment,
                                     funding=funding, amount=amount))

    return SimpleNamespace(vault=vault, prior=prior, holder=holder, entry=f.archive, backups=f.backups,
                           replicas=f.replicas, other_views=f.other_views, score=score,
                           adjust=adjust, funding=funding)
