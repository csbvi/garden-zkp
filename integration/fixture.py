"""Reusable synthetic handoff. Generate every signing and viewing key in memory."""
import json
from types import SimpleNamespace

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey

from poseidon_py.poseidon_hash import poseidon_hash_many as poseidon

from scripts.envelope import ROOT, PROFILE
from .reader import checkpoint
from .receipts import encrypt, padded, path, root
from .records import DAY, Account, authenticate, canonical, digest, quote, record, sign


def deposit_prefix(vault, token, amount):
    # Seeded day 2, second deposit. Match GardenVault.receive's key and
    # serialized receipt, including the prior prefix of zero in this fixture.
    key = poseidon([int.from_bytes(b'RECEIPT', 'big'), vault, token, 101, 1, 8])
    return poseidon([int.from_bytes(b'PREFIX', 'big'), 0, key, 101, amount, 1, 2, 2, 9, 0])


def rehearse(accepted=True, *, archive=None, index=2, binding=None):
    source = json.loads((ROOT / PROFILE['fixture']).read_bytes())['rehearsal']
    record_ = json.loads((ROOT / 'protocol/close-vector.json').read_bytes())['record']
    if binding is not None:
        record_['previous_root'] = str(binding.previous())
    owner, other = Account(), Account()
    offers = []
    for i, account in enumerate((owner, other)):
        terms = record('offer', owner=account.public[0], node=i+1, round=i+1, activation=1,
                       version=1, status='open', eligible=True, fee=int(source['fees'][i]),
                       duration=[406, 800][i], payback=int(source['payback']), minimum=10,
                       maximum=1000000000, expiry=6*DAY)
        offers.append(account.issue(terms))
    amount = int(source['entry'])
    offer = offers[0]
    q = quote(offer, owner.public, amount, 2)
    spend, view = Ed25519PrivateKey.generate(), X25519PrivateKey.generate()
    intent = sign(spend, record('intent', action='enter', subject=3, epoch=0, operation=3,
                                amount=amount, recipient=0, node=1, round=1, day=2, effective=3,
                                offer_hash=q['offer_hash'], minimum=q['principal'], expiry=q['expiry']))
    submitted = 2*DAY + 1
    authenticate(intent, spend.public_key(), offer, submitted, 0)
    commitment = digest('intent', intent)
    candidate = padded({index: commitment})
    intake = [Ed25519PrivateKey.generate() for _ in range(2)]
    promise = record('promise', day=2, index=index, leaf=commitment, submitted=submitted)
    outcome = dict(commitment=commitment, effective=3*DAY, accepted=accepted, cash_before=amount,
                   cash_after=0 if accepted else amount, principal=q['principal'] if accepted else 0,
                   fee=q['fee'] if accepted else 0)
    inbox = root(candidate)
    if binding is not None:
        inbox = binding.inbox(inbox, index, amount, offer['body']['fee'])
    blob = encrypt(view.public_key(), outcome, canonical([1, 3, inbox, index]))
    dispositions = padded({index: digest('outcome', blob.hex())})
    state = padded({index: digest('state', outcome)})
    prefix = deposit_prefix(int(record_['vault']), int(record_['asset']), amount)
    pending = poseidon([int.from_bytes(b'PENDING', 'big'), 0, 0, 0, 0])
    record_.update(funding_root=str(prefix), score_decisions_root='0', pending_refs_root=str(pending),
                   inbox_root=str(inbox), disposition_root=str(root(dispositions)),
                   next_root=str(root(state)), offer_root=str(digest('offers', offers)),
                   authority_root=str(digest('enrolled', [3, 0, spend.public_key().public_bytes_raw().hex(),
                                                          view.public_key().public_bytes_raw().hex()])))
    if binding is not None:
        record_['authority_root'] = str(binding.authority(int(record_['authority_root'])))
    # Encrypt against the raw state tree. Only the outer successor commits
    # to the finished archive, so the two hashes never depend on each other.
    if archive is not None:
        core = {key: value for key, value in record_.items() if key not in ('archive_digest', 'recovery_root')}
        recovery_root, archive_digest = archive(core, view.public_key(), dict(outcome))
        record_.update(recovery_root=str(recovery_root), archive_digest=str(archive_digest))
    if binding is not None:
        record_['next_root'] = str(binding.successor(record_, root(state), outcome))
    anchor = dict(sequence=2, day=1, root=int(record_['previous_root']), ledger=sum(map(int, source['holders'])),
                  offer_root=int(record_['offer_root']), authority_root=int(record_['authority_root']),
                  deposit_end=1, funding_end=0, digest=binding.checkpoint()[0] if binding else 72, block=51, block_hash=211, tickets=0)
    balance = anchor['ledger'] + amount
    public = dict(statement=record_, digest=checkpoint(record_, anchor['digest']),
                  block=52, parent=211, sealed=2*DAY+80000, balance=balance,
                  custody=dict(U=0, F=0, L=balance, T=0, Q=0),
                  execution='SUCCEEDED', finality='ACCEPTED_ON_L2')
    observers = [Ed25519PrivateKey.generate() for _ in range(2)]
    observation = record('observation', payload=digest('block', public))
    public['confirmations'] = [sign(k, observation) for k in observers]
    return SimpleNamespace(offer=offer, offers=offers, owner=owner.public,
                           owners=(owner.public, other.public), epoch=0, intent=intent,
                           spender=spend.public_key(), view=view, outcome=blob, index=index,
                           promise=[sign(k, promise) for k in intake], intake=[k.public_key() for k in intake],
                           candidate=candidate, binding=binding, disposition_path=path(dispositions, index),
                           state_path=path(state, index), public=public, anchor=anchor,
                           observers=[k.public_key() for k in observers])
