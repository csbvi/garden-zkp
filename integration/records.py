"""Typed public signatures and separate local member authorizations."""
from datetime import datetime, timezone
import hashlib
import json
import secrets
from zoneinfo import ZoneInfo

from cryptography.exceptions import InvalidSignature
from starknet_py.hash.utils import private_to_stark_key, message_signature, verify_message_signature
from starknet_py.utils.typed_data import TypedData

from scripts.envelope import PROFILE


DAY = PROFILE['seconds']['utc_day']
POLICY = PROFILE['policy']
DOMAIN = dict(chain=PROFILE['chain'], vault=1, asset=2, schema=1, policy=POLICY['version'])


def require(condition):
    if not condition:
        raise ValueError('invalid local record')


def uint(n, bits=64):
    require(type(n) is int and 0 <= n < 2**bits)
    return n


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':'), allow_nan=False).encode()


def digest(tag, obj):
    return int.from_bytes(hashlib.sha256(canonical(['vault/integration/v1', tag, obj])).digest(), 'big')


def record(purpose, **data):
    return dict(DOMAIN, purpose=purpose, nonce=secrets.randbits(128), **data)


def check_domain(body, purpose):
    for field, expected in dict(DOMAIN, purpose=purpose).items():
        require(canonical(body.get(field)) == canonical(expected))
    uint(body['nonce'], 128)


def typed(body, account):
    commitment = digest('public', body)
    return TypedData.from_dict({
        'types': {
            'StarknetDomain': [{'name': k, 'type': 'shortstring'}
                               for k in ('name', 'version', 'chainId', 'revision')],
            'Record': [{'name': k, 'type': t} for k, t in (
                ('vault', 'ContractAddress'), ('purpose', 'shortstring'),
                ('nonce', 'u128'), ('expiry', 'u128'), ('payload', 'u256'))],
        },
        'primaryType': 'Record',
        'domain': dict(name='Vault', version='1', chainId=DOMAIN['chain'], revision='1'),
        'message': dict(vault=body['vault'], purpose=body['purpose'], nonce=body['nonce'],
                        expiry=uint(body['expiry']), payload={'low': commitment % 2**128,
                                                             'high': commitment >> 128}),
    }).message_hash(account)


class Account:
    """Synthetic Stark key and separately assigned account address."""
    def __init__(self):
        self._key = secrets.randbelow(2**248 - 1) + 1
        self.public = (secrets.randbits(248) + 1, private_to_stark_key(self._key))

    def issue(self, body):
        return dict(body=body, signature=list(message_signature(typed(body, self.public[0]), self._key)))


def verify(record_, pinned, purpose, now):
    body = record_['body']
    check_domain(body, purpose)
    require(uint(now) < uint(body['expiry']))
    signature = record_['signature']
    require(len(signature) == 2 and all(uint(x, 251) > 0 for x in signature))
    require(verify_message_signature(typed(body, pinned[0]), signature, pinned[1]))
    return body


def require_src6(return_data):
    # Exact SRC-6 single-felt success return. The local signer never makes an RPC.
    require(return_data == [int.from_bytes(b'VALID', 'big')])


def units(value):
    amount = uint(value)
    return f'{amount // 1000000}.{amount % 1000000:06d} TST'


def quote(offer, owner, amount, day, zone='UTC'):
    body = verify(offer, owner, 'offer', uint(day, 32) * DAY)
    require(body['owner'] == owner[0] and body['status'] == 'open' and body['activation'] <= day)
    require(body['eligible'] is True and body['payback'] == POLICY['payback_bps'])
    require(0 < uint(body['minimum']) <= uint(amount) <= uint(body['maximum']))
    bps = uint(body['fee'], 16)
    require(POLICY['fee_min_bps'] <= bps <= POLICY['fee_max_bps'])
    fee = amount * bps // 10000
    duration = 125 + ((2000 - bps) * 675 + 600) // 1200
    require(0 < fee < amount and duration == body['duration'])
    effective = datetime.fromtimestamp((day + 1) * DAY, timezone.utc)
    return dict(gross=amount, gross_display=units(amount), fee=fee, principal=amount-fee,
                duration=duration, collective_bps=body['payback'], owner_bps=10000-body['payback'],
                round=body['round'], minimum=body['minimum'], maximum=body['maximum'],
                effective_utc=effective.isoformat(), effective_local=effective.astimezone(ZoneInfo(zone)).isoformat(),
                expiry=min(body['expiry'], day * DAY + PROFILE['seconds']['admission_end']),
                guaranteed_earnings=0, offer_hash=digest('offer', offer))


def sign(key, body):
    return dict(body=body, signature=key.sign(canonical(['private/v1', body])).hex())


def opened(message, key, purpose):
    check_domain(message['body'], purpose)
    try:
        key.verify(bytes.fromhex(message['signature']), canonical(['private/v1', message['body']]))
    except InvalidSignature:
        raise ValueError('signature') from None
    return message['body']


def authenticate(message, key, offer, now, epoch, recipient=None):
    # The pinned owner and offer must already have passed quote() for this opening.
    body = opened(message, key, 'intent')
    day = uint(body['day'], 32)
    upper = day * DAY + PROFILE['seconds']['admission_end']
    require(day * DAY <= uint(now) < uint(body['expiry']) <= min(upper, offer['body']['expiry']))
    require(body['epoch'] == epoch and body['effective'] == day + 1)
    require(body['offer_hash'] == digest('offer', offer) and body['node'] == offer['body']['node'])
    require(body['round'] == offer['body']['round'] and uint(body['operation']) > 0)
    require(body['action'] in ('enter', 'transfer', 'redeem'))
    amount = uint(body['amount'])
    require(amount > 0 and uint(body['minimum']) <= amount)
    if body['action'] == 'enter':
        terms = offer['body']
        fee = amount * terms['fee'] // 10000
        require(terms['minimum'] <= amount <= terms['maximum'])
        require(0 < fee < amount and amount-fee >= body['minimum'])
    if body['action'] == 'transfer':
        require(recipient is not None and body['recipient'] == recipient[0])
        approval = opened(message['acceptance'], recipient[1], 'accept')
        require(approval['intent'] == digest('accept', body) and now < approval['expiry'])
    else:
        require(body['recipient'] == 0)
    return body


class Scores:
    """Synthetic issuer. Evidence is single-use across every day in this instance."""
    def __init__(self, issuer, eligible):
        require(eligible == sorted(set(eligible)) and len(eligible) == PROFILE['capacity']['nodes'])
        self.issuer = issuer
        self.eligible = list(eligible)
        self.evidence = {}
        self.proposals = {}
        self.final = {}
        self.disputes = {}
        self.openings = {}

    def add(self, day, node, evidence_id, points):
        require(node in self.eligible and day not in self.final and evidence_id not in self.evidence)
        require(day not in self.proposals or day in self.disputes)
        evidence = record('evidence', day=uint(day, 32), node=node, evidence=uint(evidence_id),
                          status='earned', points=uint(points, 32), expiry=2**64-1)
        self.evidence[evidence_id] = self.issuer.issue(evidence)

    def propose(self, day, population, until):
        require(population == self.eligible and day not in self.final)
        old = self.proposals.get(day)
        require(not old or (day in self.disputes and until > old['body']['deadline']))
        require((day+1)*DAY <= uint(until) < 2**64 - DAY)
        scores = [0] * len(population)
        records = []
        for item in self.evidence.values():
            if item['body']['day'] == day:
                e = verify(item, self.issuer.public, 'evidence', until)
                index = population.index(e['node'])
                scores[index] = uint(scores[index] + e['points'], 32)
                records.append(digest('evidence', item))
        revision = old['body']['revision'] + 1 if old else 1
        from .receipts import padded, path, root
        openings = [dict(day=day, revision=revision, node=n, points=p, salt=secrets.token_hex(32))
                    for n, p in zip(population, scores)]
        leaves = padded({i: digest('score', item) for i, item in enumerate(openings)})
        for i, item in enumerate(openings):
            self.openings[day, revision, item['node']] = dict(item, index=i, siblings=path(leaves, i))
        body = record('proposal', day=day, eligible=digest('eligible', population),
                      evidence=digest('evidence-root', records), status='provisional',
                      scores=root(leaves),
                      previous=digest('revision', [old, self.disputes.pop(day, None)]),
                      revision=revision, deadline=until, expiry=until+DAY)
        self.proposals[day] = self.issuer.issue(body)
        return self.proposals[day]

    def dispute(self, day, node, now):
        proposal = self.proposals[day]['body']
        require(node in self.eligible and day not in self.final and now < proposal['deadline'])
        self.disputes.setdefault(day, []).append(node)

    def opening(self, day, node):
        revision = self.proposals[day]['body']['revision']
        return self.openings[day, revision, node]

    def finalize(self, day, now):
        deadline = self.proposals[day]['body']['deadline']
        proposal = verify(self.proposals[day], self.issuer.public, 'proposal', deadline)
        require(uint(now) < 2**64 - DAY)
        require(day not in self.final and day not in self.disputes and now >= proposal['deadline'])
        final = dict(proposal, purpose='decision', status='final', signer=self.issuer.public[0],
                     issued=now, expiry=now+DAY,
                     nonce=secrets.randbits(128))
        self.final[day] = self.issuer.issue(final)
        return self.final[day]


def verify_score(opening, signed, issuer, node):
    """Verify an archived score at its signed issue time or historical dispute deadline."""
    from .receipts import fold
    public = signed['body']
    purpose = public['purpose']
    require(purpose in ('proposal', 'decision'))
    verify(signed, issuer, purpose, public.get('issued', public['deadline']))
    require(opening['node'] == node and opening['day'] == public['day'])
    require(opening['revision'] == public['revision'])
    item = {k: opening[k] for k in ('day', 'revision', 'node', 'points', 'salt')}
    require(fold(digest('score', item), opening['index'], opening['siblings']) == public['scores'])
    return uint(opening['points'], 32)
