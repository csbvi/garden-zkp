"""Offline structural reader for the local profile. No hosted proof service."""
import argparse
from hashlib import sha256
import json
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from poseidon_py.poseidon_hash import poseidon_hash_many as poseidon

from scripts.envelope import ROOT, PROFILE, limbs
from .records import DAY, DOMAIN, POLICY, authenticate, canonical, digest, opened, quote, require, uint, verify
from .receipts import decrypt, fold, path, promised, root


def manifest():
    obj = json.loads((ROOT / 'protocol/contracts-v0.2.0-local.json').read_bytes())
    require(obj['profile'] == PROFILE['profile'] and obj['chain'] == DOMAIN['chain'])
    require(obj['deployment'] is None and obj['verification_keys'] is None and obj['status'] == 'provisional')
    require(set(obj['contracts']) == {'GardenVault', 'CheckpointReader', 'TestAsset'})
    for row in obj['contracts'].values():
        require(sha256((ROOT / row['abi']).read_bytes()).hexdigest() == row['abi_sha256'])
    return obj


def checkpoint(statement, previous):
    return poseidon([int.from_bytes(b'CHECKPOINT', 'big'), previous, poseidon(limbs(statement))])


def inspect(public, anchor, observers, now):
    """Require two pinned simulations of the same accepted block and exact envelope."""
    manifest()
    require(len(observers) == len(public['confirmations']) == 2)
    require(len({key.public_bytes_raw() for key in observers}) == 2)
    payload = {k: v for k, v in public.items() if k != 'confirmations'}
    for key, signed in zip(observers, public['confirmations']):
        report = opened(signed, key, 'observation')
        require(report['payload'] == digest('block', payload))
    require(payload['execution'] == 'SUCCEEDED' and payload['finality'] == 'ACCEPTED_ON_L2')
    require(payload['block'] > anchor['block'] and payload['parent'] == anchor['block_hash'])
    record = payload['statement']
    require(checkpoint(record, anchor['digest']) == payload['digest'])
    s = {k: int(v) for k, v in record.items()}
    require(s['chain'] == int.from_bytes(DOMAIN['chain'].encode(), 'big'))
    require(s['protocol'] == int.from_bytes(b'VAULT', 'big'))
    require(s['schema'] == s['proof_profile'] == s['kind'] == 1)
    require(s['vault'] == DOMAIN['vault'] and s['asset'] == DOMAIN['asset'])
    require(s['rules_hash'] == int.from_bytes(sha256(canonical(POLICY)).digest(), 'big'))
    require(s['sequence'] == anchor['sequence'] + 1 and s['previous_root'] == anchor['root'])
    require(s['previous_ledger_total'] == anchor['ledger'])
    require(s['earning_day'] == anchor['day'] + 1 and s['effective_at'] == s['clock'] == (s['earning_day']+1)*DAY)
    require(s['offer_root'] == anchor['offer_root'] and s['authority_root'] == anchor['authority_root'])
    for key in ('catalog_root', 'eligible_root', 'offer_root', 'next_root', 'inbox_root',
                'disposition_root', 'recovery_root', 'archive_digest'):
        require(s[key] != 0)
    require(s['tickets_issued'] == 0 or s['ticket_root'] != 0)
    offset = uint(payload['sealed']) - s['earning_day']*DAY
    require(PROFILE['seconds']['challenge_end'] <= offset < PROFILE['seconds']['seal_deadline'])
    require(uint(now) >= payload['sealed'])
    for lane, amount in [('deposit', 'imported_deposits'), ('funding', 'imported_funding')]:
        start, end = s[lane+'_start'], s[lane+'_end']
        require(start == anchor[lane+'_end'] and end >= start)
        require((end > start) == (s[amount] > 0))
    require(s['previous_ledger_total'] + s['imported_deposits'] + s['imported_funding']
            == s['next_ledger_total'] + s['tickets_issued'])
    custody = payload['custody']
    require(set(custody) == set('UFLTQ') and custody['L'] == s['next_ledger_total'])
    require(custody['T'] == anchor['tickets'] + s['tickets_issued'])
    require(sum(uint(v) for v in custody.values()) == uint(payload['balance']))
    return dict(statement=s, digest=payload['digest'], proof='unverified', simulation=True,
                status='active' if now >= s['effective_at'] else 'included')


def enrollment(fixture):
    return digest('enrolled', [fixture.intent['body']['subject'], fixture.epoch,
                               fixture.spender.public_bytes_raw().hex(),
                               fixture.view.public_key().public_bytes_raw().hex()])


def member(fixture, seen):
    """Open and verify a local entry outcome against a previously checked public result."""
    s = seen['statement']
    intent = fixture.intent
    promise = promised(fixture.promise, fixture.intake)
    submitted = promise['submitted']
    require(promise['day'] == s['earning_day'] and promise['leaf'] == digest('intent', intent))
    require(promise['index'] == fixture.index)
    b = authenticate(intent, fixture.spender, fixture.offer, submitted, fixture.epoch)
    require(b['action'] == 'enter')
    require(len(fixture.owners) == len(fixture.offers) == PROFILE['capacity']['nodes'])
    require(fixture.owner == fixture.owners[0])
    rounds = set()
    for node, (offer, owner) in enumerate(zip(fixture.offers, fixture.owners), 1):
        terms = verify(offer, owner, 'offer', submitted)
        require(terms['owner'] == owner[0] and uint(terms['node']) == node)
        round_id = uint(terms['round'])
        require(round_id > 0 and round_id not in rounds)
        rounds.add(round_id)
    q = quote(fixture.offer, fixture.owner, b['amount'], b['day'])
    require(s['earning_day'] == b['day'])
    require(s['offer_root'] == digest('offers', fixture.offers) and fixture.offer == fixture.offers[0])
    enrolled = enrollment(fixture)
    if fixture.binding is not None:
        enrolled = fixture.binding.authority(enrolled)
    require(s['authority_root'] == enrolled)
    idx = fixture.index
    commitment = digest('intent', intent)
    inbox = root(fixture.candidate)
    require(fixture.candidate[idx] == commitment)
    require(fold(commitment, idx, path(fixture.candidate, idx)) == inbox)
    if fixture.binding is not None:
        require(fixture.binding.previous() == s['previous_root'])
        inbox = fixture.binding.inbox(inbox, idx, b['amount'], fixture.offer['body']['fee'])
    require(inbox == s['inbox_root'])
    require(fold(digest('outcome', fixture.outcome.hex()), idx, fixture.disposition_path)
            == s['disposition_root'])
    aad = canonical([s['vault'], s['sequence'], s['inbox_root'], idx])
    result = decrypt(fixture.view, fixture.outcome, aad)
    require(result['commitment'] == commitment and result['effective'] == s['effective_at'])
    state = fold(digest('state', result), idx, fixture.state_path)
    require(type(result['accepted']) is bool)
    for key in ('cash_before', 'cash_after', 'principal', 'fee'):
        uint(result[key])
    if result['accepted']:
        require(result['fee'] == q['fee'] and result['principal'] == q['principal'])
        require(result['cash_before'] - result['cash_after'] == q['gross'])
    else:
        require(result['fee'] == result['principal'] == 0 and result['cash_before'] == result['cash_after'])
    if fixture.binding is not None:
        state = fixture.binding.successor({k: str(v) for k, v in s.items()}, state, result)
    require(state == s['next_root'])
    return result


def grant(record, clock, index, siblings, committed):
    """Check an authenticated opening and the clock of one immutable grant."""
    require(fold(digest('grant', record), index, siblings) == committed)
    amount, paid = uint(record['amount']), uint(record['paid'])
    duration = uint(record['duration'], 16)
    require(125 <= duration <= 800 and amount > 0)
    elapsed = max(uint(clock) - uint(record['start']), 0) // DAY
    vested = amount * min(elapsed, duration) // duration
    require(paid <= vested)
    return vested-paid


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    modes = parser.add_mutually_exclusive_group()
    modes.add_argument('--fixture', action='store_true', help='verify local synthetic observations')
    modes.add_argument('--snapshot', type=Path, help='public synthetic observation JSON')
    parser.add_argument('--trust', type=Path, help='separate trusted anchor and observer keys')
    parser.add_argument('--clock', type=int, help='UTC seconds in the synthetic timeline')
    args = parser.parse_args()
    if args.snapshot:
        if not args.trust or args.clock is None:
            parser.error('snapshot mode requires --trust and --clock')
        trust = json.loads(args.trust.read_bytes())
        observers = [Ed25519PublicKey.from_public_bytes(bytes.fromhex(k)) for k in trust['keys']]
        seen = inspect(json.loads(args.snapshot.read_bytes()), trust['anchor'], observers, args.clock)
    elif args.fixture:
        from .fixture import rehearse
        f = rehearse()
        seen = inspect(f.public, f.anchor, f.observers, 3*DAY)
    else:
        print(json.dumps(manifest(), sort_keys=True))
        return
    print(json.dumps({k: v for k, v in seen.items() if k != 'statement'}, sort_keys=True))


if __name__ == '__main__':
    main()
