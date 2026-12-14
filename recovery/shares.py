"""Encrypted 2-of-3 synthetic openings. Each splitter handles one successor."""
from dataclasses import dataclass
import json
from pathlib import Path
from secrets import randbelow
import sys

from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey

from integration.receipts import decrypt, encrypt
from integration.records import POLICY, canonical, digest, require, uint
from proof.roots import SCALAR_MODULUS as PRIME, commit
from .archive import identity


@dataclass(frozen=True, repr=False)
class Successor:
    key: X25519PrivateKey
    ciphertext: bytes


def preserve(day, balances, *, blind=None):
    """Commit the earning positions before any redemption changes them."""
    require(uint(day) == 3 and POLICY['version'] == 1 and POLICY['payback_bps'] == 2000)
    require(len(balances) == 3 and sum(map(uint, balances)) > 0)
    blind = randbelow(PRIME) if blind is None else uint(blind, 254)
    require(blind < PRIME)
    values = [*balances, blind]
    basis = commit([4, day, POLICY['version'], *values])
    slopes = [randbelow(PRIME) for _ in values]
    commitments, successors = [], []
    for i in (1, 2, 3):
        key = X25519PrivateKey.generate()
        payload = {'index': i, 'values': [(x+i*y) % PRIME for x, y in zip(values, slopes)]}
        cipher = encrypt(key.public_key(), payload, canonical(['opening', day, basis, i]))
        commitments.append((identity(key.public_key()), digest('share', cipher.hex())))
        successors.append(Successor(key, cipher))
    return (basis, tuple(commitments)), successors


def select(pinned, successors):
    """Match keys and exact bytes without opening a share in the driver."""
    basis, commitments = pinned
    require(uint(basis, 254) < PRIME and len(commitments) == 3)
    require(len({key for key, _ in commitments}) == 3)
    require(2 <= len(successors) <= 3)
    matched = {}
    for successor in successors:
        pair = (identity(successor.key.public_key()), digest('share', successor.ciphertext.hex()))
        i = commitments.index(pair) + 1
        require(i not in matched)
        matched[i] = successor
    return sorted(matched.items())[:2]


def split_one(work, facts, side, basis, secret, ciphertext):
    """Feed only this successor's four scalars to one split-input invocation."""
    from proof.run import share

    require(side in ('left', 'right'))
    i = facts[0 if side == 'left' else 1]
    key = X25519PrivateKey.from_private_bytes(bytes.fromhex(secret))
    row = decrypt(key, bytes.fromhex(ciphertext), canonical(['opening', 3, basis, i]))
    require(set(row) == {'index', 'values'} and uint(row['index']) == i)
    values = row['values']
    require(type(values) is list and len(values) == 4)
    require(all(uint(v, 254) < PRIME for v in values))
    name = 'opening' if side == 'left' else 'order'
    share(Path(work), {'facts': facts}, name, {side: values})


if __name__ == '__main__':
    split_one(**json.load(sys.stdin))
