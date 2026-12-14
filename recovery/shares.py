"""Two independently opened shares can reconstruct the *synthetic* frozen basis."""
from dataclasses import dataclass
from secrets import randbelow

from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey

from integration.receipts import decrypt, encrypt
from integration.records import canonical, digest, require, uint
from .archive import identity

PRIME = 2**127 - 1


@dataclass(frozen=True)
class Successor:
    key: X25519PrivateKey
    ciphertext: bytes


def preserve(day, balances):
    """Local threshold experiment. No replica receives a successor key."""
    salt = randbelow(PRIME)
    values = [*map(uint, balances), salt]
    basis = digest('opening', [day, values])
    slopes = [randbelow(PRIME) for _ in values]
    commitments, successors = [], []
    for i in (1, 2, 3):
        key = X25519PrivateKey.generate()
        payload = {'index': i, 'values': [(x+i*y) % PRIME for x, y in zip(values, slopes)]}
        cipher = encrypt(key.public_key(), payload, canonical(['opening', day, basis, i]))
        commitments.append((identity(key.public_key()), digest('share', cipher.hex())))
        successors.append(Successor(key, cipher))
    return (basis, tuple(commitments)), successors


def recover(day, pinned, successors):
    """A single-machine test oracle. Does not claim confidential redistribution."""
    basis, commitments = pinned
    shares = {}
    for successor in successors:
        pair = (identity(successor.key.public_key()), digest('share', successor.ciphertext.hex()))
        i = commitments.index(pair) + 1
        share = decrypt(successor.key, successor.ciphertext, canonical(['opening', day, basis, i]))
        require(share['index'] == i)
        shares[i] = share['values']
    require(len(shares) >= 2)
    i, j = list(shares)[:2]
    values = [(x*j-y*i) * pow(j-i, -1, PRIME) % PRIME for x, y in zip(shares[i], shares[j])]
    require(digest('opening', [day, values]) == basis)
    return values[:-1]
