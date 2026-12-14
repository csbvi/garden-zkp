"""Local intake simulation. The operation journal stores identifiers and holds."""
import json
import os
import sqlite3

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from .records import DAY, PROFILE, canonical, digest, opened, require, uint

SLOTS = PROFILE['capacity']['slots']
DEPTH = SLOTS.bit_length() - 1
require(SLOTS == 1 << DEPTH)
SIZE = 1024


def padded(slots):
    require(all(0 <= uint(i) < SLOTS and 0 < uint(v, 256) for i, v in slots.items()))
    return [slots[i] if i in slots else int.from_bytes(os.urandom(32), 'big') for i in range(SLOTS)]


def path(leaves, index):
    require(len(leaves) == SLOTS and uint(index) < SLOTS)
    result = []
    while len(leaves) > 1:
        result.append(leaves[index ^ 1])
        index //= 2
        leaves = [digest('branch', leaves[i:i+2]) for i in range(0, len(leaves), 2)]
    return result


def fold(leaf, index, siblings):
    require(uint(index) < SLOTS and len(siblings) == DEPTH)
    for sibling in siblings:
        pair = [uint(leaf, 256), uint(sibling, 256)]
        leaf = digest('branch', pair[::-1] if index & 1 else pair)
        index //= 2
    return leaf


def root(leaves):
    return fold(leaves[0], 0, path(leaves, 0))


def promised(promise, intake):
    require(len(promise) == len(intake) == 2)
    require(len({k.public_bytes_raw() for k in intake}) == 2)
    first, second = [opened(p, key, 'promise') for p, key in zip(promise, intake)]
    require(first == second)
    at = first['day'] * DAY
    require(at <= first['submitted'] < at + PROFILE['seconds']['admission_end'])
    require(uint(first['index']) < SLOTS)
    return first


def challenge(promise, intake, leaves, locked, now, used):
    # Private evidence check only. Never forward these inputs to a public contract.
    first = promised(promise, intake)
    at = first['day'] * DAY
    require(at + PROFILE['seconds']['lock'] <= now < at + PROFILE['seconds']['challenge_end'])
    require(root(leaves) == locked and uint(first['index']) < SLOTS)
    require(leaves[first['index']] != first['leaf'])
    marker = digest('challenge', [first, locked])
    require(marker not in used)
    used.add(marker)
    return marker


def _cipher(key, peer, aad):
    material = HKDF(hashes.SHA256(), 32, None, b'integration/outcome/v1' + aad).derive(key.exchange(peer))
    return AESGCM(material)


def encrypt(recipient, obj, aad):
    key = X25519PrivateKey.generate()
    nonce = os.urandom(12)
    payload = canonical(obj)
    require(len(payload) <= SIZE)
    box = _cipher(key, recipient, aad).encrypt(nonce, payload.ljust(SIZE, b' '), aad)
    return key.public_key().public_bytes_raw() + nonce + box


def decrypt(key, blob, aad):
    require(len(blob) == SIZE+60)
    peer = X25519PublicKey.from_public_bytes(blob[:32])
    try:
        raw = _cipher(key, peer, aad).decrypt(blob[32:44], blob[44:], aad)
    except InvalidTag:
        raise ValueError('outcome') from None
    result = json.loads(raw)
    require(canonical(result).ljust(SIZE, b' ') == raw)
    return result


class Journal:
    """Authenticated local inputs only. Use one file per enrollment and instance."""
    def __init__(self, path, *, simulate=False):
        require(type(simulate) is bool)
        self._simulate = simulate
        # Reserve different SQLite file identifiers for experimental and strict holds.
        expected = int.from_bytes(b'VSM1' if simulate else b'VHD1', 'big')
        self.db = sqlite3.connect(path)
        try:
            with self.db:
                self.db.execute('BEGIN IMMEDIATE')
                actual = self.db.execute('PRAGMA application_id').fetchone()[0]
                tables = {name for name, in self.db.execute('SELECT name FROM sqlite_schema')}
                if not tables and actual == 0:
                    self.db.execute(f'PRAGMA application_id = {expected}')
                    self.db.execute('''CREATE TABLE holds(
                        subject TEXT, operation TEXT, commitment TEXT, amount TEXT, status TEXT,
                        PRIMARY KEY(subject, operation))''')
                elif actual != expected or 'holds' not in tables:
                    raise ValueError('unlabelled or incompatible journal')
        except Exception:
            self.db.close()
            raise

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.db.close()

    def held(self, subject):
        rows = self.db.execute("SELECT amount FROM holds WHERE subject=? AND status NOT IN ('active','rejected','expired')",
                               (str(subject),))
        return sum(int(x) for x, in rows)

    def submit(self, intent, available):
        # The signed intent must already have passed authenticate(). This helper
        # operates only on the submitted cash lane, never on external transfers.
        b = intent['body']
        require(b['action'] == 'enter')
        key = (str(uint(b['subject'])), str(uint(b['operation'])))
        token = str(digest('intent', intent))
        with self.db:
            self.db.execute('BEGIN IMMEDIATE')
            prior = self.db.execute('SELECT commitment,status FROM holds WHERE subject=? AND operation=?', key).fetchone()
            if prior:
                require(prior[0] == token)
                return prior[1]
            require(0 < uint(b['amount']) <= uint(available)-self.held(b['subject']))
            self.db.execute('INSERT INTO holds VALUES (?,?,?,?,?)', (*key, token, str(b['amount']), 'submitted'))
        return 'submitted'

    def observe(self, fixture, public, now):
        from .reader import inspect, member
        b = fixture.intent['body']
        key = (str(b['subject']), str(b['operation']), str(digest('intent', fixture.intent)))
        status = 'checking'
        if self._simulate and public is not None:
            try:
                seen = inspect(public, fixture.anchor, fixture.observers, now)
                outcome = member(fixture, seen)
                status = seen['status'] if outcome['accepted'] else 'rejected'
            except (KeyError, TypeError, ValueError, IndexError):
                pass
        with self.db:
            result = self.db.execute('UPDATE holds SET status=? WHERE subject=? AND operation=? AND commitment=?',
                                     (status, *key))
            require(result.rowcount == 1)
        return status
