"""A full synthetic bulletin and its signed availability evidence."""
from dataclasses import dataclass, replace
from secrets import token_bytes, token_hex

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey

from integration.receipts import SIZE, SLOTS, _cipher, decrypt, fold, path, root
from integration.records import PROFILE, canonical, digest, opened, record, require, sign

WIDTH = SIZE + 60
THRESHOLD = PROFILE['archive']['quorum']


def identity(key):
    return key.public_bytes_raw().hex()


def associated(core, tree):
    return canonical(['bulletin/v1', core, tree])


def seal(sender, nonce, recipient, package, aad):
    payload = canonical(package)
    require(len(payload) <= SIZE)
    encrypted = _cipher(sender, recipient, aad).encrypt(nonce, payload.ljust(SIZE, b' '), aad)
    return sender.public_key().public_bytes_raw() + nonce + encrypted


class Replica:
    def __init__(self):
        self._signer = Ed25519PrivateKey.generate()
        self.public = self._signer.public_key()
        self.copies = {}

    def fetch(self, archive):
        blob = self.copies.get(archive.digest)
        require(blob is not None and len(blob) == WIDTH*SLOTS)
        require(digest('archive', [archive.core, archive.root, blob.hex()]) == archive.digest)
        return blob

    def attest(self, archive):
        self.fetch(archive)
        return sign(self._signer, archive.pledge())


@dataclass(frozen=True)
class Archive:
    core: int
    root: int
    digest: int
    authorities: tuple
    certificate: tuple = ()

    def pledge(self):
        return record('availability', core=self.core, root=self.root, archive=self.digest,
                      retain='until-last-unpaid-obligation')

    def check(self, package):
        who = package['who']
        require(1 <= who <= SLOTS)
        note = {k: package[k] for k in ('who', 'recipient', 'salt', 'contents')}
        require(fold(digest('entitlement', note), who-1, package['path']) == self.root)
        return package['contents']

    @classmethod
    def publish(cls, core, entries, enrolled, replicas, *, trusted, recipients=None):
        # This test harness sees the sender's ephemeral randomness. Re-encrypt
        # each issued package against the independently enrolled recipient.
        # Replicas only see ciphertext. Production requires a proof of this check.
        require(len({identity(k) for k in trusted}) == PROFILE['archive']['replicas'])
        require(set(entries) == set(enrolled) and 0 < len(entries) <= SLOTS)
        require(len({identity(k) for k in enrolled.values()}) == len(enrolled))
        require(all(type(who) is int and 1 <= who <= SLOTS for who in entries))
        recipients = enrolled if recipients is None else recipients
        require(set(recipients) == set(enrolled))
        # Every slot gets an ephemeral sender, a padded payload and a real
        # ciphertext. A spare recipient is generated at every position. Only
        # enrolled recipients retain the corresponding decryption key.
        slots = range(1, SLOTS+1)
        keys = {who: enrolled.get(who, X25519PrivateKey.generate().public_key()) for who in slots}
        notes = [dict(who=who, recipient=identity(keys[who]), salt=token_hex(32),
                      contents=entries.get(who, {})) for who in slots]
        leaves = [digest('entitlement', note) for note in notes]
        tree = root(leaves)
        aad = associated(core, tree)
        rows = []
        for who, note in enumerate(notes, 1):
            sender = X25519PrivateKey.generate()
            nonce = token_bytes(12)
            package = dict(note, path=path(leaves, who-1))
            row = seal(sender, nonce, recipients.get(who, keys[who]), package, aad)
            require(row == seal(sender, nonce, keys[who], package, aad))
            rows.append(row)
        blob = b''.join(rows)
        result = cls(core, tree, digest('archive', [core, tree, blob.hex()]),
                     tuple(trusted))
        for replica in replicas:
            replica.copies[result.digest] = blob
        return replace(result, certificate=available(result, replicas))


def check_signatures(archive, signatures):
    pinned = {identity(k): k for k in archive.authorities}
    seen = {}
    for signer, attestation in signatures:
        if signer not in pinned:
            continue
        try:
            received = opened(attestation, pinned[signer], 'availability')
            expected = dict(archive.pledge(), nonce=received['nonce'])
            if canonical(expected) == canonical(received):
                seen[signer] = attestation
        except (KeyError, TypeError, ValueError):
            continue
    require(len(seen) >= THRESHOLD)
    return tuple(seen.items())


def available(archive, replicas):
    signatures = []
    for replica in replicas:
        try:
            signatures.append((identity(replica.public), replica.attest(archive)))
        except (ValueError, OSError):
            continue
    return check_signatures(archive, signatures)


def restore(archive, replicas, view):
    """Open one member's package from a whole, independently pinned bulletin."""
    check_signatures(archive, archive.certificate)
    for replica in replicas:
        try:
            blob = replica.fetch(archive)
            require(isinstance(blob, bytes) and len(blob) == WIDTH*SLOTS)
            require(digest('archive', [archive.core, archive.root, blob.hex()]) == archive.digest)
            break
        except (ValueError, OSError):
            continue
    else:
        raise ValueError('no matching archive')
    recovered = []
    for slot in range(SLOTS):
        try:
            obj = decrypt(view, blob[slot*WIDTH:(slot+1)*WIDTH], associated(archive.core, archive.root))
        except (ValueError, OSError):
            continue
        require(obj['who'] == slot+1 and obj['recipient'] == identity(view.public_key()))
        recovered.append(dict(obj, **archive.check(obj)))
    require(len(recovered) == 1)
    return recovered[0]
