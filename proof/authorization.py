"""Disposable entry credentials and a fixed encrypted opening for each funded holder."""
from dataclasses import dataclass
import json
from pathlib import Path
import secrets
import shutil
import subprocess

from integration.records import require, uint
from .roots import SCALAR_MODULUS, commit, split


def source(op, **fields):
    modules = Path(shutil.which("circom2")).parent.parent
    data = {k: list(map(str, v)) if isinstance(v, (list, tuple)) else str(v) for k, v in fields.items()}
    job = subprocess.run(["node", Path(__file__).with_suffix(".cjs"), modules],
                         input=json.dumps(dict(data, op=op)).encode(), stdout=subprocess.PIPE,
                         stderr=subprocess.DEVNULL, timeout=30)
    require(job.returncode == 0)
    return tuple(map(int, json.loads(job.stdout)))


def canonical(values, length):
    require(type(values) is tuple and len(values) == length and all(type(v) is int and 0 <= v < SCALAR_MODULUS for v in values))


def consent(words, index, principal, fee):
    return dict(words=words, action=[1 << index, principal, fee])


def authorize(seed, words, index, principal, fee):
    return source("sign", seed=seed, **consent(words, index, principal, fee))


def verify(binding, signature, words, index, principal, fee):
    canonical(binding.signer, 2)
    canonical(signature, 3)
    return source("verify", signer=binding.signer, signature=signature,
                  **consent(words, index, principal, fee))


@dataclass(frozen=True)
class EncryptedOpening:
    bulletin: int
    nonce: int
    ciphertext: tuple

    def root(self):
        uint(self.nonce, 126)
        canonical(self.ciphertext, 12)
        return commit([17, *split(self.bulletin), self.nonce, *self.ciphertext])

    def restore(self, root, who, key):
        require(self.root() == root and 1 <= who <= 3)
        canonical(key, 2)
        start = 4 * (who - 1)
        row = self.ciphertext[start:start+4]
        tag, balance, grant = source("open", key=key, nonce=4*self.nonce+who, row=row)
        require(tag == 10300 + who)
        return uint(balance), uint(grant)


def encrypt_opening(binding, bulletin, positions, grants):
    require(len(positions) == len(grants) == 3)
    nonce = secrets.randbits(126)
    ciphertext = []
    for who, (balance, grant) in enumerate(zip(positions, grants), 1):
        row = [10300 + who, uint(balance), uint(grant)]
        ciphertext.extend(source("seal", key=binding.key(who), nonce=4*nonce+who, row=row))
    return EncryptedOpening(bulletin, nonce, tuple(ciphertext))


def retrieve(root, replicas):
    for replica in replicas:
        item = replica.copies.get(("entry", root))
        if type(item) is EncryptedOpening:
            try:
                if item.root() == root:
                    return item
            except ValueError:
                continue
    raise ValueError("no matching encrypted opening")
