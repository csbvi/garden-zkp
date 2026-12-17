"""Commit the two local source projections into the ordinary close statement."""
from dataclasses import dataclass, field
import json
from pathlib import Path
import secrets
import shutil
import subprocess

from integration.records import require, uint
from poseidon_py.poseidon_hash import poseidon_hash_many
from scripts.envelope import limbs

SCALAR_MODULUS = 21888242871839275222246405745257275088548364400416034343698204186575808495617
ROOTS = ("previous_root", "inbox_root", "next_root")


def public_words(record):
    words = limbs(record)
    require(len(words) == 53 and all(int(record[k]) < SCALAR_MODULUS for k in ROOTS))
    return words


def split(tree):
    uint(tree, 256)
    return [tree % 2**128, tree >> 128]


def commit(fields, words=None):
    modules = Path(shutil.which("circom2")).parent.parent
    payload = dict(fields=list(map(str, fields)), words=None if words is None else list(map(str, words)))
    # Keep secrets off the command line and suppress diagnostics with private inputs.
    raw = subprocess.check_output(
        ["node", Path(__file__).with_name("source.cjs"), modules],
        input=json.dumps(payload).encode(), stderr=subprocess.DEVNULL, timeout=30)
    result = int(raw)
    require(0 <= result < SCALAR_MODULUS)
    return result


@dataclass(frozen=True, repr=False)
class EntryBinding:
    holders: tuple
    opening_salt: int = field(default_factory=lambda: secrets.randbits(192))
    entry_salt: int = field(default_factory=lambda: secrets.randbits(192))
    snapshot_salt: int = field(default_factory=lambda: secrets.randbelow(SCALAR_MODULUS))
    holder_salt: int = field(default_factory=lambda: secrets.randbits(192))

    signer: tuple = ()
    recovery_keys: tuple = field(default_factory=lambda: tuple(secrets.randbelow(SCALAR_MODULUS) for _ in range(6)))

    def key(self, who):
        require(1 <= who <= 3)
        return self.recovery_keys[2*who-2:2*who]

    def credential(self, enrollment):
        return commit([15, self.holder_salt, *split(enrollment), *self.signer])

    def authority(self, enrollment):
        return commit([6, 3, self.credential(enrollment), 0])

    def previous(self):
        require(len(self.signer) == 2 and len(self.recovery_keys) == 6)
        require(len({self.key(i) for i in (1, 2, 3)}) == 3)
        require(all(0 < k < SCALAR_MODULUS for k in self.recovery_keys))
        return commit([1, self.opening_salt, *self.holders, 2, *self.signer, *self.recovery_keys])

    def checkpoint(self):
        # Independent local trust anchor. Fixed domain, sequence and receipt cursors.
        lo, hi = split(self.previous())
        total = sum(self.holders)
        digest = poseidon_hash_many([int.from_bytes(b"OPENING", "big"),
                                     int.from_bytes(b"SN_SEPOLIA", "big"), 1, 2, 2, 1, 0, lo, hi, total])
        return digest, lo, hi, total

    def inbox(self, tree, index, total, bps):
        return commit([2, self.entry_salt, *split(tree), 1 << index, total, bps])

    def grants(self, charge):
        return [charge * holder // sum(self.holders) for holder in self.holders]

    def snapshot(self, principal):
        return commit([4, 3, 1, *self.holders, principal, self.snapshot_salt])

    def core(self, record, tree, outcome):
        fee = outcome["fee"]
        grants = self.grants(fee)
        return commit([3, self.opening_salt, *split(tree), outcome["principal"], fee,
                       *grants, fee - sum(grants)], limbs(record))

    def successor(self, record, tree, outcome):
        return commit([14, self.core(record, tree, outcome), self.snapshot(outcome["principal"])])


class OpeningPin:
    """Capture trusted state before intake, outside the later proof submission."""
    def __init__(self):
        self.checkpoint = None

    def enroll(self, holders, *, signer):
        require(self.checkpoint is None)
        binding = EntryBinding(holders, signer=signer)
        self.checkpoint = binding.checkpoint()
        return binding

    def check(self, fixture):
        require(self.checkpoint is not None and self.checkpoint == fixture.binding.checkpoint())
        digest, lo, hi, ledger = self.checkpoint
        a = fixture.anchor
        require((a["digest"], *split(a["root"]), a["ledger"]) == (digest, lo, hi, ledger))
        require((a["sequence"], a["day"], a["deposit_end"], a["funding_end"], a["tickets"]) == (2, 1, 1, 0, 0))
        return self.checkpoint
