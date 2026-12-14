"""Commit the two local source projections into the ordinary close statement."""
from dataclasses import dataclass, field
import json
from pathlib import Path
import secrets
import shutil
import subprocess

from integration.records import require, uint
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

    def credential(self, enrollment):
        return commit([15, self.holder_salt, *split(enrollment)])

    def authority(self, enrollment):
        return commit([6, 3, self.credential(enrollment), 0])

    def previous(self):
        return commit([1, self.opening_salt, *self.holders])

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
