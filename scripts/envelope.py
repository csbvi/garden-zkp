"""Canonical public limbs for the experimental close statement.

Encoding is independent of Cairo Serde. Never reduce an address, digest or limb
modulo the circuit field. All scalar inputs are unsigned decimal strings.
"""

import json
from pathlib import Path
import re

ROOT = Path(__file__).resolve().parents[1]
PROFILE = json.loads((ROOT / "protocol/local-v1.json").read_bytes())
FIELDS = PROFILE["statement"]["fields"]
LIMITS = {
    "address": (1 << 251) - 256,
    "felt252": (1 << 251) + (17 << 192) + 1,
    **{f"u{bits}": 1 << bits for bits in (8, 32, 64, 128, 256)},
}


def width(kind):
    return 2 if LIMITS[kind] > 1 << 128 else 1


def limbs(record):
    """Return the exact vector fed to a BN254 verifier."""
    if record.keys() != {key for key, _ in FIELDS}:
        raise ValueError("wrong statement fields")
    result = []
    for key, kind in FIELDS:
        text = record[key]
        if not isinstance(text, str) or not re.fullmatch(r"0|[1-9][0-9]{0,77}", text):
            raise ValueError(f"non-canonical {key}")
        number = int(text)
        if number >= LIMITS[kind] or (kind == "address" and number == 0):
            raise ValueError(f"out of range {key}")
        for _ in range(width(kind)):
            result.append(number & ((1 << 128) - 1))
            number >>= 128
    return result


def encode(record):
    return b"".join(x.to_bytes(16, "big") for x in limbs(record))


def decode(payload):
    if len(payload) != sum(width(kind) for _, kind in FIELDS) * 16:
        raise ValueError("wrong length")
    record = {}
    chunks = iter(int.from_bytes(payload[i:i + 16], "big") for i in range(0, len(payload), 16))
    for key, kind in FIELDS:
        record[key] = str(sum(next(chunks) << (128 * i) for i in range(width(kind))))
    if encode(record) != payload:
        raise ValueError("non-canonical statement")
    return record
