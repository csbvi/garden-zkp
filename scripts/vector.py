"""Generate a synthetic serialization vector, never evidence of an accepted seal."""

from hashlib import sha256
import json
import sys

from envelope import FIELDS, PROFILE, ROOT, encode, limbs


def example():
    canonical = json.dumps(PROFILE["policy"], sort_keys=True, separators=(",", ":")).encode()
    scenario = json.loads((ROOT / PROFILE["fixture"]).read_text())["rehearsal"]
    opening = sum(map(int, scenario["holders"]))
    deposit = int(scenario["entry"])
    end = PROFILE["seconds"]["utc_day"] * 3
    # Sentinel words deliberately exercise both halves of the ABI. They are
    # not genuine commitments or deployed contract addresses.
    fields = {
        name: int.from_bytes(sha256(b"vector/v1/" + name.encode()).digest(), "big")
        for name, kind in FIELDS if kind == "u256"
    }
    fields.update(
        protocol=int.from_bytes(b"VAULT", "big"),
        schema=PROFILE["statement"]["schema"],
        chain=int.from_bytes(PROFILE["chain"].encode(), "big"),
        vault=1, asset=2, proof_profile=1, kind=1,
        rules_hash=int.from_bytes(sha256(canonical).digest(), "big"),
        sequence=3, earning_day=2, effective_at=end, clock=end,
        previous_ledger_total=opening,
        deposit_start=1, deposit_end=2, funding_start=0, funding_end=0,
        imported_deposits=deposit, imported_funding=0,
        next_ledger_total=opening + deposit, tickets_issued=0,
    )
    record = {key: str(fields[key]) for key, _ in FIELDS}
    return {
        "record": record,
        "limbs": [str(x) for x in limbs(record)],
        "bytes": encode(record).hex(),
    }


if __name__ == "__main__":
    path = ROOT / "protocol/close-vector.json"
    text = json.dumps(example(), indent=2) + "\n"
    if sys.argv[1:] == ["--write"]:
        path.write_text(text)
    elif sys.argv[1:] or path.read_text() != text:
        raise SystemExit("review close vector and regenerate with --write")
