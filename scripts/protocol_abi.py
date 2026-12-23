"""Verify the version 1 contract ABIs and their manifest against fresh Sierra output."""
from hashlib import sha256
import json
from pathlib import Path
import sys

from abi import BUILD, ROOT


def canonical(obj):
    return (json.dumps(obj, indent=2, ensure_ascii=False) + "\n").encode()


def compare(path, expected, write):
    if write:
        path.parent.mkdir(exist_ok=True, parents=True)
        path.write_bytes(expected)
    if not path.is_file() or path.read_bytes() != expected:
        raise SystemExit(f"Review and version the interface before updating {path.name}")


def main():
    if sys.argv[1:] not in ([], ["--write"]):
        raise SystemExit("usage: python3 scripts/protocol_abi.py [--write]")
    write = bool(sys.argv[1:])
    contracts = {}
    for name in ("GardenVault", "ProofRouter"):
        source = BUILD / f"sepolia_asset_{name}.contract_class.json"
        abi = canonical(json.loads(source.read_bytes())["abi"])
        path = f"abi/v1/{name}.json"
        compare(ROOT / path, abi, write)
        contracts[name] = {"abi": path, "abi_sha256": sha256(abi).hexdigest()}
    manifest = {
        "protocol": "v1",
        "status": "in development",
        "chain": "SN_SEPOLIA",
        "deployment": None,
        "contracts": contracts,
        # Kinds 1 to 8 in statements.md, by the circuit that proves them.
        "circuits": {"close": [1, 2], "collect": [3], "exit": [4], "challenge": [5],
                     "keys": [6], "award": [7, 8]},
        "verification_keys": None,
    }
    compare(ROOT / "protocol/contracts-v1.json", canonical(manifest), write)
    print("Verified the version 1 interfaces. Nothing but the test token is deployed.")


if __name__ == "__main__":
    main()
