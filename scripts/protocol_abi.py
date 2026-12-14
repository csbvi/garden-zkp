"""Verify the provisional vault ABIs and local manifest against fresh Sierra output."""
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
    profile = json.loads((ROOT / "protocol/local-v1.json").read_text())
    if profile["deployment"] is not None or profile["chain"] != "SN_SEPOLIA":
        raise SystemExit("The local profile cannot describe an active deployment")
    contracts = {}
    for name in ("TestAsset", "GardenVault", "CheckpointReader"):
        source = BUILD / f"sepolia_asset_{name}.contract_class.json"
        abi = canonical(json.loads(source.read_bytes())["abi"])
        asset = name == "TestAsset"
        path = profile["asset"]["abi"] if asset else f"abi/v0.2.0-local/{name}.json"
        compare(ROOT / path, abi, write and not asset)
        contracts[name] = {"abi": path, "abi_sha256": sha256(abi).hexdigest()}
    manifest = {
        "status": "provisional",
        "profile": profile["profile"],
        "chain": profile["chain"],
        "deployment": None,
        "contracts": contracts,
        "verification_keys": None,
        "relations": ["seal", "catch_up", "collect", "spend_frozen", "challenge",
                      "rotate_authority", "complete_frozen", "correct_frozen"],
        "confirmation_policy": None,
    }
    compare(ROOT / "protocol/contracts-v0.2.0-local.json", canonical(manifest), write)
    print("Verified local contract interfaces. Network deployment remains unconfigured.")


if __name__ == "__main__":
    main()
