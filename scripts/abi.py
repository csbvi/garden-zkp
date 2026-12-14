"""Check the published ABI against the just-built Sierra class."""
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
BUILD = Path(os.environ.get("SCARB_TARGET_DIR", ROOT / "target")) / "dev"
FILE = BUILD / "sepolia_asset_TestAsset.contract_class.json"
PUBLISHED = ROOT / "abi" / "v0.1.0" / "TestAsset.json"


def main():
    artifact = FILE.read_bytes()
    abi = json.loads(artifact)["abi"]
    output = json.dumps(abi, indent=2, ensure_ascii=False) + "\n"
    if sys.argv[1:] == ["--write"]:
        PUBLISHED.parent.mkdir(parents=True, exist_ok=True)
        PUBLISHED.write_text(output)
    elif sys.argv[1:]:
        raise SystemExit("usage: python3 scripts/abi.py [--write]")
    if not PUBLISHED.exists() or PUBLISHED.read_text() != output:
        raise SystemExit("ABI mismatch. Review interface changes before updating the version.")
    # A compiler change can leave the ABI intact while changing the class and deployment address.
    result = subprocess.check_output(
        ["sncast", "--json", "utils", "class-hash", "--sierra-file", str(FILE)], text=True
    )
    digest = int(json.loads(result)["class_hash"], 16)
    registry = json.loads((ROOT / "deployments" / "sepolia.json").read_text())
    for asset in registry["contracts"]:
        if asset["name"] == "TestAsset" and int(asset["class_hash"], 16) != digest:
            raise SystemExit("TestAsset build does not match the registered Sepolia class")
    print("Sierra class hash", hex(digest))
    print("TestAsset v0.1.0 ABI verified")
    print("ABI SHA-256", hashlib.sha256(output.encode()).hexdigest())
    print("Sierra file SHA-256", hashlib.sha256(artifact).hexdigest())


if __name__ == "__main__":
    main()
