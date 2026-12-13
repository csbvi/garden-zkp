"""Check the published ABI against the just-built Sierra class."""
import hashlib
import json
import os
from pathlib import Path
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
    print("TestAsset v0.1.0 ABI verified")
    print("ABI SHA-256", hashlib.sha256(output.encode()).hexdigest())
    print("Sierra file SHA-256", hashlib.sha256(artifact).hexdigest())


if __name__ == "__main__":
    main()
