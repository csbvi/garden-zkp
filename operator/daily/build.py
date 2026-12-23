"""Build everything the program and the member tool run: contracts, witness programs, keys and verifiers.

    python3 operator/daily/build.py WORK [contracts] [CIRCUIT ...]

WORK gets `contracts` and one folder per circuit. Name some of them to build only those. A
finished folder is kept, so delete it after a change to its source. The keys are made here, so they
must never protect anything real.
"""
import os
from pathlib import Path
import shutil
import sys

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "circuits"))
import prove  # noqa: E402

SMALL = ["keys", *(f"{name}_small" for name in ("close", "collect", "exit", "challenge", "award"))]
CLASSES = {"Groth16VerifierBN254": "verifier", "UniversalECIP": "library"}


def contracts(work):
    if (work / "Account.sierra.json").exists():
        return
    work.mkdir(parents=True, exist_ok=True)
    target = Path(os.environ.get("SCARB_TARGET_DIR", work / "target"))
    for package in (ROOT, ROOT / "operator/daily/account"):
        prove.run("scarb", "--target-dir", target, "build", cwd=package)
    for name in ("sepolia_asset_TestAsset", "sepolia_asset_ProofRouter", "sepolia_asset_GardenVault"):
        copy(target / "dev" / name, work / name.rsplit("_", 1)[1])
    shutil.copyfile(target / "dev/account_AccountUpgradeable.contract_class.json", work / "Account.sierra.json")


def copy(built, to):
    shutil.copyfile(f"{built}.compiled_contract_class.json", f"{to}.casm.json")
    shutil.copyfile(f"{built}.contract_class.json", f"{to}.sierra.json")


def circuit(name, work):
    if (work / "library.sierra.json").exists():
        return
    if not (work / "circuit.json").exists():
        prove.compile_circuit(name, work)
    prove.setup(name, work)
    package = work / "verifier"
    shutil.rmtree(package, ignore_errors=True)
    prove.run("garaga", "gen", "--system", "groth16", "--vk", "keys/vk.json", "--project-name", "verifier", cwd=work)
    manifest = package / "Scarb.toml"
    text = manifest.read_text().replace('tag = "v2.0.0"', f'rev = "{prove.RELEASE}"')
    # Every verifier calls this class, which Garaga otherwise builds only for its tests.
    text = text.replace("casm = true\n", 'casm = true\nbuild-external-contracts = ["garaga::universal_ecip::UniversalECIP"]\n')
    manifest.write_text(text + '\n[tool.scarb]\nallow-prebuilt-plugins = ["snforge_std"]\n')
    shutil.copyfile(ROOT / "circuits/Scarb.lock", package / "Scarb.lock")
    prove.run("scarb", "--target-dir", work / "target", "build", cwd=package)
    for contract, short in CLASSES.items():
        copy(work / f"target/dev/verifier_{contract}", work / short)
    shutil.rmtree(work / "target")
    shutil.rmtree(package)


if __name__ == "__main__":
    if len(sys.argv) < 2:
        raise SystemExit(__doc__)
    folder = Path(sys.argv[1]).resolve()
    for name in sys.argv[2:] or ["contracts", *SMALL]:
        contracts(folder / name) if name == "contracts" else circuit(name, folder / name)
