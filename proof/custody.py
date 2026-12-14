"""Assemble a disposable mixed-source test package for the generated verifier."""
from pathlib import Path
import shutil
import tomllib

from integration.records import require
from scripts.envelope import ROOT

HERE = Path(__file__).resolve().parent


def install_custody_test(package, *, grant=False):
    # Use the original sources, including the real token and vault, with the
    # generated verifier's Cairo compiler. The release asset build stays pinned.
    manifest = package / "Scarb.toml"
    dependencies = tomllib.loads((ROOT / "Scarb.toml").read_text())["dependencies"]
    names = ("openzeppelin_interfaces", "openzeppelin_security", "openzeppelin_token")
    declarations = "".join(f'{name} = "{dependencies[name]}"\n' for name in names)
    text = manifest.read_text()
    require(text.count("[dependencies]\n") == 1)
    manifest.write_text(text.replace("[dependencies]\n", "[dependencies]\n" + declarations))
    src = package / "src"
    for name in ("vault.cairo", "reader.cairo", "protocol.cairo"):
        shutil.copyfile(ROOT / "src" / name, src / name)
    adapter = "claim_adapter.cairo" if grant else "entry_adapter.cairo"
    shutil.copyfile(HERE / adapter, src / "adapter.cairo")
    with (src / "lib.cairo").open("a") as lib:
        lib.write("\n" + (ROOT / "src/lib.cairo").read_text() + "\npub mod adapter;\n")
    if grant:
        shutil.copyfile(HERE / "claim_test.cairo", package / "tests/test_contract.cairo")
        shutil.copyfile(HERE / "entry_adapter.cairo", src / "entry.cairo")
        with (src / "lib.cairo").open("a") as lib:
            lib.write("pub mod entry;\n")
    (package / "tests/lib.cairo").write_text("mod settlement;\nmod test_contract;\n")
    shutil.copyfile(HERE / "settlement.cairo", package / "tests/settlement.cairo")


def install_verifier(package, generated_package, name):
    # The generated verifiers use the same ABI. Namespace each added contract
    # and its constants without changing the generated verification function.
    src = package / "src"
    constants = "groth16_verifier_constants"
    contract = "mod Groth16VerifierBN254 {"
    generated = (generated_package / "src/groth16_verifier.cairo").read_text()
    require(generated.count(contract) == 1 and generated.count("super::" + constants) == 1)
    generated = generated.replace(contract, "mod " + name.title() + "Groth16VerifierBN254 {")
    generated = generated.replace("super::" + constants, f"super::{name}_constants")
    (src / f"{name}_verifier.cairo").write_text(generated)
    shutil.copyfile(generated_package / "src" / (constants + ".cairo"), src / f"{name}_constants.cairo")
    with (src / "lib.cairo").open("a") as lib:
        lib.write(f"pub mod {name}_verifier;\npub mod {name}_constants;\n")
