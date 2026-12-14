"""Assemble a disposable mixed-source test package for the generated verifier."""
from pathlib import Path
import shutil
import tomllib

from integration.records import require
from scripts.envelope import ROOT

HERE = Path(__file__).resolve().parent


def install_custody_test(package):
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
    shutil.copyfile(HERE / "entry_adapter.cairo", src / "entry_adapter.cairo")
    with (src / "lib.cairo").open("a") as lib:
        lib.write("\n" + (ROOT / "src/lib.cairo").read_text() + "\npub mod entry_adapter;\n")
    shutil.copyfile(HERE / "settlement.cairo", package / "tests/settlement.cairo")
