"""Run the pinned transaction prover's builtin gate on measured Cairo counters."""
from hashlib import sha256
from pathlib import Path
import re
import subprocess
import sys
from tempfile import TemporaryDirectory

SEQUENCER = "148de44521b49e32c5a675e287572768932cc99e"
SOURCE = (f"https://raw.githubusercontent.com/starkware-libs/sequencer/{SEQUENCER}/"
          "crates/starknet_transaction_prover/src/proving/prover.rs")
DIGEST = "993df2e282ed77c9189bc5acb4f0dbd54a2edaa5c7dd7310293a58901cb50b8b"


def build(directory):
    data = subprocess.check_output(["curl", "-fsSL", "--retry", "2", SOURCE], timeout=90)
    if sha256(data).hexdigest() != DIGEST:
        raise ValueError("unexpected transaction prover source")
    # Compile the exact constant and function. Only the enum names and a CLI are
    # needed to call this pure BTreeMap filter without compiling the whole node.
    source = data.decode()
    guard = source[source.index("const UNSUPPORTED_BUILTINS:"):]
    main = """
use std::collections::BTreeMap;
#[derive(Clone, Copy, Debug, Ord, PartialOrd, Eq, PartialEq)]
#[allow(non_camel_case_types)]
enum BuiltinName { ecdsa, range_check96, add_mod, mul_mod }
fn main() {
    let counts = UNSUPPORTED_BUILTINS.into_iter()
        .zip(std::env::args().skip(1).map(|n| n.parse::<usize>().unwrap())).collect();
    for (name, count) in unsupported_builtin_usage(&counts) {
        println!("{name:?}={count}");
    }
}
"""
    program = directory / "gate"
    subprocess.run(["rustc", "--edition=2021", "-", "-o", program],
                   input=(main + guard).encode(), check=True, cwd=directory)
    return program


def rejected(program, counts):
    args = [str(counts.get(k, 0)) for k in ("ecdsa", "range_check96", "add_mod", "mul_mod")]
    result = subprocess.check_output([program, *args], text=True, cwd=program.parent)
    return dict(line.split("=") for line in result.splitlines())


def counters(output):
    pairs = re.findall(r"([a-zA-Z0-9_]+):\s*(\d+)", output)
    counts = {k.lower().removesuffix("_builtin").replace("_", ""): int(v) for k, v in pairs}
    return {name: counts.get(name.replace("_", ""), 0)
            for name in ("ecdsa", "range_check96", "add_mod", "mul_mod")}


if __name__ == "__main__":
    # Minimal reproducer. The full run below supplies the real verifier's counts.
    with TemporaryDirectory() as tmp:
        exe = build(Path(tmp))
        if rejected(exe, {}):
            sys.exit("empty control rejected")
        for name in ("range_check96", "add_mod", "mul_mod"):
            if rejected(exe, {name: 1}) != {name: "1"}:
                sys.exit("unexpected guard result")
            print(f"unsupported: {name}=1")
