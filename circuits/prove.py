"""Prove one circuit on one computer and verify it in Cairo.

    python3 circuits/prove.py compile NAME WORK
    python3 circuits/prove.py setup NAME WORK
    python3 circuits/prove.py prove NAME WORK [--prover rapidsnark] [--cairo]

Every key is made here and must never protect anything real. `setup` keeps the
keys in WORK/keys, so a cache can restore them for the same fingerprint. `prove`
runs it when they are missing.
"""
import argparse
import json
import math
import os
from pathlib import Path
import resource
import secrets
import shutil
import subprocess
import time

HERE = Path(__file__).resolve().parent
RELEASE = "e63fd40d9c462e4e0554502ddddf250d1b2aa457"  # garaga 2.0.0
NODE = ["node", "--max-old-space-size=32000"]


def run(*argv, cwd, stdin=None, ok=True):
    start = time.monotonic()
    process = subprocess.Popen(list(map(str, argv)), cwd=cwd, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                               stderr=subprocess.STDOUT, text=True)
    text, _ = process.communicate(stdin)
    if ok and process.returncode:
        raise SystemExit(f"{argv[0]} failed\n{text[-3000:]}")
    # The largest child so far. The steps run in order of their size.
    peak = resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss
    return process.returncode, text, round(time.monotonic() - start, 1), peak // 1024


def report(**values):
    line = json.dumps(values)
    print(line, flush=True)
    if summary := os.environ.get("GITHUB_STEP_SUMMARY"):
        with open(summary, "a") as file:
            file.write(f"`{line}`\n\n")


def compile_circuit(name, work):
    work.mkdir(parents=True, exist_ok=True)
    _, text, _, peak = run(*NODE, HERE / "test/compile.cjs", name, work, cwd=HERE)
    seen = json.loads(text.splitlines()[-1])
    (work / "circuit.json").write_text(json.dumps(seen))
    report(**seen, peak_mib=peak)
    if output := os.environ.get("GITHUB_OUTPUT"):
        with open(output, "a") as file:
            file.write(f"fingerprint={seen['fingerprint']}\n")


def snarkjs():
    return [*NODE, Path(shutil.which("snarkjs")).resolve()]


def setup(name, work):
    constraints = json.loads((work / "circuit.json").read_text())["constraints"]
    keys = work / "keys"
    if (keys / "vk.json").exists():
        return
    keys.mkdir(exist_ok=True)
    start = time.monotonic()
    power = math.ceil(math.log2(constraints + 3))
    modules = Path(shutil.which("snarkjs")).resolve().parents[2]
    run(*NODE, HERE / "setup.cjs", modules, power, os.cpu_count(), "phase1.ptau", cwd=work)
    run(*snarkjs(), "groth16", "setup", f"{name}_main.r1cs", "phase1.ptau", "first.zkey", cwd=work)
    (work / "phase1.ptau").unlink()
    run(*snarkjs(), "zkey", "contribute", "first.zkey", keys / "circuit.zkey", cwd=work,
        stdin=secrets.token_hex(32) + "\n")
    (work / "first.zkey").unlink()
    *_, peak = run(*snarkjs(), "zkey", "export", "verificationkey", keys / "circuit.zkey", keys / "vk.json", cwd=work)
    report(step="setup", power=power, seconds=round(time.monotonic() - start, 1), peak_mib=peak)


def prove(name, work, prover, cairo):
    constraints = json.loads((work / "circuit.json").read_text())["constraints"]
    setup(name, work)
    keys = work / "keys"
    run(*NODE, HERE / "test/sample.cjs", name, work / "input.json", cwd=HERE)
    _, _, witness, _ = run(*snarkjs(), "wtns", "calculate", work / f"{name}_main_js/{name}_main.wasm", "input.json",
                           "witness.wtns", cwd=work)
    if constraints < 1 << 20:
        run(*snarkjs(), "wtns", "check", f"{name}_main.r1cs", "witness.wtns", cwd=work)
    command = ["rapidsnark"] if prover == "rapidsnark" else [*snarkjs(), "groth16", "prove"]
    timer = ["/usr/bin/time", "-f", "peak %M"] if Path("/usr/bin/time").exists() and os.uname().sysname == "Linux" else []
    _, text, seconds, _ = run(*timer, *command, keys / "circuit.zkey", "witness.wtns", "proof.json", "public.json",
                              cwd=work)
    peak = [int(line.split()[1]) // 1024 for line in text.splitlines() if line.startswith("peak ")]
    # rapidsnark leaves out the curve, which garaga needs.
    proof = json.loads((work / "proof.json").read_text())
    (work / "proof.json").write_text(json.dumps({**proof, "curve": "bn128"}))
    verify = [*snarkjs(), "groth16", "verify", keys / "vk.json"]
    run(*verify, "public.json", "proof.json", cwd=work)
    public = json.loads((work / "public.json").read_text())
    if public != [json.loads((work / "input.json").read_text())["statement"]]:
        raise SystemExit("the proof has another public input")
    (work / "changed.json").write_text(json.dumps([str(int(public[0]) + 1)]))
    code, *_ = run(*verify, "changed.json", "proof.json", cwd=work, ok=False)
    if not code:
        raise SystemExit("a changed statement was accepted")
    report(step="proof", name=name, constraints=constraints, prover=prover, witness_seconds=witness,
           prove_seconds=seconds, prove_peak_mib=peak[0] if peak else None, changed_statement="refused")
    if cairo:
        verify_cairo(work, public[0])


def verify_cairo(work, statement):
    shutil.copyfile(work / "keys/vk.json", work / "vk.json")
    shutil.rmtree(work / "verifier", ignore_errors=True)
    run("garaga", "gen", "--system", "groth16", "--vk", "vk.json", "--project-name", "verifier", cwd=work)
    package = work / "verifier"
    manifest = (package / "Scarb.toml").read_text()
    if manifest.count('tag = "v2.0.0"') != 1:
        raise SystemExit("unexpected Garaga manifest")
    (package / "Scarb.toml").write_text(manifest.replace('tag = "v2.0.0"', f'rev = "{RELEASE}"')
                                        + '\n[tool.scarb]\nallow-prebuilt-plugins = ["snforge_std"]\n')
    shutil.copyfile(HERE / "Scarb.lock", package / "Scarb.lock")
    shutil.copyfile(HERE / "test/verify.cairo", package / "tests/test_contract.cairo")
    run("garaga", "calldata", "--system", "groth16", "--vk", "vk.json", "--proof", "proof.json", "--public-inputs",
        "public.json", "--format", "snforge", "--output-path", package / "tests", cwd=work)
    number = int(statement)
    (package / "tests/statement.txt").write_text(f"{number % 2**128:#x}\n{number >> 128:#x}\n")
    _, text, seconds, _ = run("snforge", "test", "--detailed-resources", cwd=package)
    if "1 passed, 0 failed" not in text:
        raise SystemExit(text[-3000:])
    gas = [line.strip() for line in text.splitlines() if "gas:" in line]
    report(step="cairo", seconds=seconds, resources=gas, accepted=1, changed_statement="refused")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("step", choices=["compile", "setup", "prove"])
    parser.add_argument("name")
    parser.add_argument("work", type=Path)
    parser.add_argument("--prover", choices=["snarkjs", "rapidsnark"], default="snarkjs")
    parser.add_argument("--cairo", action="store_true")
    given = parser.parse_args()
    folder = given.work.resolve()
    if given.step == "compile":
        compile_circuit(given.name, folder)
    elif given.step == "setup":
        setup(given.name, folder)
    else:
        prove(given.name, folder, given.prover, given.cairo)
