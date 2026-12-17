"""Single-host REP3 experiment. All keys and witnesses are disposable."""

import ipaddress
import json
from datetime import datetime, timedelta, timezone
from hashlib import sha256
from pathlib import Path
import secrets
import shutil
import socket
import subprocess
from tempfile import TemporaryDirectory
from time import monotonic

from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives import hashes, serialization

from integration.reader import enrollment, inspect, member
from integration.receipts import fold, root
from integration.records import DAY, digest, require
from recovery.archive import restore
from recovery.fixture import rehearse
from .custody import install_custody_test, install_verifier
from .roots import EntryBinding, OpeningPin, public_words, split
from .authorization import retrieve, verify

HERE = Path(__file__).resolve().parent
COMMON = ["--curve", "BN254", "--protocol", "REP3"]


def sources(fixture):
    """Check the linked local artifacts before projecting separate source inputs."""
    record = fixture.public["statement"]
    words = public_words(record)
    binding = fixture.binding
    require(type(binding) is EntryBinding)
    seen = inspect(fixture.public, fixture.anchor, fixture.observers, 3*DAY)
    outcome = member(fixture, seen)
    require(outcome["accepted"] and outcome["cash_after"] == 0)
    require(fixture.archive.digest == int(record["archive_digest"]))
    recovery_root = int(record["recovery_root"])
    encrypted = retrieve(recovery_root, fixture.replicas)
    require(fixture.archive.root == encrypted.bulletin)

    def opening_for(who, view, count):
        package = restore(fixture.archive, fixture.replicas, view)
        require(package["who"] == who and len(package["rights"]) == count)
        require(all(note["paid"] == 0 for note in package["rights"]))
        return package

    require(fixture.intent["body"]["subject"] == 3)
    holder = opening_for(3, fixture.view, 1)
    require(holder["entry"] == digest("state", outcome))
    require(holder["rights"][0]["amount"] == outcome["principal"])
    require(holder["rights"][0]["kind"] == "lp")
    state = fold(holder["entry"], fixture.index, fixture.state_path)
    core = {k: v for k, v in record.items() if k not in ("archive_digest", "recovery_root")}
    core["next_root"] = str(state)
    require(fixture.archive.core == digest("core", [core, fixture.opening, holder["authority"]]))
    require(fixture.opening[0] == binding.snapshot(outcome["principal"]))
    require(fixture.entry_core == binding.core(record, state, outcome))
    require([offer["body"]["fee"] for offer in fixture.offers] == [1500, 800])
    mask = [int(slot == fixture.index) for slot in range(8)]
    require(fixture.intent["body"]["amount"] == int(record["imported_deposits"]))
    order = dict(mask=mask, accepted=mask[:], entrySalt=binding.entry_salt,
                 candidateTree=split(root(fixture.candidate)),
                 gross=[bit * fixture.intent["body"]["amount"] for bit in mask],
                 charge=outcome["fee"], net=outcome["principal"])
    opening = dict(holders=[], grant=[], openingSalt=binding.opening_salt,
                   snapshotSalt=binding.snapshot_salt, stateTree=split(state))
    for i in (1, 2):
        position, award = opening_for(i, fixture.other_views[i], 2)["rights"]
        require(position["kind"] == "lp" and award["kind"] == "grant")
        require(award["source"] == "fee" and award["duration"] == 406 and award["start"] == 3*DAY)
        opening["holders"].append(position["amount"])
        opening["grant"].append(award["amount"])
    require(tuple(opening["holders"]) == binding.holders)
    require(opening["grant"] == binding.grants(order["charge"]))
    for who, amounts in enumerate(zip([*opening["holders"], order["net"]], [*opening["grant"], 0]), 1):
        require(encrypted.restore(recovery_root, who, binding.key(who)) == amounts)
    preimages = verify(binding, fixture.consent, words, fixture.index, order["net"], order["charge"])
    opening.update(recoveryKeys=list(binding.recovery_keys), nonce=encrypted.nonce,
                   ciphertext=list(encrypted.ciphertext), bulletin=split(encrypted.bulletin))
    order.update(signer=list(binding.signer), signature=list(fixture.consent), preimages=list(preimages),
                 holderSalt=binding.holder_salt, enrollment=split(enrollment(fixture)))
    return words, opening, order


def decimal(data):
    return {k: list(map(str, v)) if isinstance(v, list) else str(v) for k, v in data.items()}


def execute(work, *argv, data=None, reject=False, timeout=240):
    # A worker may include a witness fragment in diagnostics. Do not forward it.
    process = subprocess.run(argv, cwd=work, input=data, stdout=subprocess.PIPE,
                             stderr=subprocess.STDOUT, timeout=timeout)
    if (process.returncode == 0) == reject:
        raise RuntimeError(f"{Path(argv[0]).name} {argv[1]} unexpected status {process.returncode}")
    return process.stdout.decode()


def compile_entry(work, modules, *, grant=False):
    relation = "claim.circom" if grant else "close.circom"
    shutil.copyfile(HERE / relation, work / "close.circom")
    shutil.copyfile(HERE / "bounds.circom", work / "bounds.circom")
    libraries = ["poseidon", "poseidon_constants"]
    if not grant:
        libraries.extend("eddsaposeidon bitify aliascheck compconstant comparators binsum babyjub "
                         "escalarmulany escalarmulfix mux3 montgomery".split())
    for name in libraries:
        lib = name + ".circom"
        shutil.copyfile(modules / "circomlib/circuits" / lib, work / lib)
    execute(work, "circom2", "close.circom", "--r1cs", "--sym", "--O2", "--wasm")
    circuit = sha256((work / "close.r1cs").read_bytes()).hexdigest()
    expected = ("9d0899fabe544b455a9e5b4bd5c5ca3916c505316d8b367d8070c6cb0eed56be" if grant else
                "4ab704c9d8dcae8985bafb488e8489c8393b01d93f6b99813024fd03c18e7fa5")
    if circuit != expected:
        raise ValueError(f"unexpected {relation} R1CS digest {circuit}")
    return circuit


def setup(work, *, power=14):
    def entropy():
        return secrets.token_hex(32).encode() + b"\n"

    execute(work, "snarkjs", "powersoftau", "new", "bn128", str(power), "zero.ptau")
    execute(work, "snarkjs", "powersoftau", "contribute", "zero.ptau", "one.ptau", data=entropy())
    execute(work, "snarkjs", "powersoftau", "prepare", "phase2", "one.ptau", "p2.ptau", timeout=600)
    execute(work, "snarkjs", "groth16", "setup", "close.r1cs", "p2.ptau", "pre.zkey")
    execute(work, "snarkjs", "zkey", "contribute", "pre.zkey", "close.zkey", data=entropy())
    execute(work, "snarkjs", "zkey", "export", "verificationkey", "close.zkey", "vk.json")
    return sha256((work / "vk.json").read_bytes()).hexdigest()


def network(work):
    listeners = [socket.socket() for _ in range(3)]
    try:
        for sock in listeners:
            sock.bind(("127.0.0.1", 0))
        ports = [sock.getsockname()[1] for sock in listeners]
    finally:
        for sock in listeners:
            sock.close()
    for i in range(3):
        key = ec.generate_private_key(ec.SECP256R1())
        now = datetime.now(timezone.utc)
        name = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, "localhost")])
        ip = x509.IPAddress(ipaddress.ip_address("127.0.0.1"))
        cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name)
                .public_key(key.public_key()).serial_number(x509.random_serial_number())
                .not_valid_before(now - timedelta(minutes=5)).not_valid_after(now + timedelta(hours=1))
                .add_extension(x509.SubjectAlternativeName([ip, x509.DNSName("localhost")]), False)
                .sign(key, hashes.SHA256()))
        der = serialization.Encoding.DER
        (work / f"key{i}.der").write_bytes(key.private_bytes(
            der, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
        (work / f"cert{i}.der").write_bytes(cert.public_bytes(der))
        own = f'[network]\nmy_id={i}\nbind_addr="127.0.0.1:{ports[i]}"\nkey_path="key{i}.der"\n'
        peers = ''.join(f'[[network.parties]]\nid={j}\ndns_name="127.0.0.1:{ports[j]}"\n'
                        f'cert_path="cert{j}.der"\n' for j in range(3))
        (work / f"party{i}.toml").write_text(own + peers)


def share(work, public, name, source):
    path = work / (name + ".json")
    path.write_text(json.dumps(decimal(dict(source, **public))))
    try:
        execute(work, "co-circom", "split-input", "--input", path.name, "--out-dir", ".",
                "--circuit", "close.circom", *COMMON)
    finally:
        path.unlink()


def merge(work, *additional, test_ingestion=True):
    def combine(i, second, reject=False):
        inputs = ["--inputs", f"opening.json.{i}.shared", "--inputs", second]
        for name in additional:
            inputs.extend(["--inputs", f"{name}.json.{i}.shared"])
        execute(work, "co-circom", "merge-input-shares", *inputs, "--circuit", "close.circom",
                "--out", f"in{i}", *COMMON, reject=reject)

    if test_ingestion:
        # Stop at share ingestion on loss or truncation. No aborted proof is published.
        (work / "truncated").write_bytes((work / "order.json.0.shared").read_bytes()[:3])
        for bad in ("withheld", "truncated"):
            combine(0, bad, reject=True)
            require(not (work / "in0").exists())
    for i in range(3):
        combine(i, f"order.json.{i}.shared")


def three(work, command):
    jobs = []
    try:
        for i in range(3):
            jobs.append(subprocess.Popen(["co-circom", *command(i), "--config", f"party{i}.toml",
                                          *COMMON], cwd=work, stdout=subprocess.DEVNULL,
                                         stderr=subprocess.DEVNULL))
        for job in jobs:
            if job.wait(timeout=240):
                raise RuntimeError(f"{command(0)[0]} party failed")
    finally:
        for job in jobs:
            if job.poll() is None:
                job.kill()
                job.wait()


def collaborate(work, words, opening, order, *, test_ingestion=True):
    public = dict(publicWords=words)
    share(work, public, "opening", opening)
    share(work, public, "order", order)
    merge(work, test_ingestion=test_ingestion)
    network(work)
    three(work, lambda i: ["generate-witness", "--input", f"in{i}", "--out", f"w{i}",
                           "--circuit", "close.circom", "-O2"])
    three(work, lambda i: ["generate-proof", "groth16", "--witness", f"w{i}", "--out",
                           f"proof{i}.json", "--zkey", "close.zkey", "--public-input",
                           f"public{i}.json"])
    for i in range(3):
        require(json.loads((work / f"public{i}.json").read_text()) == list(map(str, words)))
        result = execute(work, "snarkjs", "groth16", "verify", "vk.json",
                         f"public{i}.json", f"proof{i}.json")
        require("OK!" in result)


PUBLIC_FILES = ("proof0.json", "public0.json", "vk.json")


def export_proof(work, key, index=0):
    """Take a public snapshot independent of the worker files and their lifetime."""
    files = {"vk.json": (work / "vk.json").read_bytes()}
    require(sha256(files["vk.json"]).hexdigest() == key)
    for name in ("proof", "public"):
        files[f"{name}0.json"] = (work / f"{name}{index}.json").read_bytes()
    return files


def stage_proof(directory, files):
    directory.mkdir()
    for name in PUBLIC_FILES:
        (directory / name).write_bytes(files[name])


def prove_entry(work, sample, index, key, *, test_ingestion=True):
    words, opening, order = sources(sample)
    require(len(words) == 53 and all(0 <= n < 2**128 for n in words))
    worker = work / f"trial{index}"
    worker.mkdir()
    for path in (*work.glob("*.circom"), work / "close.zkey", work / "vk.json"):
        (worker / path.name).hardlink_to(path)
    collaborate(worker, words, opening, order, test_ingestion=test_ingestion)
    files = export_proof(worker, key)
    require(json.loads(files["public0.json"]) == list(map(str, words)))
    return files, words, []


def generate_verifier(work, *, grant=False):
    execute(work, "garaga", "gen", "--system", "groth16", "--vk", "vk.json",
            "--project-name", "local_entry")
    verifier = work / "local_entry"
    manifest = verifier / "Scarb.toml"
    tag = 'tag = "v2.0.0"'
    release = 'rev = "e63fd40d9c462e4e0554502ddddf250d1b2aa457"'
    require(manifest.read_text().count(tag) == 1)
    manifest.write_text(manifest.read_text().replace(tag, release))
    shutil.copyfile(HERE / "Scarb.lock", verifier / "Scarb.lock")
    with manifest.open("a") as file:
        file.write('\n[tool.scarb]\nallow-prebuilt-plugins = ["snforge_std"]\n')
    install_custody_test(verifier, grant=grant)
    return verifier


def write_calldata(directory, tests, i, prefix):
    execute(directory, "garaga", "calldata", "--system", "groth16", "--vk", "vk.json",
            "--proof", "proof0.json", "--public-inputs", "public0.json",
            "--format", "snforge", "--output-path", tests)
    raw = tests / "proof_calldata.txt"
    header = "".join(f"{value:#x}\n" for value in prefix)
    (tests / f"proof{i}.txt").write_text(header + raw.read_text())


def cairo(trials, checkpoint, *, grant=False):
    """Rebuild the direct Garaga package with only public material."""
    require(len(trials) == (5 if grant else 2))
    require(trials[0][0]["vk.json"] == trials[1][0]["vk.json"])
    with TemporaryDirectory(prefix="garaga-") as directory:
        public = []
        for i, (files, words, prefix) in enumerate(trials):
            path = Path(directory) / str(i)
            stage_proof(path, files)
            public.append((path, words, prefix))
        if not grant:
            modules = Path(shutil.which("circom2")).parent.parent
            for i, (path, _, _) in enumerate(public):
                execute(path, "node", HERE / "tamper.cjs", modules, public[1-i][0] / "public0.json")
            print("snarkjs rejected 106 altered inputs and both exchanged vectors", flush=True)
        verify_cairo(public, checkpoint, grant=grant)


def stage_checkpoint(tests, checkpoint):
    require(len(checkpoint) == 4)
    (tests / "prior.txt").write_text("".join(f"{word:#x}\n" for word in checkpoint))


def verify_cairo(trials, checkpoint, *, grant):
    verifier = generate_verifier(trials[0][0], grant=grant)
    tests = verifier / "tests"
    stage_checkpoint(tests, checkpoint)
    if grant:
        for name, index in (("award", 2), ("entry", 3)):
            directory = trials[index][0]
            execute(directory, "garaga", "gen", "--system", "groth16", "--vk", "vk.json",
                    "--project-name", "local_" + name)
            install_verifier(verifier, directory / ("local_" + name), name)
    else:
        shutil.copyfile(HERE / "verify.cairo", tests / "test_contract.cairo")
    for i, (directory, expected, prefix) in enumerate(trials):
        if grant and i == 2:
            require(len(expected) == 32 and len(prefix) == 54)
        elif grant and i < 2:
            require(len(expected) == 26 and len(prefix) == (34 if i == 0 else 2))
        else:
            require(not prefix and len(expected) == 53 and all(0 <= word < 2**128 for word in expected))
        (tests / f"expected{i}.txt").write_text("".join(f"{v:#x}\n" for v in expected))
        write_calldata(directory, tests, i, prefix)
    # Report only compiler and case diagnostics from the public harness.
    # One cumulative test includes deployments and many accepted and rejected
    # transactions. This test-only allowance does not modify the contracts.
    command = ["snforge", "test", "--detailed-resources"]
    if grant:
        command.extend(["--max-n-steps", "40000000"])
        sizes = [len((tests / f"proof{i}.txt").read_text().splitlines()) for i in range(5)]
        print(f"Calldata felts (partial, final, award, entry, alternate): {sizes}", flush=True)
    result = subprocess.run(command, cwd=verifier, stdout=subprocess.PIPE,
                            stderr=subprocess.STDOUT, timeout=420, text=True)
    if result.returncode:
        for line in result.stdout.splitlines():
            if line.strip().startswith(("error", "-->", "[FAIL]", "Failure data:")):
                print(line[:220])
        raise RuntimeError("generated Cairo entry or custody verification failed")
    result = result.stdout
    for line in result.splitlines():
        if line.strip().startswith(("[PASS]", "sierra gas:", "syscalls:")):
            print(line.strip(), flush=True)
    if grant:
        require("1 passed, 0 failed" in result and "frozen_grant_paid_once" in result)
    else:
        require("2 passed, 0 failed" in result and "check_joint_close" in result
                and "verified_entry_reaches_custody" in result)
    require((HERE / "Scarb.lock").read_bytes() == (verifier / "Scarb.lock").read_bytes())


def verify_entry(fixture, pin, *, public_trials=None):
    checkpoint = pin.check(fixture)
    modules = Path(shutil.which("circom2")).parent.parent
    start = monotonic()

    def report(label):
        print(f"{monotonic()-start:.1f}s {label}", flush=True)

    with TemporaryDirectory(prefix="joint-close-") as directory:
        work = Path(directory)
        circuit = compile_entry(work, modules)
        report(f"compiled R1CS sha256 {circuit}")
        key = setup(work)
        report(f"disposable VK sha256 {key}")
        trials = []
        # New accounts, signatures, archive and a different active slot. Both
        # proofs must verify against the original, unchanged key.
        alternate = OpeningPin()
        other = rehearse(index=(fixture.index + 3) % 8, bind=alternate.enroll)
        alternate.check(other)
        for i, sample in enumerate((fixture, other)):
            trials.append(prove_entry(work, sample, i, key))
            report(f"entry {i+1}: three REP3 outputs verified by snarkjs")
    first, second = (trial[1] for trial in trials)
    require(all(first[i:i+2] != second[i:i+2] for i in (15, 24, 41)))
    cairo(trials, checkpoint)
    if public_trials is not None:
        public_trials.extend(files for files, _, _ in trials)
    report("GardenVault sealed the matching entry and the reader consumed its activated checkpoint")
    report("one direct Garaga key verified both entries and rejected substitutions")
    return True


if __name__ == "__main__":
    pin = OpeningPin()
    verify_entry(rehearse(bind=pin.enroll), pin)
