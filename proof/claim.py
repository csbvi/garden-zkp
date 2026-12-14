"""Prove award completion and two withdrawals on the same frozen vault."""
import json
from pathlib import Path
import shutil
from tempfile import TemporaryDirectory

from poseidon_py.poseidon_hash import poseidon_hash_many as poseidon

from integration.records import DAY, digest, require
from recovery.archive import Archive, Replica, restore
from scripts.envelope import ROOT
from .roots import SCALAR_MODULUS, commit, split
from .run import cairo, compile_entry, decimal, execute, setup


def domain():
    return [int.from_bytes(b"VAULT", "big"), 1, int.from_bytes(b"SN_SEPOLIA", "big"), 0,
            1, 0, 2, 0, 42, 0, 1, 4]


def commitment(note):
    return commit([10, note["beneficiary"], note["serial"], note["face"], note["paid"],
                   note["start"], note["duration"]])


def marker(note):
    return split(commit([7, note["serial"], domain()[2], 1]))[0]


def tag(value):
    return int.from_bytes(value.encode("ascii"), "big")


def pairwise(values):
    return [limb for value in values for limb in split(value)]


def terminal(files, archive, authority, previous):
    """The issuer authenticates the snapshot, chosen quorum and score binding."""
    vector = list(map(int, json.loads(files['public0.json'])))
    context, budget = files['context'], 100000000
    require(len(vector) == 14 and all(0 <= x < SCALAR_MODULUS for x in vector))
    require(vector[9:11] == [1, 2] and vector[11:] == [budget, *split(context)])
    require(vector[7] == previous and 0 < archive < 2**256)
    key = poseidon([tag("RECEIPT"), 1, 2, 101, 2, 7])
    prefix = poseidon([tag("PREFIX"), 0, key, 101, budget, 2, 1, 3, tag("REWARD"), 3])
    # The reserve missed the day-three seal and is still unimported.
    fields = [tag("VAULT"), 1, tag("SN_SEPOLIA"), 0, 1, 0, 2, 0, 42, 0, 1, 7,
              0, 0, *split(authority), prefix, 3, 31, 0, 32, 0, 33, 0, 3]
    deadline = 9 * DAY
    decision = poseidon([tag("AWARD_INPUTS"), *fields, deadline, *pairwise(vector[8:])])
    masked = poseidon([tag("MASKED"), *pairwise(vector[:7])])
    root = poseidon([tag("AWARD_OUTPUTS"), decision, masked, *split(previous), *split(archive)])
    return masked, [*fields, decision, deadline, budget, *split(root), *split(archive)]


def issue(grant, view, secret, files, archive):
    trace = json.loads((ROOT / "model/fixtures/expected.json").read_bytes())["rehearsal"]
    amount = int(trace["awards"][3])
    partial = int(trace["vested"][trace["days"].index("122")])
    require(grant["kind"] == "grant" and grant["source"] == "payback")
    require(grant["amount"] == amount and grant["paid"] == 0 and grant["start"] == 4 * DAY)
    require(grant["duration"] == 406 and len(grant["serial"]) == 32)
    note = dict(beneficiary=3, serial=int(grant["serial"], 16), face=amount, paid=0,
                start=grant["start"], duration=grant["duration"])
    authority = commit([6, note["beneficiary"], secret, 0])
    previous = commitment(note)
    change = dict(note, serial=commit([8, note["serial"], partial, note["start"]]), paid=partial)
    child = commitment(change)
    replicas = [Replica() for _ in range(3)]
    core = digest("partial", [previous, marker(note), partial, child])
    saved = Archive.publish(core, {3: {"grant": change}}, {3: view.public_key()}, replicas,
                            trusted=tuple(r.public for r in replicas))
    masked, award = terminal(files, archive, authority, previous)
    anchor = poseidon([tag("AWARD"), 0, poseidon(award)])
    # No sealed day before this freeze. Both the sequence and checkpoint are zero.
    base = domain() + [0, 0]
    first = (base + [anchor] + split(authority) + [0, marker(note), 71, partial] +
             split(child) + split(saved.digest) + [126 * DAY])
    # Restore only the authenticated ciphertext before constructing the final input.
    recovered = restore(saved, replicas[1:], view)["grant"]
    require(commitment(recovered) == child)
    digest1 = poseidon(first)
    notes = poseidon([tag("CHANGE"), anchor, *split(child), digest1])
    second = (base + [notes] + split(authority) + [0, marker(recovered), 71, amount - partial] +
              [0, 0, 0, 0, 410 * DAY])
    return award, [(first, note, secret, [0, masked, *award]),
                   (second, recovered, secret, [digest1, anchor])]


def generate(work, sample, number):
    words, note, secret, prior = sample
    require(len(words) == 26)
    inputs = dict(statement=words, key=secret, epoch=0, **note)

    def witness(values, reject=False):
        private = work / "private.json"
        try:
            private.write_text(json.dumps(decimal(values)))
            execute(work, "node", "close_js/generate_witness.js", "close_js/close.wasm",
                    private.name, "grant.wtns", reject=reject)
        finally:
            private.unlink(missing_ok=True)

    # Check validity first. Then mutate the time, key, paid counter and requested amount.
    witness(inputs)
    early, excess = words[:], words[:]
    early[25] -= 1
    excess[20] += 1
    if not number:
        # Keep change consistent. Only the vesting limit forbids the extra unit.
        paid = note["paid"] + excess[20]
        serial = commit([8, note["serial"], paid, note["start"]])
        excess[21:23] = split(commitment(dict(note, serial=serial, paid=paid)))
    for bad in (dict(inputs, statement=early), dict(inputs, statement=excess),
                dict(inputs, paid=note["paid"] + 1), dict(inputs, key=secret + 1)):
        witness(bad, reject=True)
    witness(inputs)
    proof, public = f"proof{number}.json", f"public{number}.json"
    execute(work, "snarkjs", "groth16", "prove", "close.zkey", "grant.wtns", proof, public)
    values = list(map(int, json.loads((work / public).read_text())))
    require(values[0] == commitment(note) and values[1] != 0 and values[2:] == words)
    require("OK!" in execute(work, "snarkjs", "groth16", "verify", "vk.json", public, proof))
    altered = values[:]
    altered[2+19] += 1
    (work / "altered.json").write_text(json.dumps(list(map(str, altered))))
    out = execute(work, "snarkjs", "groth16", "verify", "vk.json", "altered.json", proof,
                  reject=True)
    require("Invalid proof" in out)
    return words, prior


def verify_claims(grant, view, secret, files, archive):
    """Complete funding and pay the verified third award on a frozen test vault."""
    modules = Path(shutil.which("circom2")).parent.parent
    with TemporaryDirectory(prefix="grant-spend-") as directory:
        work = Path(directory)
        circuit = compile_entry(work, modules, grant=True)
        require(circuit == "9d0899fabe544b455a9e5b4bd5c5ca3916c505316d8b367d8070c6cb0eed56be")
        key = setup(work, power=12)
        print(f"Grant R1CS sha256 {circuit}, disposable VK sha256 {key}", flush=True)
        award, samples = issue(grant, view, secret, files, archive)
        terminal_dir = work / "award"
        terminal_dir.mkdir()
        for name in ("proof0.json", "public0.json", "vk.json"):
            (terminal_dir / name).write_bytes(files[name])
        trials = []
        for index, sample in enumerate(samples):
            words, prior = generate(work, sample, index)
            trials.append((work, words, prior))
        trials.append((terminal_dir, award, []))
        cairo(work, trials, grant=True)
        print("The frozen vault imported 100000000 once and paid 15024 and 34976 from its verified award.", flush=True)
