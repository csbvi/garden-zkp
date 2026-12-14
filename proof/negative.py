"""Mutate witness wires on a disjoint public example, bypassing the generator."""

import json
from pathlib import Path
import shutil
from tempfile import TemporaryDirectory

from integration.records import require
from scripts.envelope import ROOT, limbs
from .run import commitments, compile_entry, decimal, execute


def witness_section(data):
    require(data[:4] == b"wtns" and int.from_bytes(data[4:8], "little") == 2)
    offset = 12
    for _ in range(int.from_bytes(data[8:12], "little")):
        kind = int.from_bytes(data[offset:offset+4], "little")
        length = int.from_bytes(data[offset+4:offset+12], "little")
        offset += 12
        if kind == 2:
            require(length % 32 == 0 and offset + length <= len(data))
            return offset
        offset += length
    raise ValueError("missing witness section")


def hostile_witnesses():
    # No shares, ciphertexts or witnesses from the MPC run enter these controls.
    # This is the published four-decimal accounting example with synthetic roots.
    record = json.loads((ROOT / "protocol/close-vector.json").read_text())["record"]
    fixture = json.loads((ROOT / "model/fixtures/inputs.json").read_text())["reference"]
    result = json.loads((ROOT / "model/fixtures/expected.json").read_text())["reference"]
    opening = dict(holders=list(map(int, fixture["holders"])), grant=list(map(int, result["fees"])),
                   openingSalt=50)
    mask = [0, 0, 1, 0, 0, 0, 0, 0]
    gross = int(fixture["entry"])
    order = dict(mask=mask, accepted=mask[:], gross=[flag*gross for flag in mask],
                 charge=sum(opening["grant"]), net=int(result["lp"][2]), entrySalt=90)
    seed = sum(opening["holders"])
    record.update(previous_ledger_total=str(seed), imported_deposits=str(gross),
                  next_ledger_total=str(seed+gross))
    words = limbs(record)
    modules = Path(shutil.which("circom2")).parent.parent
    with TemporaryDirectory(prefix="hostile-entry-") as directory:
        work = Path(directory)
        circuit = compile_entry(work, modules)
        require(circuit == "bc85cb1c9ebc7a1a1da23ac3a829f8d84c4e3decb2b47c9f87576d732a9e512c")
        bindings = commitments(work, words, opening, order, modules)
        witness = decimal(dict(publicWords=words, commitments=bindings, **opening, **order))
        (work / "control.json").write_text(json.dumps(witness))
        execute(work, "node", "close_js/generate_witness.js", "close_js/close.wasm",
                "control.json", "control.wtns")
        execute(work, "snarkjs", "wtns", "check", "close.r1cs", "control.wtns")
        wires = {}
        for row in (work / "close.sym").read_text().splitlines():
            _, index, _, name = row.split(",")
            wires[name] = int(index)
        baseline = (work / "control.wtns").read_bytes()
        start = witness_section(baseline)
        mutations = {
            "grant[0]": opening["grant"][0]+1,
            "gross[0]": 1,
            "mask[2]": 0,
            "accepted[2]": 0,
            "charge": order["charge"]-1,
        }
        for field, value in mutations.items():
            wire = wires["main." + field]
            require(wire > len(words) + len(bindings))
            pos = start + wire * 32
            changed = bytearray(baseline)
            require(changed[pos:pos+32] != value.to_bytes(32, "little"))
            changed[pos:pos+32] = value.to_bytes(32, "little")
            (work / "altered.wtns").write_bytes(changed)
            response = execute(work, "snarkjs", "wtns", "check", "close.r1cs", "altered.wtns",
                               reject=True)
            require("WITNESS IS NOT CORRECT" in response)
        return len(mutations)
