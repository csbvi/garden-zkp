"""Mutate witness wires on a disjoint public example, bypassing the generator."""

import json
import secrets
from dataclasses import replace
from pathlib import Path
import shutil
from tempfile import TemporaryDirectory

from integration.records import require
from scripts.envelope import ROOT
from .authorization import authorize, encrypt_opening, source, verify
from .roots import EntryBinding, public_words, split
from .run import compile_entry, decimal, execute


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
    candidate = int(record["inbox_root"])
    state = int(record["next_root"])
    opening = dict(holders=list(map(int, fixture["holders"])), grant=list(map(int, result["fees"])),
                   openingSalt=50, snapshotSalt=77, stateTree=split(state))
    mask = [0, 0, 1, 0, 0, 0, 0, 0]
    gross = int(fixture["entry"])
    order = dict(mask=mask, accepted=mask[:], gross=[flag*gross for flag in mask],
                 charge=sum(opening["grant"]), net=int(result["lp"][2]), entrySalt=90,
                 candidateTree=split(candidate))
    seed = sum(opening["holders"])
    record.update(previous_ledger_total=str(seed), imported_deposits=str(gross),
                  next_ledger_total=str(seed+gross))
    key = secrets.token_hex(32)
    binding = EntryBinding(tuple(opening["holders"]), opening["openingSalt"],
                           order["entrySalt"], opening["snapshotSalt"], signer=source("public", seed=key))
    record.update(previous_root=str(binding.previous()), inbox_root=str(binding.inbox(candidate, 2, gross, 1500)))
    encrypted = encrypt_opening(binding, int(record["recovery_root"]),
                                [*opening["holders"], order["net"]], [*opening["grant"], 0])
    record.update(recovery_root=str(encrypted.root()), authority_root=str(binding.authority(42)))
    record["next_root"] = str(binding.successor(record, state, dict(principal=order["net"], fee=order["charge"])))
    words = public_words(record)
    signature = authorize(key, words, 2, order["net"], order["charge"])
    preimages = verify(binding, signature, words, 2, order["net"], order["charge"])
    opening.update(recoveryKeys=list(binding.recovery_keys), nonce=encrypted.nonce,
                   ciphertext=list(encrypted.ciphertext), bulletin=split(encrypted.bulletin))
    order.update(signer=list(binding.signer), signature=list(signature), preimages=list(preimages),
                 holderSalt=binding.holder_salt, enrollment=split(42))
    modules = Path(shutil.which("circom2")).parent.parent
    with TemporaryDirectory(prefix="hostile-entry-") as directory:
        work = Path(directory)
        compile_entry(work, modules)
        witness = decimal(dict(publicWords=words, **opening, **order))
        (work / "control.json").write_text(json.dumps(witness))
        execute(work, "node", "close_js/generate_witness.js", "close_js/close.wasm",
                "control.json", "control.wtns")
        execute(work, "snarkjs", "wtns", "check", "close.r1cs", "control.wtns")
        # A fresh signature and a consistent public root must not legitimize
        # encryption to a stranger or encryption of the wrong economic result.
        stranger = replace(binding, recovery_keys=tuple(reversed(binding.recovery_keys)))
        for recipient, amount in ((stranger, order["net"]), (binding, order["net"] + 1)):
            forged = encrypt_opening(recipient, encrypted.bulletin, [*opening["holders"], amount],
                                     [*opening["grant"], 0])
            updated = dict(record, recovery_root=str(forged.root()))
            updated["next_root"] = str(binding.successor(
                updated, state, dict(principal=order["net"], fee=order["charge"])))
            public = public_words(updated)
            signed = authorize(key, public, 2, order["net"], order["charge"])
            points = verify(binding, signed, public, 2, order["net"], order["charge"])
            attack = dict(witness, **decimal(dict(publicWords=public, nonce=forged.nonce,
                          ciphertext=list(forged.ciphertext), signature=list(signed), preimages=list(points))))
            (work / "forged.json").write_text(json.dumps(attack))
            error = execute(work, "node", "close_js/generate_witness.js", "close_js/close.wasm",
                            "forged.json", "forged.wtns", reject=True)
            require("RecoveryNote" in error)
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
            "stateTree[1]": opening["stateTree"][1] ^ 1,
            "candidateTree[0]": order["candidateTree"][0] ^ 1,
            "openingSalt": opening["openingSalt"] ^ 1,
            "snapshotSalt": opening["snapshotSalt"] ^ 1,
            "entrySalt": order["entrySalt"] ^ 1,
            "signature[2]": signature[2] ^ 1,
            "signature[0]": signature[0] ^ 1,
            "signer[0]": binding.signer[0] ^ 1,
            "preimages[0]": preimages[0] ^ 1,
            "enrollment[0]": 43,
            "holderSalt": binding.holder_salt ^ 1,
            "recoveryKeys[0]": binding.recovery_keys[0] ^ 1,
            "ciphertext[0]": encrypted.ciphertext[0] ^ 1,
            "ciphertext[7]": encrypted.ciphertext[7] ^ 1,
            "ciphertext[11]": encrypted.ciphertext[11] ^ 1,
            "nonce": encrypted.nonce ^ 1,
            "bulletin[0]": opening["bulletin"][0] ^ 1,
        }
        for field, value in mutations.items():
            wire = wires["main." + field]
            require(wire > len(words))
            pos = start + wire * 32
            changed = bytearray(baseline)
            require(changed[pos:pos+32] != value.to_bytes(32, "little"))
            changed[pos:pos+32] = value.to_bytes(32, "little")
            (work / "altered.wtns").write_bytes(changed)
            response = execute(work, "snarkjs", "wtns", "check", "close.r1cs", "altered.wtns",
                               reject=True)
            require("WITNESS IS NOT CORRECT" in response)
        return len(mutations)
