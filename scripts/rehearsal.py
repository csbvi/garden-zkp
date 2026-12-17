"""One offline synthetic run with entry, delayed-award and frozen-grant proofs."""

import json

from integration.reader import enrollment, inspect, member
from integration.records import DAY, digest
from proof.claim import verify_claims
from proof.roots import OpeningPin
from proof.authorization import retrieve
from proof.run import verify_entry
from recovery.archive import restore
from recovery.fixture import outage
from recovery.terminal import authorize, rotation
from scripts.envelope import ROOT, encode


def check(condition, label):
    if not condition:
        raise RuntimeError(label)


def refuse(call, name):
    try:
        call()
    except ValueError:
        return
    raise RuntimeError(f"unexpected acceptance of {name}")


def run():
    expected = json.loads((ROOT / "model/fixtures/expected.json").read_bytes())["rehearsal"]
    entry_proofs = []
    pin = OpeningPin()
    holder_secret = None
    verified_digest = verified_opening = None

    def check_entry(f):
        nonlocal verified_digest, verified_opening, holder_secret
        holder_secret = f.binding.credential(enrollment(f))
        seen = inspect(f.public, f.anchor, f.observers, 3 * DAY)
        result = member(f, seen)
        message = encode(f.public["statement"])
        record = seen["statement"]
        check(len(message) == 53 * 16, "unexpected statement length")
        check(record["archive_digest"] == f.archive.digest, "wrong archive")
        encrypted = retrieve(record["recovery_root"], f.replicas[1:])
        check(encrypted.bulletin == f.archive.root, "wrong recovery root")
        check(encrypted.restore(record["recovery_root"], 3, f.binding.key(3)) ==
              (result["principal"], 0), "wrong encrypted balance")
        package = restore(f.archive, f.replicas, f.view)
        check(package["entry"] == digest("state", result), "outcome mismatch")
        principal = int(expected["lp"][2])
        check(package["rights"][0]["amount"] == result["principal"] == principal,
              "entry principal mismatch")
        check(verify_entry(f, pin, public_trials=entry_proofs) is True, "joint proof failed")
        check(encode(f.public["statement"]) == message, "statement changed during proving")
        verified_digest = record["archive_digest"]
        verified_opening = f.opening

    sim = outage(before_disconnect=check_entry, bind=pin.enroll)
    check(verified_digest == sim.entry.digest, "unverified starting archive")
    vault, keys = sim.vault, sim.holder
    check(vault.base.digest != verified_digest, "missing offline update")
    check(vault.pinned == verified_opening, "changed earning snapshot")
    # The latest archive is new to the holder. Drop one replica for this download.
    latest = restore(vault.base, sim.replicas[1:], keys.view)
    principal, cash, ticket = latest["rights"]
    vault.freeze(vault.due)

    def reconcile(label):
        row = next(row for row in expected["freeze"] if row["event"] == label)
        check(vault.custody() == tuple(int(row[k]) for k in ("L", "T", "actual")),
              f"custody diverged at {label}")

    reconcile("ticket_frozen")
    collect = authorize(keys, ticket, ticket["amount"], ticket["to"])
    vault.spend(latest, ticket, collect, vault.due)
    refuse(lambda: vault.spend(latest, ticket, collect, vault.due), "ticket replay")
    reconcile("collect")
    vault.spend(latest, cash, authorize(keys, cash, cash["amount"]), vault.due)
    reconcile("exit")
    before = vault.custody()[2]
    amount = principal["amount"]
    vault.spend(latest, principal, authorize(keys, principal, amount), vault.due)
    decision = sim.score()
    reserve = vault.budget
    refuse(lambda: vault.complete(sim.backups[:1], decision), "one successor")
    check(vault.budget == reserve and vault.settled is None, "lost pending award")
    public_proof = {}
    issued = vault.complete(sim.backups[:2], decision, public_proof=public_proof)
    refuse(lambda: vault.complete(sim.backups, decision), "late award replay")
    check(vault.budget == vault.carry == vault.residue == 0, "award reserve mismatch")
    # Model order is first owner, three LP holders, second owner.
    for who, value in zip((4, 1, 2, 3, 5), expected["awards"], strict=True):
        view = keys.view if who == 3 else sim.other_views[who]
        rights = restore(issued, sim.replicas, view)["rights"]
        check(len(rights) == 1 and rights[0]["amount"] == int(value), "award recipient mismatch")
    print("All three REP3 award outputs verified. All five encrypted grants match the model.")
    opening = restore(issued, sim.replicas, keys.view)
    grant = opening["rights"][0]
    total = int(expected["awards"][3])
    check(grant["amount"] == total and grant["start"] == 4 * DAY, "late award mismatch")
    # The award verifier and both spend proofs must agree on the restored note.
    verify_claims(grant, keys.view, holder_secret, public_proof, issued.digest, entry_proofs, pin.checkpoint)
    partial = int(expected["vested"][expected["days"].index("122")])
    child = vault.spend(opening, grant, authorize(keys, grant, partial), 126 * DAY)
    change = restore(child, sim.replicas, keys.view)
    remaining = change["rights"][0]
    check(remaining["paid"] == partial, "missing partial payment")
    final = total - partial
    stale = authorize(keys, remaining, final)
    replacement, request = rotation(keys, vault.challenge)
    vault.rotate(request)
    maturity = 410 * DAY
    refuse(lambda: vault.spend(change, remaining, stale, maturity), "revoked authority")
    vault.spend(change, remaining, authorize(replacement, remaining, final), maturity)
    check(vault.custody() == (before - amount - total, 0, before - amount - total),
          "terminal custody mismatch")
    print("Synthetic receipt, archive, replay rejection, late award and maturity reconciled.")
    print("The full outage ledger and rotation are simulated. All transfers use test assets.")


if __name__ == "__main__":
    run()
