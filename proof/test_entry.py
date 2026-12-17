"""Local spec tests for the synthetic entry profile."""

import unittest
from copy import copy, deepcopy
from dataclasses import replace
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
from unittest.mock import patch
from integration.receipts import fold, root
from integration.reader import inspect, member
from integration.records import DAY, digest
from proof.roots import EntryBinding, OpeningPin, ROOTS, SCALAR_MODULUS, public_words, split
from recovery.fixture import rehearse
from scripts.envelope import limbs


class DirectVerification(unittest.TestCase):
    def test_only_completed_public_artifacts_leave_proving(self):
        from proof.run import export_proof, stage_proof

        with TemporaryDirectory() as path:
            work = Path(path)
            public = {"vk.json": b"key", "public0.json": b"[1]", "proof0.json": b"proof"}
            for name, data in public.items():
                (work / name).write_bytes(data)
            for name in ("close.zkey", "w0", "in0", "private.json", "party0.toml"):
                (work / name).write_bytes(b"private")
            key = sha256(public["vk.json"]).hexdigest()
            self.assertEqual(export_proof(work, key), public)
            staged = work / "staged"
            stage_proof(staged, dict(public, context=123, private=b"hidden"))
            self.assertEqual({f.name: f.read_bytes() for f in staged.iterdir()}, public)
            (work / "vk.json").write_bytes(b"changed")
            with self.assertRaises(ValueError):
                export_proof(work, key)

    def test_direct_and_benchmark_reject_changed_entry_circuit(self):
        from proof.run import compile_entry
        with TemporaryDirectory() as path, patch("proof.run.execute") as command:
            work = Path(path)
            (work / "close.r1cs").write_bytes(b"changed")
            with patch("proof.run.shutil.copyfile"), self.assertRaises(ValueError):
                compile_entry(work, work)
            command.assert_called_once()

    def test_private_files_gone_before_direct_verification(self):
        from proof.run import verify_entry
        private = []
        proofs = []

        def setup(work):
            private.append(work)
            (work / "w0").write_bytes(b"witness")
            return "key"

        def verify(trials, checkpoint):
            self.assertEqual(trials, samples)
            self.assertFalse(private[0].exists())
            self.assertEqual(proofs, [])
            raise RuntimeError("rejected by Cairo")

        samples = [({"proof0.json": b"proof"}, [i] * 53, []) for i in (0, 1)]
        with (
            patch("builtins.print"),
            patch("proof.run.shutil.which", return_value="/bin/circom2"),
            patch("proof.run.compile_entry", return_value="fixture"),
            patch("proof.run.setup", setup),
            patch("proof.run.rehearse"), patch("proof.run.OpeningPin"),
            patch("proof.run.prove_entry", side_effect=samples),
            patch("proof.run.cairo", verify),
            self.assertRaisesRegex(RuntimeError, "rejected by Cairo"),
        ):
            verify_entry(SimpleNamespace(index=1), pin=unittest.mock.Mock(), public_trials=proofs)
        self.assertEqual(proofs, [])


class Entry(unittest.TestCase):
    def setUp(self):
        self.fixture = rehearse(bind=EntryBinding)

    def test_real_constraint_and_cross_verification_path(self):
        self.assertTrue((Path(__file__).parent / 'close.circom').is_file())
        from scripts.rehearsal import run
        run()

    def test_reject_mutated_reference_witnesses(self):
        from proof.negative import hostile_witnesses
        self.assertEqual(hostile_witnesses(), 22)

    def test_reject_signed_intent_for_different_action_or_holder(self):
        from proof.run import sources
        from integration.records import record

        for change in ({"action": "redeem"}, {"subject": 4}):
            def changed(purpose, **fields):
                if purpose == "intent":
                    fields.update(change)
                return record(purpose, **fields)

            # Sign and archive the altered order, including its fresh receipt.
            with patch("integration.fixture.record", changed):
                fixture = rehearse(bind=EntryBinding)
            with self.subTest(change=change), self.assertRaises(ValueError):
                sources(fixture)

    def test_member_consent_is_bound_to_the_exact_close(self):
        from proof.authorization import verify
        from proof.run import sources
        f = self.fixture
        words, opening, order = sources(f)
        self.assertNotIn("signature", opening)
        self.assertNotIn("recoveryKeys", order)
        for i in (4, 12, 15, 24, 38, 41, 49, 52):
            altered = words[:]
            altered[i] ^= 1
            with self.subTest(limb=i), self.assertRaises(ValueError):
                verify(f.binding, f.consent, altered, f.index, order["net"], order["charge"])
        for bad in ((0, 1, 0), (*f.consent[:2], SCALAR_MODULUS), (*f.consent[:2], f.consent[2] ^ 1)):
            with self.assertRaises(ValueError):
                verify(f.binding, bad, words, f.index, order["net"], order["charge"])
        f.consent = rehearse(bind=EntryBinding).consent
        with self.assertRaises(ValueError):
            sources(f)

    def test_encrypted_opening_survives_loss_and_rejects_strangers(self):
        from proof.authorization import retrieve
        from proof.run import sources
        f = self.fixture
        root = int(f.public["statement"]["recovery_root"])
        row = retrieve(root, f.replicas)
        del f.replicas[0].copies[("entry", root)]
        bad = replace(row, ciphertext=(*row.ciphertext[:-1], row.ciphertext[-1] ^ 1))
        f.replicas[1].copies[("entry", root)] = bad
        self.assertEqual(retrieve(root, f.replicas), row)
        for who, amounts in enumerate(((153000, 9000), (102000, 6000), (85000, 0)), 1):
            self.assertEqual(row.restore(root, who, f.binding.key(who)), amounts)
            with self.assertRaises(ValueError):
                row.restore(root, who, f.binding.key(who % 3 + 1))
        with self.assertRaises(ValueError):
            bad.restore(bad.root(), 3, f.binding.key(3))
        with self.assertRaises(ValueError):
            replace(row, nonce=2**126).root()
        del f.replicas[2].copies[("entry", root)]
        with self.assertRaises(ValueError):
            sources(f)

    def test_independent_checkpoint_rejects_another_valid_opening(self):
        from proof.run import verify_entry
        pin = OpeningPin()
        f = rehearse(bind=pin.enroll)
        pin.check(f)
        signed = f.binding.certificate
        for certificate in (signed[:1], signed[::-1], (signed[0], signed[0])):
            wrong = copy(f)
            wrong.binding = replace(f.binding, certificate=certificate)
            with self.assertRaises(ValueError):
                pin.check(wrong)
        with self.assertRaises(ValueError):
            OpeningPin().check(f)
        with self.assertRaises(ValueError):
            pin.enroll(f.binding.holders, signer=f.binding.signer)
        with patch("proof.run.setup") as setup, self.assertRaises(ValueError):
            verify_entry(self.fixture, pin)
        setup.assert_not_called()
        for field in ("root", "digest", "ledger", "sequence", "deposit_end"):
            bad = copy(f)
            bad.anchor = dict(f.anchor, **{field: f.anchor[field] ^ 1})
            with self.subTest(field=field), self.assertRaises(ValueError):
                pin.check(bad)

    def test_reject_swapped_views(self):
        from proof.run import sources
        views = self.fixture.other_views
        views[1], views[2] = views[2], views[1]
        with self.assertRaises(ValueError):
            sources(self.fixture)

    def test_reject_prepaid_entry_rights(self):
        from proof.run import sources
        from recovery.terminal import right
        for ordinal in range(5):
            issued = []

            def prepaid(*args, **kwargs):
                note = right(*args, **kwargs)
                if len(issued) == ordinal:
                    note["paid"] = 1
                issued.append(note)
                return note

            with patch("recovery.fixture.right", prepaid):
                fixture = rehearse(bind=EntryBinding)
            self.assertEqual(len(issued), 5)
            with self.subTest(ordinal=ordinal), self.assertRaises(ValueError):
                sources(fixture)

    def test_reject_wrong_package(self):
        from proof.run import sources
        self.fixture.archive = rehearse(bind=EntryBinding).archive
        with self.assertRaises(ValueError):
            sources(self.fixture)

    def test_reject_changed_signed_limb(self):
        from proof.run import sources
        original = self.fixture.public
        for field in original['statement']:
            self.fixture.public = deepcopy(original)
            data = self.fixture.public['statement']
            data[field] = str(int(data[field]) ^ 1)
            with self.subTest(field=field), self.assertRaises(ValueError):
                sources(self.fixture)

    def test_reject_plain_fixture(self):
        from proof.run import sources
        with self.assertRaises(ValueError):
            sources(rehearse())

    def test_no_modular_aliases(self):
        record = self.fixture.public["statement"]
        for field in ROOTS:
            self.assertEqual(len(public_words(dict(record, **{field: str(SCALAR_MODULUS - 1)}))), 53)
            for bad in (SCALAR_MODULUS, int(record[field]) + SCALAR_MODULUS):
                with self.subTest(field=field), self.assertRaises(ValueError):
                    public_words(dict(record, **{field: str(bad)}))

    def test_openings_and_paths_are_checked(self):
        from proof.run import sources
        f = self.fixture
        for field in ("opening_salt", "entry_salt", "snapshot_salt", "holder_salt"):
            bad = copy(f)
            bad.binding = replace(f.binding, **{field: getattr(f.binding, field) ^ 1})
            with self.subTest(field=field), self.assertRaises(ValueError):
                sources(bad)
        for field in ("candidate", "state_path", "disposition_path"):
            bad = copy(f)
            changed = list(getattr(f, field))
            changed[0] ^= 1
            setattr(bad, field, changed)
            with self.subTest(field=field), self.assertRaises(ValueError):
                sources(bad)

    def test_reject_archive_with_different_snapshot_blind(self):
        from proof.run import sources
        from recovery.shares import preserve

        def substitute(day, balances, *, blind):
            return preserve(day, balances, blind=(blind + 1) % SCALAR_MODULUS)

        # Both the archive and observation were signed with the substituted
        # backup. They must agree with the snapshot in the entry relation.
        with patch('recovery.fixture.preserve', substitute):
            f = rehearse(bind=EntryBinding)
        with self.assertRaises(ValueError):
            sources(f)

    def test_successor_binds_archive_and_excludes_itself(self):
        f = self.fixture
        record = f.public['statement']
        outcome = member(f, inspect(f.public, f.anchor, f.observers, 3*DAY))
        state = fold(digest('state', outcome), f.index, f.state_path)
        for field in ('sequence', 'catalog_root', 'funding_root', 'recovery_root', 'archive_digest', 'next_root'):
            changed = dict(record, **{field: str(int(record[field]) ^ 1)})
            successor = f.binding.successor(changed, state, outcome)
            with self.subTest(field=field):
                self.assertEqual(successor == int(record['next_root']), field == 'next_root')

    def test_two_source_projections(self):
        from proof.run import sources
        public, opening, order = sources(self.fixture)
        self.assertEqual(public, limbs(self.fixture.public['statement']))
        self.assertEqual(len(public), 53)
        self.assertEqual(opening['holders'], [153000, 102000])
        self.assertEqual(opening['grant'], [9000, 6000])
        self.assertEqual(order['net'], 85000)
        self.assertEqual(self.fixture.opening[0], self.fixture.binding.snapshot(order['net']))
        self.assertEqual(opening['snapshotSalt'], self.fixture.binding.snapshot_salt)
        self.assertNotIn('snapshotSalt', order)
        self.assertEqual(order['gross'][self.fixture.index], 100000)
        self.assertEqual(sum(order['mask']), 1)
        self.assertEqual(order['candidateTree'], split(root(self.fixture.candidate)))
        self.assertNotIn('stateTree', order)
        self.assertNotIn('candidateTree', opening)
        self.assertNotIn('gross', opening)
        self.assertNotIn('holders', order)


if __name__ == '__main__':
    unittest.main()
