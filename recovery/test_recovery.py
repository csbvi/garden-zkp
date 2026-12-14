import json
from dataclasses import replace
import unittest
from unittest.mock import patch

from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey

from integration.reader import inspect, member
from integration.records import DAY, canonical, digest, sign
from integration.receipts import encrypt
from proof.roots import EntryBinding, commit
from proof.run import share
from scripts.envelope import ROOT

from recovery.archive import Archive, Replica, available, restore
from recovery.fixture import rehearse, outage, reference_award
from recovery.award import prepare, prove, _verify
from recovery.shares import PRIME, preserve, split_one
from recovery.terminal import authorize, rotation, marker, _confirmation


class SuccessorInputs(unittest.TestCase):
    def test_joined_entry_requires_its_original_root_and_core(self):
        seen = []

        def retain_root(f):
            seen.append(int(f.public['statement']['next_root']))

        sim = outage(bind=EntryBinding, before_disconnect=retain_root)
        v = sim.vault
        self.assertEqual(seen, [v.entry_root])
        self.assertEqual(v.entry_root, commit([14, v.core, v.pinned[0]]))
        exported = {}
        for core, root in (((v.core + 1) % PRIME, v.entry_root),
                           (v.core, (v.entry_root + 1) % PRIME), (0, None)):
            with self.subTest(core_changed=core != v.core), patch('recovery.award.prepare') as prepare_key:
                with self.assertRaises(ValueError):
                    prove(v.pinned, sim.backups[:2], [3, 7], v.budget, 91,
                          core=core, entry_root=root, public_proof=exported)
                prepare_key.assert_not_called()
                self.assertEqual(exported, {})

    def test_invalid_snapshot_blind(self):
        for blind in (-1, PRIME, True):
            with self.subTest(blind=blind), self.assertRaises(ValueError):
                preserve(3, [1, 2, 3], blind=blind)

    def test_invalid_plaintext_cannot_reach_splitter(self):
        key = X25519PrivateKey.generate()
        aad = canonical(['opening', 3, 42, 1])
        for index, values in ((2, [1, 2, 3, 4]), (1, [1, 2, 3]), (1, [1, 2, 3, PRIME]),
                              (1, [1, 2, 3, -1]), (1, [1, 2, 3, True])):
            ciphertext = encrypt(key.public_key(), dict(index=index, values=values), aad)
            with self.subTest(index=index, values=values), patch('proof.run.share') as split:
                with self.assertRaises(ValueError):
                    split_one('.', [1, 2], 'left', 42, key.private_bytes_raw().hex(), ciphertext.hex())
                split.assert_not_called()


class Recovery(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.keys = cls.enterClassContext(prepare())

    def test_one_public_statement(self):
        f = rehearse()
        seen = inspect(f.public, f.anchor, f.observers, 3*DAY)
        outcome = member(f, seen)
        a = f.archive
        self.assertEqual(seen["statement"]["archive_digest"], a.digest)
        self.assertEqual(seen["statement"]["recovery_root"], a.root)
        package = restore(a, f.replicas, f.view)
        self.assertEqual(package["rights"][0]["amount"], outcome["principal"])
        self.assertEqual(package["entry"], digest("state", outcome))
        with self.assertRaises(ValueError):
            restore(a, f.replicas, X25519PrivateKey.generate())
        for lost in f.replicas:
            remaining = [r for r in f.replicas if r != lost]
            self.assertEqual(restore(a, remaining, f.view), package)
        self.assertEqual(restore(a, f.replicas[:1], f.view), package)
        with self.assertRaises(ValueError):
            restore(replace(a, certificate=(a.certificate[0],)*2), f.replicas, f.view)
        with self.assertRaises(ValueError):
            restore(replace(a, certificate=rehearse().archive.certificate), f.replicas, f.view)
        with self.assertRaises(ValueError):
            restore(a, [], f.view)
        replicas = f.replicas
        with self.assertRaises(ValueError):
            available(a, [replicas[0], replicas[0]])
        with self.assertRaises(ValueError):
            available(a, [Replica(), Replica()])
        class Byzantine:
            def fetch(self, archive):
                return bytes(len(replicas[0].fetch(archive)))
        self.assertEqual(restore(a, [Byzantine(), replicas[1]], f.view), package)
        with self.assertRaises(ValueError):
            restore(a, [Byzantine()], f.view)
        replicas[0].copies[a.digest] = b'bad'
        self.assertEqual(restore(a, replicas[:2], f.view), package)
        with self.assertRaises(ValueError):
            available(a, replicas[:2])

    def test_wrong_recipient_or_coverage_before_seal(self):
        # Supply a well-formed ciphertext to the wrong key even though the receipt roots agree.
        f = rehearse()
        correct = f.view.public_key()
        stranger = X25519PrivateKey.generate().public_key()
        with self.assertRaises(ValueError):
            Archive.publish(9, {3: {"x": 1}}, {3: correct}, f.replicas, trusted=f.archive.authorities, recipients={3: stranger})
        with self.assertRaises(ValueError):
            Archive.publish(9, {}, {3: correct}, f.replicas, trusted=f.archive.authorities)
        with self.assertRaises(ValueError):
            Archive.publish(9, {3: {"x": 1}}, {3: correct}, f.replicas[:1], trusted=f.archive.authorities)

    def test_restore_two_versions_and_ticket_race(self):
        expected = json.loads((ROOT/'model/fixtures/expected.json').read_text())['rehearsal']
        for early in (True, False):
            sim = outage(award_keys=self.keys)
            vault, key = sim.vault, sim.holder
            first = restore(sim.entry, sim.replicas, key.view)
            self.assertEqual(first['rights'][0]['amount'], 85000)
            latest = restore(vault.base, sim.replicas, key.view)
            principal, cash, ticket = latest['rights']
            self.assertEqual((principal['amount'], cash['amount'], ticket['amount']), (65000, 8000, 12000))
            self.assertEqual(vault.custody(), (100343000, 12000, 100355000))
            with self.assertRaises(ValueError):
                vault.freeze(vault.due - 1)
            with self.assertRaises(ValueError):
                vault.spend(latest, cash, authorize(key, cash, 8000), vault.due)
            with self.assertRaises(ValueError):
                vault.spend(latest, ticket, authorize(key, ticket, 12000, to=72), vault.due)
            auth = authorize(key, ticket, 12000)
            if not early:
                vault.freeze(vault.due)
            with self.assertRaises(ValueError):
                vault.spend(latest, ticket, auth, vault.due, transfer_ok=False)
            self.assertEqual(vault.custody(), (100343000, 12000, 100355000))
            self.assertNotIn(marker(ticket), vault.spent)
            vault.spend(latest, ticket, auth, vault.due)
            if early:
                vault.freeze(vault.due)
            with self.assertRaises(ValueError):
                vault.spend(latest, ticket, auth, vault.due)
            vault.spend(latest, cash, authorize(key, cash, 8000), vault.due)
            row = expected['freeze'][-1]
            self.assertEqual(vault.custody(), tuple(int(row[k]) for k in ('L', 'T', 'actual')))
            # No payout against the previous checkpoint after freeze.
            old = first['rights'][0]
            with self.assertRaises(ValueError):
                vault.spend(first, old, authorize(key, old, 85000), vault.due)

    def test_exit_then_late_score_vesting_and_rotation(self):
        sim = outage(award_keys=self.keys)
        v, key = sim.vault, sim.holder
        v.freeze(v.due)
        current = restore(v.base, sim.replicas, key.view)
        principal = current['rights'][0]
        before = v.custody()
        with self.assertRaises(ValueError):
            v.spend(current, principal, authorize(key, principal, 10000), v.due,
                    replicas=sim.replicas[:1])
        self.assertEqual(v.custody(), before)
        child = v.spend(current, principal, authorize(key, principal, 10000), v.due)
        with self.assertRaises(ValueError):
            v.spend(current, principal, authorize(key, principal, 300), v.due)
        change = restore(child, sim.replicas, key.view)
        rest = change['rights'][0]
        self.assertEqual(rest['amount'] - rest['paid'], 55000)
        v.spend(change, rest, authorize(key, rest, 55000), v.due)
        late = sim.score()
        reward = v.complete(sim.backups[:2], late)
        with self.assertRaises(ValueError):
            v.complete(sim.backups, late)
        package = restore(reward, sim.replicas, key.view)
        grant = package['rights'][0]
        self.assertEqual((grant['amount'], grant['start'], grant['duration']), (50000, 4*DAY, 406))
        now = 126 * DAY
        with self.assertRaises(ValueError):
            v.spend(package, grant, authorize(key, grant, 15025), now)
        successor = v.spend(package, grant, authorize(key, grant, 15024), now)
        next_package = restore(successor, sim.replicas, key.view)
        grant = next_package['rights'][0]
        self.assertEqual(grant['paid'], 15024)
        prepared = authorize(key, grant, 34976)
        old = marker(grant)
        new, request = rotation(key, v.challenge)
        forged = dict(request, signature='00'*64)
        with self.assertRaises(ValueError):
            v.rotate(forged)
        v.rotate(request)
        with self.assertRaises(ValueError):
            v.rotate(request)
        maturity = 410*DAY
        with self.assertRaises(ValueError):
            v.spend(next_package, grant, prepared, maturity)
        with self.assertRaises(ValueError):
            v.spend(next_package, grant, authorize(new, grant, 34976), maturity-1)
        self.assertEqual(marker(grant), old)
        v.spend(next_package, grant, authorize(new, grant, 34976), maturity)
        self.assertEqual(v.custody()[2], before[2]-65000-50000)
        with self.assertRaises(ValueError):
            v.spend(next_package, grant, authorize(new, grant, 1), maturity)

    def test_lost_quorum_and_zero(self):
        sim = outage(award_keys=self.keys)
        v = sim.vault
        v.freeze(v.due)
        before = v.custody()
        zero = sim.score((0, 0))
        for lost in ([], sim.backups[:1], [sim.backups[0]]*2):
            with self.assertRaises(ValueError):
                v.complete(lost, zero)
            self.assertEqual(before, v.custody())
        # Even if every successor key is lost, principal exit is independent.
        account = restore(v.base, sim.replicas, sim.holder.view)
        note = account['rights'][0]
        v.spend(account, note, authorize(sim.holder, note, 65000), v.due)
        v.complete(sim.backups[1:], zero)
        self.assertEqual(v.carry, 100000000)
        with self.assertRaises(ValueError):
            v.complete(sim.backups, zero)

    def test_score_integrity_and_additive_adjustment(self):
        sim = outage(award_keys=self.keys)
        v = sim.vault
        v.freeze(v.due)
        decision = sim.score()
        damaged = [dict(decision[1][0], points=32), decision[1][1]]
        with self.assertRaises(ValueError):
            v.complete(sim.backups, (decision[0], damaged))
        v.complete(sim.backups, decision)
        with self.assertRaises(ValueError):
            v.confirm(sim.funding(501, 1000000), sim.adjust(1, 501, 1000000))
        # Separate branch with a prior settlement and authenticated funding.
        sim = outage(settled=True, award_keys=self.keys)
        v, decision = sim.vault, sim.prior
        before = v.custody()
        correction = sim.adjust(1, 501, 1000000)
        with self.assertRaises(ValueError):
            v.complete(sim.backups, decision, correction)
        # A separately authenticated, previously unimported funding receipt.
        with self.assertRaises(ValueError):
            v.confirm(sim.funding(501, 1000001), correction)
        with self.assertRaises(ValueError):
            v.confirm(sim.funding(501, 1000000, adjustment=2), correction)
        with self.assertRaises(ValueError):
            v.confirm(sim.funding(501, 1000000, day=4), correction)
        v.confirm(sim.funding(501, 1000000), correction)
        self.assertEqual(v.custody(), (before[0], before[1], before[2]+1000000))
        with self.assertRaises(ValueError):
            v.confirm(sim.funding(501, 1000000), correction)
        v.freeze(v.due)
        with self.assertRaises(ValueError):
            v.confirm(sim.funding(502, 1000000, adjustment=2), sim.adjust(2, 502, 1000000))
        with self.assertRaises(ValueError):
            v.complete(sim.backups, decision, sim.adjust(2, 501, 1000000))
        award = v.complete(sim.backups, decision, correction)
        self.assertEqual(restore(award, sim.replicas, sim.holder.view)['rights'][0]['amount'], 500)
        self.assertEqual(v.custody()[2], before[2]+1000000)
        for a, f in ((1, 501), (1, 502), (2, 501)):
            with self.assertRaises(ValueError):
                v.complete(sim.backups, decision, sim.adjust(a, f, 1000000))

    def test_rotation_preserves_history_and_uses_fresh_view_for_successors(self):
        sim = outage(award_keys=self.keys)
        v, key = sim.vault, sim.holder
        v.freeze(v.due)
        new, signed = rotation(key, v.challenge)
        v.rotate(signed)
        first = restore(v.base, sim.replicas, key.view)
        with self.assertRaises(ValueError):
            restore(v.base, sim.replicas, new.view)
        n = first['rights'][0]
        change = v.spend(first, n, authorize(new, n, 10), v.due)
        with self.assertRaises(ValueError):
            restore(change, sim.replicas, key.view)
        self.assertEqual(restore(change, sim.replicas, new.view)['rights'][0]['paid'], 10)
        with self.assertRaises(ValueError):
            v.spend(first, n, authorize(new, n, 10), v.due)

    def test_missing_middle_successor_and_nonzero_remainders(self):
        positions, scores, budget = [11, 17, 7], [3, 7], 89
        pinned, backups = preserve(3, positions)
        expected = reference_award(positions, scores, budget)
        self.assertEqual(expected, ([1, 2, 1, 21, 62], 1, 1))
        # Keep the pads, binding and total intact. Adjust both masked amounts
        # by the grant difference to swap the two underlying recipient grants.
        def check_swapped(work, facts, binding, entry_root):
            verified = _verify(work, facts, binding, entry_root)
            for i in range(3):
                path = work / f'public{i}.json'
                vector = json.loads(path.read_text())
                delta = expected[0][1] - expected[0][0]
                vector[0] = str((int(vector[0]) + delta) % PRIME)
                vector[1] = str((int(vector[1]) - delta) % PRIME)
                path.write_text(json.dumps(vector))
            with self.assertRaisesRegex(RuntimeError, 'snarkjs groth16'):
                _verify(work, facts, binding, entry_root)
            return verified

        with patch('recovery.award._verify', check_swapped):
            actual = prove(pinned, backups[::-2], scores, budget, 17, keys=self.keys)
        self.assertEqual(actual, expected)

    def test_fresh_private_inputs_and_masked_public_signals(self):
        positions, scores, budget = [67, 89, 37], [137, 173], 9876543
        pinned, backups = preserve(3, positions)
        expected = reference_award(positions, scores, budget)
        context = 911 + (1213 << 128)
        history = []

        def check_public(work, facts, binding, entry_root):
            masked = _verify(work, facts, binding, entry_root)
            public = list(map(int, json.loads((work / 'public0.json').read_text())))
            self.assertEqual(entry_root, commit([14, 0, pinned[0]]))
            self.assertEqual(public, [*masked, binding, entry_root, 1, 2, budget, 911, 1213])
            self.assertTrue(set(public).isdisjoint([*scores, *expected[0]]))
            history.append(public[:9])
            return masked

        with patch('recovery.award._verify', check_public), patch('recovery.award.share', wraps=share) as source:
            for _ in range(2):
                result = prove(pinned, backups[:2], scores, budget, context, keys=self.keys)
                self.assertEqual(result, expected)
        self.assertEqual(len(history), 2)
        self.assertTrue(all(a != b for a, b in zip(*history, strict=True)))
        self.assertEqual(source.call_count, 2)
        first, second = [call.args[3] for call in source.call_args_list]
        self.assertNotEqual(first['serial'], second['serial'])
        self.assertTrue(first['scoreSalt'] != second['scoreSalt'])
        self.assertTrue(all(a != b for a, b in zip(first['pads'], second['pads'], strict=True)))

    def test_inconsistent_private_core_holds_reserve_and_exports_nothing(self):
        def substitute(work, public, name, private):
            share(work, public, name, dict(private, core=(private['core'] + 1) % PRIME))

        sim = outage(award_keys=self.keys, bind=EntryBinding)
        v = sim.vault
        v.freeze(v.due)
        before = (v.custody(), v.budget, set(v.roots))
        exported = {}
        with patch('recovery.award.share', substitute), self.assertRaises(ValueError):
            v.complete(sim.backups[:2], sim.score(), public_proof=exported)
        self.assertEqual(exported, {})
        self.assertIsNone(v.settled)
        self.assertEqual((v.custody(), v.budget, set(v.roots)), before)

    def test_inconsistent_private_score_holds_reserve(self):
        def substitute(work, public, name, private):
            altered = [private['scores'][0]+1, private['scores'][1]]
            share(work, public, name, dict(private, scores=altered))

        sim = outage(award_keys=self.keys)
        v = sim.vault
        v.freeze(v.due)
        before = (v.custody(), v.budget, set(v.roots))
        with patch('recovery.award.share', substitute), self.assertRaises(ValueError):
            v.complete(sim.backups[:2], sim.score())
        self.assertIsNone(v.settled)
        self.assertEqual((v.custody(), v.budget, set(v.roots)), before)

    def test_authenticated_inconsistent_shares_hold_the_reserve(self):
        # The sender commits and correctly encrypts a different blind in share
        # one. Every key, ciphertext digest and AEAD check succeeds.
        def wrong_blind(key, row, aad):
            if row['index'] == 1:
                row['values'][-1] = (row['values'][-1] + 1) % PRIME
            return encrypt(key, row, aad)

        with patch('recovery.shares.encrypt', wrong_blind):
            sim = outage(award_keys=self.keys)
        v = sim.vault
        v.freeze(v.due)
        before = (v.custody(), v.budget, set(v.roots))
        with self.assertRaises(ValueError):
            v.complete(sim.backups[:2], sim.score())
        self.assertIsNone(v.settled)
        self.assertEqual((v.custody(), v.budget, set(v.roots)), before)

    def test_full_bulletin_and_tampered_successor_share(self):
        sim = outage(award_keys=self.keys)
        v = sim.vault
        for who, key in sim.other_views.items():
            restored = restore(v.base, sim.replicas, key)
            self.assertEqual(restored['who'], who)
        self.assertEqual(restore(v.base, sim.replicas, sim.other_views[6])['rights'], [])
        v.freeze(v.due)
        broken = replace(sim.backups[0], ciphertext=sim.backups[1].ciphertext)
        with self.assertRaises(ValueError):
            v.complete([broken, sim.backups[1]], sim.score())
        self.assertEqual(v.budget, 100000000)

    def test_future_decision_does_not_authorize_early_completion(self):
        sim = outage(award_keys=self.keys)
        v = sim.vault
        v.freeze(v.due)
        future = sim.score(issued=12*DAY)
        with self.assertRaises(ValueError):
            v.complete(sim.backups, future)
        v.advance(12*DAY)
        award = v.complete(sim.backups, future)
        restored = restore(award, sim.replicas, sim.holder.view)
        grant = restored['rights'][0]
        self.assertTrue(0 < marker(grant) < 2**251 + 17*2**192+1)
        with self.assertRaises(ValueError):
            v.spend(restored, grant, authorize(sim.holder, grant, 1), 11*DAY)

    def test_rotation_rejects_duplicate_low_order_alias_and_missing_possession(self):
        sim = outage(award_keys=self.keys)
        v, key = sim.vault, sim.holder
        v.freeze(v.due)
        before = (v.epoch, v.spend_key, v.views[3])
        new, request = rotation(key, v.challenge)
        duplicate = v.views[2].public_bytes_raw()
        # Even a valid response from the other holder must not repurpose their key.
        body = dict(request['body'], view=duplicate.hex())
        forged = dict(sign(key.recovery, body), possession=sign(new.spend, body),
                      confirmation=_confirmation(sim.other_views[2], v.challenge, body))
        with self.assertRaises(ValueError):
            v.rotate(forged)
        self.assertEqual(before, (v.epoch, v.spend_key, v.views[3]))
        bad = [duplicate, bytes(32), (1).to_bytes(32, 'little'),
               (2**255 - 19).to_bytes(32, 'little'),
               (int.from_bytes(duplicate, 'little') + 2**255).to_bytes(32, 'little')]
        for encoded in bad:
            body = dict(request['body'], view=encoded.hex())
            forged = dict(request, **sign(key.recovery, body))
            with self.assertRaises(ValueError):
                v.rotate(forged)
            self.assertEqual(before, (v.epoch, v.spend_key, v.views[3]))
        for bad in [dict(request, possession=None), dict(request, confirmation='00'*32)]:
            with self.assertRaises(ValueError):
                v.rotate(bad)
            self.assertEqual(before, (v.epoch, v.spend_key, v.views[3]))
        v.rotate(request)
