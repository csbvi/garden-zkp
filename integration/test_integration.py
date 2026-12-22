import copy
import os
import tempfile
import unittest

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey

from integration.fixture import rehearse
from integration.reader import grant, inspect, member
from integration.records import (
    DAY, Account, Scores, authenticate, canonical, digest, quote, record, require_src6, sign, units, verify_score,
)
from integration.receipts import Journal, challenge, padded, path, root


class Synthetic(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.f = rehearse()

    def test_seeded_day_two_receipt_and_empty_pending_queue(self):
        s = self.f.public['statement']
        self.assertEqual((s['deposit_start'], s['deposit_end'], s['imported_deposits']), ('1', '2', '100000'))
        self.assertEqual(s['funding_root'],
                         '3448063117317356872803751327811716903804782403434269122542900093358142163367')
        self.assertEqual(s['score_decisions_root'], '0')
        self.assertEqual(s['pending_refs_root'],
                         '395763666854957185411607910635335717043773163880311598343356326383104046043')

    def test_signed_terms(self):
        f = self.f
        q = quote(f.offer, f.owner, 100000, 2, 'Europe/Berlin')
        self.assertEqual((q['fee'], q['principal'], q['duration']), (15000, 85000, 406))
        self.assertEqual(q['gross_display'], '0.100000 TST')
        for k, bad in [('owner', 11), ('fee', 2000), ('maximum', 100), ('policy', 0)]:
            altered = copy.deepcopy(f.offer)
            altered['body'][k] = bad
            with self.assertRaises(ValueError):
                quote(altered, f.owner, 100000, 2)
        with self.assertRaises(ValueError):
            quote(f.offer, Account().public, 100000, 2)
        self.assertEqual(units(2**64-1), '18446744073709.551615 TST')
        for bad in [True, -1, 2**64, 1.2]:
            with self.assertRaises(ValueError):
                units(bad)

    def test_wrong_domain_and_stale_intent(self):
        f = self.f
        for key, value in [('chain', 'other'), ('amount', 1), ('epoch', 2), ('subject', 42)]:
            bad = copy.deepcopy(f.intent)
            bad['body'][key] = value
            with self.assertRaises(ValueError):
                authenticate(bad, f.spender, f.offer, 2*DAY, 0)
        with self.assertRaises(ValueError):
            authenticate(f.intent, f.spender, f.offer, 2*DAY, 1)
        with self.assertRaises(ValueError):
            authenticate(f.intent, f.spender, f.offer, 2*DAY + 72000, 0)

    def test_repudiation_switches_and_score_replay(self):
        issuer = Account()
        s = Scores(issuer, [1, 2])
        s.add(3, 1, 10, 1)
        with self.assertRaises(ValueError):
            s.add(4, 1, 10, 1)
        with self.assertRaises(ValueError):
            s.propose(3, [1], 4*DAY)
        s.propose(3, [1, 2], 4*DAY)
        with self.assertRaises(ValueError):
            s.finalize(3, 4*DAY-1)
        s.dispute(3, 1, 4*DAY-1)
        with self.assertRaises(ValueError):
            s.finalize(3, 4*DAY)
        s.propose(3, [1, 2], 4*DAY+21)
        with self.assertRaises(ValueError):
            s.finalize(3, 4*DAY)
        decision = s.finalize(3, 4*DAY+21)
        self.assertEqual(decision['body']['revision'], 2)
        with self.assertRaises(ValueError):
            s.finalize(3, 5*DAY)

    def test_readers(self):
        f = self.f
        self.assertEqual(inspect(f.public, f.anchor, f.observers, 3*DAY-1)['status'], 'included')
        seen = inspect(f.public, f.anchor, f.observers, 3*DAY)
        self.assertEqual(seen['status'], 'active')
        self.assertEqual(member(f, seen)['principal'], 85000)
        for mutate in ('next_root', 'clock', 'inbox_root', 'previous_root', 'imported_deposits'):
            bad = copy.deepcopy(f.public)
            bad['statement'][mutate] = '18'
            with self.assertRaises(ValueError):
                inspect(bad, f.anchor, f.observers, 3*DAY)
        self.assertNotIn(b'principal', canonical(f.public))
        self.assertNotIn(b'subject', canonical(f.public))

    def test_wrong_key_and_altered_outcome(self):
        f = self.f
        seen = inspect(f.public, f.anchor, f.observers, 3*DAY)
        for attr, value in [('view', X25519PrivateKey.generate()), ('outcome', os.urandom(len(f.outcome))),
                            ('candidate', padded({})), ('index', 7)]:
            bad = copy.copy(f)
            setattr(bad, attr, value)
            with self.assertRaises(ValueError):
                member(bad, seen)

    def test_challenge(self):
        f = self.f
        wrong = padded({})
        used = set()
        now = 2*DAY + 76000
        for leaves, t in [(f.candidate, now), (wrong, 2*DAY+79200)]:
            with self.assertRaises(ValueError):
                challenge(f.promise, f.intake, leaves, root(leaves), t, used)
        with self.assertRaises(ValueError):
            challenge(f.promise, f.intake, wrong, root(f.candidate), now, used)
        self.assertTrue(challenge(f.promise, f.intake, wrong, root(wrong), now, used))
        with self.assertRaises(ValueError):
            challenge(f.promise, f.intake, wrong, root(wrong), now, used)
        self.assertEqual(len(path(padded({i: digest('test', i) for i in range(8)}), 7)), 3)
        with self.assertRaises(ValueError):
            padded({8: 1})

    def test_restart_and_fork(self):
        f = self.f
        with tempfile.TemporaryDirectory() as directory:
            filename = directory + '/intake.db'
            with Journal(filename, simulate=True) as db:
                self.assertEqual(db.submit(f.intent, 100000), 'submitted')
                changed = copy.deepcopy(f.intent)
                changed['body']['amount'] += 1
                with self.assertRaises(ValueError):
                    db.submit(changed, 100001)
                changed['body']['operation'] += 1
                changed['body']['amount'] = 1
                with self.assertRaises(ValueError):
                    db.submit(changed, 100000)
            with Journal(filename, simulate=True) as db:
                self.assertEqual(db.submit(f.intent, 100000), 'submitted')
                self.assertEqual(db.observe(f, None, 3*DAY), 'checking')
                self.assertEqual(db.observe(f, f.public, 3*DAY-1), 'included')
                self.assertEqual(db.observe(f, f.public, 3*DAY), 'active')
                fork = copy.deepcopy(f.public)
                fork['block'] += 1
                self.assertEqual(db.observe(f, fork, 3*DAY), 'checking')
                self.assertEqual(db.held(f.intent['body']['subject']), 100000)

    def test_late_score_openings_and_expiry(self):
        issuer = Account()
        scores = Scores(issuer, [1, 2])
        scores.add(3, 1, 7, 1000)
        proposal = scores.propose(3, [1, 2], 14*DAY)
        original = scores.opening(3, 2)
        self.assertEqual(verify_score(original, proposal, issuer.public, 2), 0)
        scores.dispute(3, 2, 13*DAY)
        scores.add(3, 2, 8, 99000)
        scores.propose(3, [1, 2], 16*DAY)
        decision = scores.finalize(3, 1000*DAY)
        self.assertGreater(decision['body']['expiry'], 1000*DAY)
        with self.assertRaises(ValueError):
            verify_score(original, decision, issuer.public, 2)
        opening = scores.opening(3, 2)
        self.assertEqual(verify_score(opening, decision, issuer.public, 2), 99000)
        for bad in [dict(opening, points=1), dict(opening, node=1), dict(opening, salt='00'*32)]:
            with self.assertRaises(ValueError):
                verify_score(bad, decision, issuer.public, 2)
        self.assertNotIn('points', decision['body'])
        self.assertNotIn('salt', decision['body'])

    def test_fail_closed_synthetic_and_rejection(self):
        f = rehearse(False)
        for simulate, status in [(False, 'checking'), (True, 'rejected')]:
            with Journal(':memory:', simulate=simulate) as db:
                db.submit(f.intent, 100000)
                self.assertEqual(db.observe(f, f.public, 3*DAY), status)
                self.assertEqual(db.held(3), 0 if simulate else 100000)
        with Journal(':memory:') as db:
            db.submit(self.f.intent, 100000)
            self.assertEqual(db.observe(self.f, self.f.public, 3*DAY), 'checking')
            self.assertEqual(db.held(3), 100000)

    def test_grant_and_transfer_consent(self):
        source = dict(beneficiary=3, source='payback', day=3, node=1, round=1, start=4*DAY,
                      amount=50000, paid=14901, duration=406, salt=os.urandom(32).hex())
        grants = padded({1: digest('grant', source)})
        self.assertEqual(grant(source, 126*DAY, 1, path(grants, 1), root(grants)), 123)
        with self.assertRaises(ValueError):
            grant(dict(source, paid=0), 126*DAY, 1, path(grants, 1), root(grants))
        sender, recipient = Ed25519PrivateKey.generate(), Ed25519PrivateKey.generate()
        body = dict(self.f.intent['body'], action='transfer', recipient=4)
        approval = record('accept', intent=digest('accept', body), expiry=body['expiry'])
        intent = sign(sender, body)
        intent['acceptance'] = sign(recipient, approval)
        args = (sender.public_key(), self.f.offer, 2*DAY, 0)
        self.assertEqual(authenticate(intent, *args, (4, recipient.public_key())), body)
        for bad in [None, (4, sender.public_key()), (5, recipient.public_key())]:
            with self.assertRaises(ValueError):
                authenticate(intent, *args, bad)

    def test_src6_and_dst(self):
        success = int.from_bytes(b'VALID', 'big')
        require_src6([success])
        for data in [[], [success, 1], [1], ['VALID']]:
            with self.assertRaises(ValueError):
                require_src6(data)
        owner = Account()
        day = 20176
        offer = owner.issue(dict(self.f.offer['body'], owner=owner.public[0], expiry=(day+4)*DAY))
        before, after = [quote(offer, owner.public, 100000, d, 'Europe/Berlin') for d in (day, day+1)]
        self.assertNotEqual(before['effective_local'][-6:], after['effective_local'][-6:])
        self.assertEqual(before['gross_display'], after['gross_display'])

    def test_archive_enrollment_and_signed_promise(self):
        captured = {}

        def archive(core, key, item):
            captured.update(core=core, key=key, item=item)
            return 111, 222

        f = rehearse(archive=archive)
        self.assertNotIn('archive_digest', captured['core'])
        self.assertNotIn('recovery_root', captured['core'])
        self.assertEqual(captured['key'], f.view.public_key())
        seen = inspect(f.public, f.anchor, f.observers, 3*DAY)
        self.assertEqual(seen['statement']['archive_digest'], 222)
        self.assertEqual(seen['statement']['recovery_root'], 111)
        self.assertEqual(member(f, seen), captured['item'])
        bad = copy.copy(f)
        bad.promise = copy.deepcopy(f.promise)
        bad.promise[0]['body']['submitted'] = 2*DAY
        with self.assertRaises(ValueError):
            member(bad, seen)
        bad = copy.copy(f)
        bad.intake = [f.intake[0]] * 2
        with self.assertRaises(ValueError):
            member(bad, seen)

    def test_global_round_ids(self):
        self.assertEqual([(o['body']['node'], o['body']['round']) for o in self.f.offers],
                         [(1, 1), (2, 2)])

    def test_journal_mode_persists_and_rejects_unlabelled_history(self):
        import sqlite3
        with tempfile.TemporaryDirectory() as directory:
            for state, fixture in [('active', self.f), ('rejected', rehearse(False))]:
                filename = directory + '/' + state
                with Journal(filename, simulate=True) as journal:
                    journal.submit(fixture.intent, 100000)
                    self.assertEqual(journal.observe(fixture, fixture.public, 3*DAY), state)
                with self.assertRaises(ValueError), Journal(filename):
                    pass
                with Journal(filename, simulate=True) as journal:
                    self.assertEqual(journal.submit(fixture.intent, 100000), state)
            filename = directory + '/strict'
            with Journal(filename) as journal:
                journal.submit(self.f.intent, 100000)
            with self.assertRaises(ValueError), Journal(filename, simulate=True):
                pass
            with Journal(filename) as journal:
                self.assertEqual(journal.held(3), 100000)
            legacy = sqlite3.connect(directory + '/legacy')
            try:
                with legacy:
                    legacy.execute('CREATE TABLE holds(subject TEXT, status TEXT)')
                    legacy.execute("INSERT INTO holds VALUES ('3', 'active')")
                for mode in (True, False):
                    with self.assertRaises(ValueError), Journal(directory + '/legacy', simulate=mode):
                        pass
                self.assertEqual(legacy.execute('SELECT * FROM holds').fetchall(), [('3', 'active')])
            finally:
                legacy.close()

    @staticmethod
    def resign(f):
        from integration.reader import checkpoint
        f.public.pop('confirmations')
        f.public['digest'] = checkpoint(f.public['statement'], f.anchor['digest'])
        observers = [Ed25519PrivateKey.generate() for _ in range(2)]
        f.observers = [key.public_key() for key in observers]
        body = record('observation', payload=digest('block', f.public))
        f.public['confirmations'] = [sign(key, body) for key in observers]

    def test_resigned_missing_commitments(self):
        f = rehearse()
        s = f.public['statement']
        f.public['custody']['T'] = 1
        f.public['custody']['L'] -= 1
        s.update(tickets_issued='1', next_ledger_total=str(f.public['custody']['L']), ticket_root='10')
        self.resign(f)
        self.assertEqual(inspect(f.public, f.anchor, f.observers, 3*DAY)['status'], 'active')
        for field in ('ticket_root', 'next_root', 'disposition_root', 'archive_digest', 'recovery_root'):
            with self.subTest(field=field):
                original = s[field]
                s[field] = '0'
                self.resign(f)
                with self.assertRaises(ValueError):
                    inspect(f.public, f.anchor, f.observers, 3*DAY)
                s[field] = original

    def test_recommitted_invalid_credit_amounts(self):
        from integration.receipts import encrypt
        f = rehearse()
        s = f.public['statement']
        correct = member(f, inspect(f.public, f.anchor, f.observers, 3*DAY))
        aad = canonical([1, 3, root(f.candidate), f.index])
        for change in [dict(cash_before=99999, cash_after=-1),
                       dict(cash_before=2**64, cash_after=2**64-100000),
                       dict(cash_after=False), dict(principal=85000.0), dict(fee=15000.0)]:
            with self.subTest(fields=change):
                outcome = dict(correct, **change)
                f.outcome = encrypt(f.view.public_key(), outcome, aad)
                dispositions = padded({f.index: digest('outcome', f.outcome.hex())})
                state = padded({f.index: digest('state', outcome)})
                f.disposition_path = path(dispositions, f.index)
                f.state_path = path(state, f.index)
                s.update(next_root=str(root(state)), disposition_root=str(root(dispositions)))
                self.resign(f)
                seen = inspect(f.public, f.anchor, f.observers, 3*DAY)
                with self.assertRaises(ValueError):
                    member(f, seen)
