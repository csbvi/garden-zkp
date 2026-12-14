"""Cross-component checks with fresh synthetic signatures for each mutation."""

import unittest

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from integration.fixture import rehearse
from integration.reader import inspect, member
from integration.records import DAY, Account, Scores, authenticate, sign, verify_score


class Acceptance(unittest.TestCase):
    def test_other_catalog_owner_must_also_be_pinned(self):
        fixture = rehearse()
        seen = inspect(fixture.public, fixture.anchor, fixture.observers, 3 * DAY)
        self.assertTrue(member(fixture, seen)["accepted"])
        fixture.owners = (fixture.owner, Account().public)
        with self.assertRaises(ValueError):
            member(fixture, seen)

    def test_E01_score_evidence_cannot_be_spent_or_replayed(self):
        issuer = Account()
        scores = Scores(issuer, [1, 2])
        scores.add(3, 1, 10, 11)
        fixture = rehearse()
        key = Ed25519PrivateKey.generate()

        def submit(**change):
            body = dict(fixture.intent["body"], **change)
            return authenticate(sign(key, body), key.public_key(), fixture.offer, 2 * DAY, 0)

        self.assertEqual(submit()["action"], "enter")
        for action in ("buy_points", "transfer_points", "approve_points", "redeem_points"):
            with self.subTest(action=action), self.assertRaises(ValueError):
                submit(action=action)
        with self.assertRaises(ValueError):
            submit(action="redeem", asset="points")
        with self.assertRaises(ValueError):
            scores.add(4, 1, 10, 11)
        scores.propose(3, [1, 2], 4 * DAY)
        decision = scores.finalize(3, 4 * DAY)
        restored = [verify_score(scores.opening(3, i), decision, issuer.public, i) for i in (1, 2)]
        self.assertEqual(restored, [11, 0])


if __name__ == "__main__":
    unittest.main()
