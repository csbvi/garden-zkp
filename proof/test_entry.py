"""Local spec tests for the synthetic entry profile."""

import unittest
from copy import deepcopy
from pathlib import Path
from recovery.fixture import rehearse
from scripts.envelope import limbs


class Entry(unittest.TestCase):
    def setUp(self):
        self.fixture = rehearse()

    def test_real_constraint_and_cross_verification_path(self):
        self.assertTrue((Path(__file__).parent / 'close.circom').is_file())
        from proof.run import verify_entry
        self.assertIs(verify_entry(self.fixture), True)

    def test_reject_mutated_reference_witnesses(self):
        from proof.negative import hostile_witnesses
        self.assertEqual(hostile_witnesses(), 5)

    def test_reject_wrong_package(self):
        from proof.run import sources
        self.fixture.archive = rehearse().archive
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

    def test_two_source_projections(self):
        from proof.run import sources
        public, opening, order = sources(self.fixture)
        self.assertEqual(public, limbs(self.fixture.public['statement']))
        self.assertEqual(len(public), 53)
        self.assertEqual(opening['holders'], [153000, 102000])
        self.assertEqual(opening['grant'], [9000, 6000])
        self.assertEqual(order['net'], 85000)
        self.assertEqual(order['gross'][self.fixture.index], 100000)
        self.assertEqual(sum(order['mask']), 1)
        self.assertNotIn('gross', opening)
        self.assertNotIn('holders', order)


if __name__ == '__main__':
    unittest.main()
