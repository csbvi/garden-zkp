"""Check the byte format of every slot, including unused positions."""
import unittest
from unittest.mock import patch

from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey

from recovery.archive import Archive, Replica, SLOTS, WIDTH, restore, seal


class BulletinFormat(unittest.TestCase):
    def test_every_slot_uses_the_same_encryption_path(self):
        replicas = [Replica() for _ in range(3)]
        trusted = tuple(r.public for r in replicas)
        keys = {i: X25519PrivateKey.generate() for i in range(1, SLOTS+1)}
        prior_headers = set()
        for count in (1, 3, SLOTS):
            subjects = list(reversed(keys))[:count]
            entries = {i: {"value": i} for i in subjects}
            enrolled = {i: keys[i].public_key() for i in subjects}
            rows = []

            def observe(*args):
                ciphertext = seal(*args)
                rows.append(ciphertext)
                return ciphertext

            with patch('recovery.archive.seal', observe):
                archive = Archive.publish(1, entries, enrolled, replicas, trusted=trusted)
            blob = replicas[0].fetch(archive)
            self.assertEqual(len(blob), SLOTS * WIDTH)
            self.assertEqual(len(rows), 2 * SLOTS)
            self.assertTrue(rows[::2] == rows[1::2])
            self.assertTrue(blob == b''.join(rows[::2]))
            headers = {row[:32] for row in rows[::2]}
            self.assertEqual(len(headers), SLOTS)
            self.assertTrue(prior_headers.isdisjoint(headers))
            prior_headers.update(headers)
            for who, key in keys.items():
                if who in entries:
                    self.assertEqual(restore(archive, replicas, key)['value'], who)
                else:
                    with self.assertRaises(ValueError):
                        restore(archive, replicas, key)

    def test_unknown_recipients_cannot_displace_slots(self):
        replicas = [Replica() for _ in range(3)]
        trusted = tuple(r.public for r in replicas)
        key = X25519PrivateKey.generate().public_key()
        for invalid in (0, SLOTS+1, True):
            with self.assertRaises(ValueError):
                Archive.publish(1, {invalid: {}}, {invalid: key}, replicas, trusted=trusted)
        self.assertTrue(all(not r.copies for r in replicas))
