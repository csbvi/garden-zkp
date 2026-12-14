import unittest

from envelope import FIELDS, LIMITS, PROFILE, decode, encode, limbs


class EncodingTests(unittest.TestCase):
    def setUp(self):
        self.example = {k: "1" for k, _ in FIELDS}

    def test_local_decision_slots(self):
        self.assertEqual(PROFILE["capacity"]["prior_awards"], 2)
        self.assertEqual(len(limbs(self.example)), 53)

    def test_word_boundaries(self):
        for value in (0, 1, 1 << 128, (1 << 256) - 1):
            record = dict(self.example, archive_digest=str(value))
            self.assertEqual(limbs(record)[-2:], [value % 2**128, value >> 128])
            self.assertEqual(decode(encode(record)), record)

    def test_no_reduction(self):
        for name, kind in FIELDS:
            top = LIMITS[kind]
            record = dict(self.example, **{name: str(top - 1)})
            self.assertEqual(decode(encode(record)), record)
            record[name] = str(top)
            with self.assertRaises(ValueError, msg=name):
                encode(record)

    def test_reject_aliases(self):
        data = encode(self.example)
        for payload in (data[:-1], data + b"\0", b"\xff" * len(data)):
            with self.assertRaises(ValueError):
                decode(payload)
        for alias in (None, 1, True, "001", "1\n", "١", "-1", "1e3", "0x01", "+1", ""):
            with self.assertRaises(ValueError):
                encode(dict(self.example, sequence=alias))
        with self.assertRaises(ValueError):
            encode(dict(self.example, unexpected="0"))
        with self.assertRaises(ValueError):
            encode(dict(self.example, asset="0"))
        self.example.pop("protocol")
        with self.assertRaises(ValueError):
            encode(self.example)


if __name__ == "__main__":
    unittest.main()
