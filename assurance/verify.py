"""Black-box differential checks of the synthetic accounting protocol."""

import json
from pathlib import Path
from random import Random
import subprocess
from tempfile import TemporaryDirectory
import unittest

import oracle

ROOT = Path(__file__).resolve().parents[1]
PROFILE = json.loads((ROOT / "protocol/local-v1.json").read_bytes())
INPUTS = json.loads((ROOT / PROFILE["fixture"]).read_bytes())
VECTOR = json.loads((ROOT / "protocol/close-vector.json").read_bytes())
FIELDS = PROFILE["statement"]["fields"]


class IndependentAcceptance(unittest.TestCase):
    maxDiff = 1500

    @classmethod
    def setUpClass(cls):
        tmp = TemporaryDirectory()
        cls.addClassCleanup(tmp.cleanup)
        cls.directory = Path(tmp.name)
        subprocess.run(["cargo", "build", "--quiet", "--locked", "--target-dir", tmp.name],
                       cwd=ROOT / "model", check=True)
        build = cls.directory / "debug"
        cls.cli = build / "vault-model"
        probe = cls.directory / "probe"
        subprocess.run(["rustc", "--edition=2021", ROOT / "assurance/probe.rs", "--extern",
                        f"vault_model={build}/libvault_model.rlib", "-L", f"dependency={build}/deps",
                        "-o", probe], check=True)
        cls.observed = {}
        for line in subprocess.check_output([probe], text=True).splitlines():
            key, *values = line.split()
            if key in cls.observed:
                raise ValueError(f"duplicate observation {key}")
            cls.observed[key] = list(map(int, values))

    def test_E02_equal_work_unequal_principal(self):
        self.assertEqual(self.observed.get("gross"), [5000, 5000])

    def test_E03_all_rates(self):
        terms = [oracle.duration(bps) for bps in range(800, 2001)]
        self.assertEqual(len(set(terms)), 676)
        self.assertEqual(terms, sorted(terms, reverse=True))
        self.assertEqual([terms[n] for n in [0, 200, 700, 1200]], [800, 688, 406, 125])
        self.assertEqual(self.observed["terms"], [-1] + terms + [-1])

    def test_E04_E07_E11_traces(self):
        expected = {"version": "1", **{k: oracle.trace(v) for k, v in INPUTS.items()}}
        self.assertEqual(json.loads(subprocess.check_output([self.cli])), expected)
        self.assertEqual(json.loads((ROOT / "model/fixtures/expected.json").read_bytes()), expected)
        self.assertEqual(expected["reference"]["vested"][3:5], ["1502463"] * 2)
        self.assertEqual(expected["rehearsal"]["freeze"][-1]["actual"], "100335000")
        self.assertEqual(self.observed["after_transfer"], list(map(int, expected["rehearsal"]["vested"])))

    def test_E05_aggregate_fees(self):
        self.assertEqual(self.observed["returning"], [45, 185, 170])
        self.assertEqual(self.observed["fragment"], [5, 100, 45])

    def test_E06_seed_and_no_offer(self):
        self.assertEqual(self.observed["empty"], [10000, 800])

    def test_E08_alternate_policy(self):
        self.assertEqual(self.observed["alternative"], [7500, 2500])

    def test_E09_opening_limits(self):
        self.assertEqual(self.observed.get("positions"), [0, 70, 130])

    def test_E10_global_carry(self):
        self.assertEqual(self.observed["carry"], [11, 1, 0])

    def test_E12_clocks(self):
        self.assertEqual(self.observed["clocks"], [400, 0])

    def test_E13_dust(self):
        self.assertEqual(self.observed["dust"], [3, 3, 3, 1])

    def test_E13_reject_invalid_decimals(self):
        for value in ["01", "1.0", "-1", "1e2", str(2**64), str(2**64 - 1), 1000, True]:
            sample = {**INPUTS, "reference": dict(INPUTS["reference"], entry=value)}
            path = self.directory / "hostile.json"
            path.write_text(json.dumps(sample))
            result = subprocess.run([self.cli, path], capture_output=True)
            self.assertNotEqual(result.returncode, 0, value)
            self.assertEqual(result.stdout, b"")

    def test_E13_independent_decoder(self):
        raw = bytes.fromhex(VECTOR["bytes"])
        self.assertEqual(oracle.decode(FIELDS, raw), VECTOR["record"])
        self.assertEqual([str(int.from_bytes(raw[i:i + 16], "big"))
                          for i in range(0, len(raw), 16)], VECTOR["limbs"])
        for bad in (raw[:-1], raw + bytes(16), bytes([255]) * len(raw)):
            with self.assertRaises(ValueError):
                oracle.decode(FIELDS, bad)
        for value in (0, 1, 2**128, 2**256 - 1):
            data = value.to_bytes(32, "big")
            encoded = data[16:] + data[:16]
            self.assertEqual(oracle.decode([("root", "u256")], encoded), {"root": str(value)})
        for kind, bad in [("address", 0), ("address", 2**251 - 256),
                          ("felt252", 2**251 + 17 * 2**192 + 1), ("u64", 2**64)]:
            word = bad.to_bytes(32 if kind != "u64" else 16, "big")
            with self.assertRaises(ValueError):
                oracle.decode([("x", kind)], word[16:] + word[:16])

    def test_E14_altered_histories(self):
        # Both scales receive different inputs. Include small non-divisible pots,
        # non-reference terms, large valid products and an alternate share.
        rng = Random(401)
        for n in range(8):
            sample = {}
            for name, source in INPUTS.items():
                holders = [str(rng.randrange(20000, 40000)) for _ in range(2)]
                scores = [str(rng.randrange(1, 2**32)) for _ in range(2)]
                budget = 2**64 - 1_000_000 if n == 0 else rng.randrange(10**7, 10**10)
                sample[name] = dict(source, holders=holders, scores=scores, budget=str(budget),
                                    entry="100000", fees=[str(rng.randint(800, 2000)), "800"],
                                    payback=rng.choice(["2000", "2500"]))
            path = self.directory / "scenario.json"
            path.write_text(json.dumps(sample))
            expected = {k: oracle.trace(v) for k, v in sample.items()}
            output = subprocess.check_output([self.cli, path])
            observed = json.loads(output)
            for name in sample:
                for key, value in expected[name].items():
                    if key in ("journal", "freeze"):
                        for row, actual in zip(value, observed[name][key], strict=True):
                            self.assertEqual(actual, row)
                    else:
                        self.assertEqual(observed[name][key], value)
            self.assertEqual(observed, dict(expected, version="1"))
            self.assertEqual(subprocess.check_output([self.cli, path]), output)

    def test_E14_deficit_halt(self):
        self.assertEqual(self.observed["halt"], [11, 4, 100, 115])

    def test_backlog(self):
        for slots in (1, 2):
            with self.subTest(slots=slots):
                self.assertEqual(self.observed[f"completed{slots}"], oracle.completions(slots))
                elapsed = sorted(self.observed[f"ns{slots}"])
                self.assertEqual(len(elapsed), 825)
                quantiles = [elapsed[(len(elapsed) * p - 1) // 100] for p in (50, 95, 99, 100)]
                print(f"local model, {slots} award slots, n={len(elapsed)}, p50/p95/p99/max ns {quantiles}")


if __name__ == "__main__":
    unittest.main(verbosity=2)
