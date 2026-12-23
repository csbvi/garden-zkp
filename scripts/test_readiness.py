import contextlib
import io
import json
from pathlib import Path
import tempfile
import unittest

import readiness


class ReadinessTest(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)

    def build(self, felts, *, version=(1, 10, 0), casm=None, debug=0):
        program = [hex(word) for word in version] + ["0x0"] * (felts - 3)
        path = self.root / "pkg_Sample.contract_class.json"
        path.write_text(json.dumps({
            "sierra_program": program, "sierra_program_debug_info": "x" * debug,
            "contract_class_version": "0.1.0", "abi": [],
            "entry_points_by_type": {"CONSTRUCTOR": [], "EXTERNAL": [], "L1_HANDLER": []}}))
        if casm is not None:
            other = self.root / "pkg_Sample.compiled_contract_class.json"
            other.write_text(json.dumps({"bytecode": ["0x0"] * casm}))
        return path

    def run_cli(self, *args):
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            status = readiness.main(list(map(str, args)))
        rows = [line.split(maxsplit=5) for line in output.getvalue().splitlines()[1:]]
        return status, {row[1]: row for row in rows}

    def test_boundaries(self):
        for value, verdict in ((0, "pass"), (70, "pass"), (71, "tight"), (100, "tight"),
                               (101, "fail")):
            self.assertEqual(readiness.grade(value, 100), verdict)

    def test_class_that_fits(self):
        status, rows = self.run_cli(self.build(100, casm=200))
        self.assertEqual(status, 0)
        self.assertEqual({row[-1] for row in rows.values()}, {"pass"})
        self.assertEqual((rows["sierra_felts"][2], rows["casm_felts"][2]), ("100", "200"))

    def test_tight_class_is_not_a_failure(self):
        status, rows = self.run_cli(self.build(60000, casm=81920))
        self.assertEqual(status, 0)
        self.assertEqual(rows["sierra_felts"][-1], "tight")
        self.assertEqual(rows["casm_felts"][-1], "tight")

    def test_oversized_class(self):
        status, rows = self.run_cli(self.build(100, casm=81921))
        self.assertEqual((status, rows["casm_felts"][-1]), (1, "fail"))

    def test_sierra_versions(self):
        for version, verdict in (((1, 9, 9), "fail"), ((1, 10, 0), "pass"),
                                 ((1, 10, 7), "pass"), ((1, 11, 0), "fail"), ((2, 0, 0), "fail")):
            status, rows = self.run_cli(self.build(10, version=version, casm=1))
            self.assertEqual(rows["sierra_version"][-1], verdict)
            self.assertEqual(status, int(verdict == "fail"))

    def test_debug_data_is_not_counted(self):
        path = self.build(10, casm=1)
        before = self.run_cli(path)[1]["class_bytes"]
        self.assertEqual(self.run_cli(self.build(10, casm=1, debug=5000000))[1]["class_bytes"], before)

    def test_missing_casm_is_a_failure(self):
        status, rows = self.run_cli(self.build(10))
        self.assertEqual((status, rows["casm_felts"][-1]), (1, "not measured"))

    def test_test_builds_are_ignored(self):
        unused = self.root / "pkg_Sample.test.contract_class.json"
        unused.write_text("{}")
        status, rows = self.run_cli(unused, self.build(10, casm=1))
        self.assertEqual((status, rows["casm_felts"][-1]), (0, "pass"))

    def test_transaction_values_and_custom_limits(self):
        status, rows = self.run_cli("--calldata", "seal=2680", "--l2-gas", "seal=800000000")
        self.assertEqual((status, rows["calldata_felts"][-1], rows["l2_gas"][-1]), (0, "pass", "tight"))
        limits = self.root / "limits.json"
        limits.write_text('{"calldata_felts": 2000}')
        status, rows = self.run_cli("--limits", limits, "--calldata", "seal=2680")
        self.assertEqual((status, rows["calldata_felts"][-1]), (1, "fail"))


if __name__ == "__main__":
    unittest.main()
