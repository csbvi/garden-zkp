import unittest

import verify_sepolia as v


EMPTY = {"chain_id": "SN_SEPOLIA", "contracts": []}
ASSET = {"chain_id": "SN_SEPOLIA", "contracts": [
    {"name": "TestAsset", "version": "0.1.0", "address": "0x123", "class_hash": "0x456",
     "deployment_block": 4, "transaction_hash": "0x7"}
]}


def fixture(node, method, params=()):
    if method == "chainId":
        return v.CHAIN
    if method == "specVersion":
        return "0.10.3"
    if method == "blockHashAndNumber":
        return {"block_number": 12 if node == v.NODES[0] else 11}
    if method == "getBlockWithTxHashes":
        assert params == [{"block_number": 10}]
        return {"block_hash": "0x1", "block_number": 10, "timestamp": 100, "status": "ACCEPTED_ON_L2"}
    if method == "getClassHashAt":
        assert params[0] == {"block_hash": "0x1"}
        return v.STRK_CLASS if params[1] == v.STRK else "0x456"
    assert method == "call" and params[1] == {"block_hash": "0x1"}
    if params[0]["entry_point_selector"] == v.SUPPLY:
        return ["0x3b9aca00", "0x0"]
    return ["0x12" if params[0]["contract_address"] == v.STRK else "0x6"]


class Verification(unittest.TestCase):
    def test_bootstrap_and_asset(self):
        for record, expected in [(EMPTY, "unconfigured"), (ASSET, "verified")]:
            result = v.verify(record, fixture, lambda: 150)
            self.assertEqual(result["asset"], expected)
            self.assertEqual(result["block_number"], 10)

    def test_invalid_inputs(self):
        for case in ["0x", "0x-1", "0x" + "f" * 64, None]:
            with self.assertRaises(ValueError):
                v.felt(case)
        for now in (69, 220):
            with self.assertRaises(ValueError):
                v.verify(ASSET, fixture, lambda: now)
        with self.assertRaises(ValueError):
            v.verify(dict(EMPTY, chain_id="SN_MAIN"), fixture, lambda: 150)

    def test_rejects_provider_disagreement(self):
        for field, wrong in [("chainId", "0x534e5f4d41494e"), ("specVersion", "0.9.0"),
                             ("getClassHashAt", "0x1"), ("call", ["0x7"]),
                             ("getBlockWithTxHashes", dict(fixture(v.NODES[1], "getBlockWithTxHashes",
                              [{"block_number": 10}]), block_hash="0x2"))]:
            def altered(node, method, params=()):
                if node == v.NODES[1] and field == method:
                    return wrong
                return fixture(node, method, params)
            with self.subTest(field=field), self.assertRaises(ValueError):
                v.verify(ASSET, altered, lambda: 150)

    def test_bad_deployment_evidence(self):
        for field, value in [("address", v.STRK), ("address", "0x00"), ("class_hash", "0x0"),
                             ("transaction_hash", "0x0"), ("deployment_block", 12), ("version", "0.2.0")]:
            entry = dict(ASSET["contracts"][0])
            entry[field] = value
            with self.subTest(field=field), self.assertRaises(ValueError):
                v.verify(dict(ASSET, contracts=[entry]), fixture, lambda: 150)

    def test_bad_issuance(self):
        def changed_supply(node, method, params=()):
            if method == "call" and params[0]["entry_point_selector"] == v.SUPPLY:
                return ["0x3b9aca00", "0x1"]
            return fixture(node, method, params)

        with self.assertRaises(ValueError):
            v.verify(ASSET, changed_supply, lambda: 150)

    def test_refuses_writes_and_unreviewed_nodes(self):
        with self.assertRaises(ValueError):
            v.rpc(v.NODES[0], "addInvokeTransaction")
        with self.assertRaises(ValueError):
            v.rpc("https://example.org", "chainId")


if __name__ == "__main__":
    unittest.main()
