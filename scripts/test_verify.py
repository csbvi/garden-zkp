import unittest

import verify_sepolia as v


EMPTY = {"chain_id": "SN_SEPOLIA", "contracts": []}
ASSET = {"chain_id": "SN_SEPOLIA", "contracts": [
    {"name": "TestAsset", "version": "0.1.0", "address": "0x123", "class_hash": "0x456",
     "deployment_block": 4, "deployment_block_hash": "0xc", "transaction_hash": "0x7",
     "declaration_transaction_hash": "0x6", "recipient": "0x321"}
]}


def fixture(node, method, params=()):
    if method == "chainId":
        return v.CHAIN
    if method == "specVersion":
        return "0.10.3"
    if method == "blockHashAndNumber":
        return {"block_number": 12 if node == v.NODES[0] else 11}
    if method == "getBlockWithTxHashes":
        height = params[0]["block_number"]
        digest, hashes = {3: ("0xb", ["0x6"]), 4: ("0xc", ["0x07"]), 10: ("0x1", [])}[height]
        return {"block_hash": digest, "block_number": height, "timestamp": 100,
                "status": "ACCEPTED_ON_L2", "transactions": hashes}
    if method in ("getTransactionReceipt", "getTransactionByHash"):
        assert params in (["0x6"], ["0x7"])
        declare = params == ["0x6"]
        tx = {"type": "DECLARE" if declare else "INVOKE", "transaction_hash": params[0]}
        if method == "getTransactionByHash":
            if declare:
                return dict(tx, class_hash="0x456")
            return dict(tx, calldata=["0x1", "0xa", v.DEPLOY, "0x5", "0x456", "0x8",
                                      "0x0", "0x1", "0x0321"])
        fee = {"from_address": v.STRK, "keys": [v.TRANSFER, "0x1", "0x2"], "data": ["0x1", "0x0"]}
        mint = {"from_address": "0x0123", "keys": [v.TRANSFER, "0x0", "0x321"],
                "data": ["0x3b9aca00", "0x0"]}
        return dict(tx, block_hash="0xb" if declare else "0xc", block_number=3 if declare else 4,
                    finality_status="ACCEPTED_ON_L2", execution_status="SUCCEEDED",
                    events=[fee] if declare else [mint, fee])
    if method == "getClassHashAt":
        assert params[0] in ({"block_hash": "0x1"}, {"block_hash": "0xc"})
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
                             ("transaction_hash", "0x0"), ("deployment_block", 12), ("version", "0.2.0"),
                             ("deployment_block_hash", "0x1"), ("recipient", "0x0"), ("recipient", "0x3"),
                             ("declaration_transaction_hash", "0x0"), ("recipient", hex(2**251 - 256))]:
            entry = dict(ASSET["contracts"][0])
            entry[field] = value
            with self.subTest(field=field), self.assertRaises(ValueError):
                v.verify(dict(ASSET, contracts=[entry]), fixture, lambda: 150)

    def reject_change(self, method, params, update):
        # One good endpoint cannot mask a single bad response from the other.
        def altered(node, action, arguments=()):
            result = fixture(node, action, arguments)
            if node == v.NODES[1] and action == method and arguments == params:
                return update(result)
            return result
        with self.assertRaises(ValueError):
            v.verify(ASSET, altered, lambda: 150)

    def test_receipts_and_transactions(self):
        for tx in ["0x6", "0x7"]:
            for field, bad in [("execution_status", "REVERTED"), ("finality_status", "PRE_CONFIRMED"),
                               ("block_hash", "0x1"), ("type", "DEPLOY_ACCOUNT"),
                               ("transaction_hash", "0x9")]:
                with self.subTest(tx=tx, field=field):
                    self.reject_change("getTransactionReceipt", [tx], lambda r: dict(r, **{field: bad}))
            self.reject_change("getTransactionByHash", [tx], lambda t: dict(t, transaction_hash="0x5"))
        self.reject_change("getTransactionByHash", ["0x6"], lambda t: dict(t, class_hash="0x111"))
        self.reject_change("getClassHashAt", [{"block_hash": "0xc"}, "0x123"], lambda _: "0x111")

    def test_canonical_inclusion(self):
        for height in [3, 4]:
            for field, bad in [("transactions", []), ("status", "PRE_CONFIRMED"),
                               ("block_number", 5), ("block_hash", "0xf")]:
                with self.subTest(height=height, field=field):
                    self.reject_change("getBlockWithTxHashes", [{"block_number": height}],
                                       lambda b: dict(b, **{field: bad}))

    def test_same_block_order(self):
        def same_block(node, action, params=()):
            result = fixture(node, action, params)
            if action == "getTransactionReceipt" and params == ["0x6"]:
                return dict(result, block_number=4, block_hash="0xc")
            if action == "getBlockWithTxHashes" and params == [{"block_number": 4}]:
                return dict(result, transactions=order)
            return result
        order = ["0x6", "0x7"]
        v.verify(ASSET, same_block, lambda: 150)
        order.reverse()
        with self.assertRaises(ValueError):
            v.verify(ASSET, same_block, lambda: 150)

    def test_constructor(self):
        calldata = fixture(v.NODES[0], "getTransactionByHash", ["0x7"])["calldata"]
        for index in range(len(calldata)):
            with self.subTest(index=index):
                changed = calldata.copy()
                changed[index] = "0xff"
                self.reject_change("getTransactionByHash", ["0x7"], lambda t: dict(t, calldata=changed))
        self.reject_change("getTransactionByHash", ["0x7"], lambda t: dict(t, calldata=calldata + ["0x0"]))

    def test_legacy_deploy_selector_and_unique_salt(self):
        def alternative(node, method, params=()):
            result = fixture(node, method, params)
            if method == "getTransactionByHash" and params == ["0x7"]:
                result["calldata"][2] = v.DEPLOY_LEGACY
                result["calldata"][6] = "0x1"
            return result
        self.assertEqual(v.verify(ASSET, alternative, lambda: 150)["asset"], "verified")

    def test_single_allocation(self):
        mint, fee = fixture(v.NODES[0], "getTransactionReceipt", ["0x7"])["events"]
        for events in [[], [fee], [mint, mint], [dict(mint, from_address="0x9")],
                       [dict(mint, keys=[v.TRANSFER, "0x1", "0x321"])],
                       [dict(mint, keys=[v.TRANSFER, "0x0", "0x111"])],
                       [dict(mint, keys=["0x1", "0x0", "0x321"])],
                       [dict(mint, data=["0x1", "0x0"])], [dict(mint, data=["0x3b9aca00", "0x1"])],
                       [dict(mint, data={"0x3b9aca00": 1, "0x0": 2})]]:
            with self.subTest(events=events):
                self.reject_change("getTransactionReceipt", ["0x7"], lambda r: dict(r, events=events))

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
