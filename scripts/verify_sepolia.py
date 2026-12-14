"""Read-only verification of public deployment pins at a shared Sepolia block."""
import json
import re
import sys
import time
from pathlib import Path
from urllib.request import HTTPRedirectHandler, ProxyHandler, Request, build_opener

NODES = (
    "https://sepolia.starkscan.co/rpc/v0_10/SN_SEPOLIA",
    "https://starknet-sepolia-rpc.publicnode.com",
)
CHAIN = "0x534e5f5345504f4c4941"
STRK = "0x4718f5a0fc34cc1af16a1cdee98ffb20c31f5cd61d6ab07201858f4287c938d"
STRK_CLASS = "0x2e77ee61d4df3d988ee1f42ea5442e913862cc82c2584d212ecda76666498fc"
DECIMALS = "0x4c4fb1ab068f6039d5780c68dd0fa2f8742cceb3426d19667778ca7f3518a9"
SUPPLY = "0x1557182e4359a1f0c6301278e8f5b35a776ab58d39892581e357578fb287836"
TRANSFER = "0x99cd8bde557814842a3121e8ddfd433a539b8c9f14bf31ebf108d12e6196e9"
DEPLOY = "0x2730079d734ee55315f4f141eaed376bddd8c2133523d223a344c5604e0f7f8"  # deploy_contract
DEPLOY_LEGACY = "0x1987cbd17808b9a23693d4de7e246a443cfe37e6e7fbaeabd7d7e6532b07c3d"  # deployContract
ISSUANCE = [hex(1_000_000_000), "0x0"]
ACCEPTED = ("ACCEPTED_ON_L2", "ACCEPTED_ON_L1")
MANIFEST = Path(__file__).resolve().parents[1] / "deployments" / "sepolia.json"


def require(ok, message):
    if not ok:
        raise ValueError(message)


def felt(value):
    require(isinstance(value, str) and re.fullmatch(r"0x[0-9a-fA-F]{1,64}", value),
            "invalid field encoding")
    n = int(value, 16)
    require(n < 2**251 + 17 * 2**192 + 1, "field overflow")
    return hex(n)


def words(values):
    require(isinstance(values, list), "expected an array of fields")
    return [felt(word) for word in values]


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args):
        raise ValueError("RPC redirect refused")


def rpc(node, method, params=()):
    require(node in NODES and method in {"chainId", "specVersion", "blockHashAndNumber",
            "getBlockWithTxHashes", "getClassHashAt", "call", "getTransactionReceipt",
            "getTransactionByHash"}, "unsupported read")
    payload = {"id": 1, "jsonrpc": "2.0", "method": "starknet_" + method, "params": params}
    request = Request(node, json.dumps(payload).encode(), {"Content-Type": "application/json"})
    with build_opener(ProxyHandler({}), NoRedirect()).open(request, timeout=15) as response:
        raw = response.read(2**21 + 1)
    require(len(raw) <= 2**21, "RPC response too large")
    reply = json.loads(raw)
    require(reply.get("id") == 1 and reply.get("jsonrpc") == "2.0"
            and "result" in reply and "error" not in reply, "RPC read failed")
    return reply["result"]


def check_manifest(manifest):
    require(manifest.get("chain_id") == "SN_SEPOLIA", "wrong network")
    assets = manifest["contracts"]
    require(isinstance(assets, list) and len(assets) <= 1, "ambiguous asset")
    for asset in assets:
        require(asset["name"] == "TestAsset" and asset["version"] == "0.1.0", "wrong ABI")
        require(felt(asset["address"]) not in ("0x0", STRK)
                and felt(asset["class_hash"]) != "0x0", "invalid pin")
        for key in ("transaction_hash", "declaration_transaction_hash", "deployment_block_hash", "recipient"):
            require(felt(asset.get(key)) != "0x0", "missing deployment evidence")
        require(type(asset["deployment_block"]) is int and asset["deployment_block"] > 0,
                "invalid deployment height")
        require(all(int(asset[key], 16) < 2**251 - 256 for key in ("address", "recipient")),
                "invalid contract address")
    return assets


def accepted_block(read, node, height):
    block = read(node, "getBlockWithTxHashes", [{"block_number": height}])
    require(type(block["block_number"]) is int and block["block_number"] == height
            and block["status"] in ACCEPTED and felt(block["block_hash"]) != "0x0",
            "unconfirmed block")
    return block


def deployment_evidence(read, node, asset, anchor):
    address = felt(asset["address"])
    expected = felt(asset["class_hash"])
    recipient = felt(asset["recipient"])
    height = asset["deployment_block"]
    require(height <= anchor["block_number"], "deployment is newer than the block")
    blocks = {anchor["block_number"]: anchor}

    def included(kind, tx_hash):
        digest = felt(tx_hash)
        receipt = read(node, "getTransactionReceipt", [digest])
        require(receipt["type"] == kind and felt(receipt["transaction_hash"]) == digest
                and receipt["execution_status"] == "SUCCEEDED" and receipt["finality_status"] in ACCEPTED,
                "unexpected or unsuccessful receipt")
        number = receipt["block_number"]
        require(type(number) is int and 0 < number <= height, "invalid receipt height")
        if number not in blocks:
            blocks[number] = accepted_block(read, node, number)
        block = blocks[number]
        block_hash = felt(block["block_hash"])
        transactions = words(block["transactions"])
        require(block_hash == felt(receipt["block_hash"]) and transactions.count(digest) == 1,
                "receipt outside canonical block")
        tx = read(node, "getTransactionByHash", [digest])
        require(tx["type"] == kind and felt(tx["transaction_hash"]) == digest, "transaction mismatch")
        return tx, receipt, (number, transactions.index(digest), block_hash)

    declaration, _, first = included("DECLARE", asset["declaration_transaction_hash"])
    require(felt(declaration["class_hash"]) == expected, "declared class mismatch")
    invocation, receipt, second = included("INVOKE", asset["transaction_hash"])
    require(first[:2] < second[:2] and second[0] == height
            and second[2] == felt(asset["deployment_block_hash"]), "invalid deployment block or order")
    observed = read(node, "getClassHashAt", [{"block_hash": second[2]}, address])
    require(felt(observed) == expected, "class mismatch at deployment")

    # One Cairo 1 account call: target, selector, then five deployment arguments
    # (class, salt, uniqueness, constructor length and the sole recipient).
    data = words(invocation["calldata"])
    require(len(data) == 9 and data[0] == "0x1" and data[1] != "0x0"
            and data[2] in (DEPLOY, DEPLOY_LEGACY) and data[3:5] == ["0x5", expected]
            and data[6] in ("0x0", "0x1") and data[7:] == ["0x1", recipient],
            "unexpected deployment call or constructor")
    events = [e for e in receipt["events"] if felt(e["from_address"]) == address]
    require(len(events) == 1
            and words(events[0]["keys"]) == [TRANSFER, "0x0", recipient]
            and words(events[0]["data"]) == ISSUANCE, "invalid allocation event")
    return first, second, data


def verify(manifest, read=rpc, clock=time.time):
    assets = check_manifest(manifest)
    versions = []
    heights = []
    for node in NODES:
        require(felt(read(node, "chainId")) == CHAIN, "unexpected chain")
        version = read(node, "specVersion")
        require(re.fullmatch(r"0\.10\.\d+", version), "unsupported RPC")
        versions.append(version)
        height = read(node, "blockHashAndNumber")["block_number"]
        require(type(height) is int and height > 1, "invalid height")
        heights.append(height)
    block = min(heights) - 1
    agreed = None
    evidence = None
    for node in NODES:
        info = accepted_block(read, node, block)
        digest = felt(info["block_hash"])
        anchor = (digest, info["timestamp"])
        require(agreed is None or agreed == anchor, "block disagreement")
        agreed = anchor
        pin = {"block_hash": digest}

        def check_asset(address, expected, decimals):
            observed = read(node, "getClassHashAt", [pin, address])
            require(felt(observed) == expected, "class mismatch")

            def call(selector):
                data = {"contract_address": address, "entry_point_selector": selector, "calldata": []}
                return words(read(node, "call", [data, pin]))

            require(call(DECIMALS) == [hex(decimals)], "unexpected decimals")
            if address != STRK:
                require(call(SUPPLY) == ISSUANCE, "unexpected issuance")

        check_asset(STRK, STRK_CLASS, 18)
        for asset in assets:
            record = deployment_evidence(read, node, asset, info)
            require(evidence is None or evidence == record, "deployment disagreement")
            evidence = record
            check_asset(felt(asset["address"]), felt(asset["class_hash"]), 6)

    require(type(agreed[1]) is int and -30 <= clock() - agreed[1] < 120, "stale or future block")
    return {"chain_id": "SN_SEPOLIA", "rpc_versions": versions, "block_number": block,
            "block_hash": agreed[0], "timestamp": agreed[1], "strk_class": STRK_CLASS,
            "strk_decimals": 18, "asset": "verified" if assets else "unconfigured"}


if __name__ == "__main__":
    try:
        require(sys.argv[1:] in ([], ["--require-asset"]), "unknown argument")
        manifest = json.loads(MANIFEST.read_text())
        if sys.argv[1:]:
            require(check_manifest(manifest), "no verified test asset")
        print(json.dumps(verify(manifest), indent=2))
    except (OSError, ValueError, TypeError, KeyError, AttributeError) as exc:
        sys.exit(f"Verification stopped ({type(exc).__name__}): {exc}")
