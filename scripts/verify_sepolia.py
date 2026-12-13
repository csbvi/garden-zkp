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


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args):
        raise ValueError("RPC redirect refused")


def rpc(node, method, params=()):
    require(node in NODES and method in {"chainId", "specVersion", "blockHashAndNumber",
            "getBlockWithTxHashes", "getClassHashAt", "call"}, "unsupported read")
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
        require(type(asset["deployment_block"]) is int and asset["deployment_block"] > 0
                and felt(asset["transaction_hash"]) != "0x0", "missing deployment evidence")
    return assets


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
    for node in NODES:
        info = read(node, "getBlockWithTxHashes", [{"block_number": block}])
        require(info["block_number"] == block and info["status"] in
                ("ACCEPTED_ON_L2", "ACCEPTED_ON_L1"), "unconfirmed block")
        digest = felt(info["block_hash"])
        anchor = (digest, info["timestamp"])
        require(digest != "0x0" and (agreed is None or agreed == anchor), "block disagreement")
        agreed = anchor
        pin = {"block_hash": digest}

        def check_asset(address, expected, decimals):
            observed = read(node, "getClassHashAt", [pin, address])
            require(felt(observed) == expected, "class mismatch")

            def call(selector):
                data = {"contract_address": address, "entry_point_selector": selector, "calldata": []}
                return [felt(word) for word in read(node, "call", [data, pin])]

            require(call(DECIMALS) == [hex(decimals)], "unexpected decimals")
            if address != STRK:
                require(call(SUPPLY) == [hex(1_000_000_000), "0x0"], "unexpected issuance")

        check_asset(STRK, STRK_CLASS, 18)
        for asset in assets:
            require(asset["deployment_block"] <= block, "deployment is newer than the block")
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
