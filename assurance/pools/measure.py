"""Play the life of a stake with real proofs on a local network and report what it costs.

    python3 assurance/pools/measure.py WORK

WORK is a folder outside the repository. It keeps the keys and classes, so delete it after a change to
a circuit. The keys are made here and protect nothing.
"""
import asyncio
from concurrent.futures import ProcessPoolExecutor
import json
import os
from pathlib import Path
import subprocess
import sys
import time
from urllib.request import Request, urlopen

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
sys.path[:0] = [str(ROOT / "circuits"), str(ROOT / "operator/daily"), str(ROOT / "scripts")]
import build  # noqa: E402
import prove  # noqa: E402
import readiness  # noqa: E402

CIRCUITS = ["pool_notes", "pool_records", "pool_stake", "pool_claim"]  # by proof kind
PORT, WEEK, DEPTH = 5078, 7 * 86400, 14
MEMO = [11**70 % 2**250, 13**70 % 2**250, 17**70 % 2**250, 19**70 % 2**250]  # room for an encrypted note


def contract(work):
    folder = work / "pools"
    folder.mkdir(parents=True, exist_ok=True)
    prove.run("scarb", "--target-dir", work / "target", "build", cwd=HERE / "contract")
    build.copy(work / "target/dev/pools_Pools", folder / "Pools")
    limits = {row[1]: row[2:5] for row in readiness.measure(work / "target/dev/pools_Pools.contract_class.json",
                                                             readiness.LIMITS)}
    prove.report(step="contract", **{key: f"{value} of {limit}, {share}" for key, (value, limit, share) in limits.items()})


def build_one(name, work):
    if name == "pools":
        contract(work)
    elif name == "contracts":
        build.contracts(work / name)
    else:
        build.circuit(name, work / name)


def control(method, **params):
    body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}).encode()
    request = Request(f"http://127.0.0.1:{PORT}/rpc", body, {"content-type": "application/json"})
    answer = json.load(urlopen(request, timeout=60))
    if "error" in answer:
        raise RuntimeError(answer["error"])
    return answer["result"]


def version(built):
    """The Sierra version of a class. starknet-devnet looks for it in a field that is 0.1.0 in every class,
    and would then charge the old rate. The network's hash of a class does not cover that field."""
    return ".".join(str(int(x, 16)) for x in built["sierra_program"][:3])


class Prover:
    """Makes the calldata of a proof. Times are for one process that starts from the files."""
    def __init__(self, work):
        from garaga.starknet.groth16_contract_generator.calldata import groth16_calldata_from_vk_and_proof
        from garaga.starknet.groth16_contract_generator.parsing_utils import Groth16Proof, Groth16VerifyingKey
        self.work, self.encode, self.proof, self.key = (
            work, groth16_calldata_from_vk_and_proof, Groth16Proof, Groth16VerifyingKey)

    def __call__(self, given):
        from poseidon_py.poseidon_hash import poseidon_hash_many
        name, folder = given["circuit"], self.work / given["circuit"]
        words = [number(x) for x in given["words"]]
        point = poseidon_hash_many([half for x in [number(given["digest"]), *words] for half in halves(x)])
        plain = json.loads(json.dumps(given["input"]), parse_int=str)
        (folder / "input.json").write_text(json.dumps({**decimal(plain), "point": str(point)}))
        _, _, witness, _ = prove.run(*prove.snarkjs(), "wtns", "calculate", f"{name}_main_js/{name}_main.wasm",
                                     "input.json", "witness.wtns", cwd=folder)
        _, _, native, _ = prove.run("rapidsnark", "keys/circuit.zkey", "witness.wtns", "proof.json", "public.json",
                                    cwd=folder)
        proof = json.loads((folder / "proof.json").read_text())
        (folder / "proof.json").write_text(json.dumps({**proof, "curve": "bn128"}))
        data = self.encode(self.key.from_json(str(folder / "keys/vk.json")),
                           self.proof.from_json(str(folder / "proof.json"), str(folder / "public.json")))
        data = [data[0] + 2, *halves(number(given["digest"])), *data[1:]]
        return data, dict(circuit=name, witness_seconds=witness, proof_seconds=native, proof_felts=len(data))


def number(x):
    return int(x, 16) if isinstance(x, str) else x


def halves(x):
    return [x % 2**128, x >> 128]


def decimal(x):
    if isinstance(x, dict):
        return {key: decimal(value) for key, value in x.items()}
    return [decimal(value) for value in x] if isinstance(x, list) else str(number(x))


def one_thread(work, name):
    """The slowest reasonable phone: JavaScript in one thread, with the witness included."""
    code = """const s = require(process.argv[1]); const at = Date.now();
        s.groth16.fullProve(JSON.parse(require("fs").readFileSync("input.json")), process.argv[2], "keys/circuit.zkey",
            undefined, undefined, { singleThread: true }).then(() => { console.log(Date.now() - at); process.exit(0); });"""
    main = ROOT / "circuits/node_modules/snarkjs/build/main.cjs"
    _, text, *_ = prove.run("node", "-e", code, main, f"{name}_main_js/{name}_main.wasm", cwd=work / name)
    return round(int(text.split()[-1]) / 1000, 1)


class Awards:
    """The issuer's rows of one week, in a tree of Starknet's hash by node number."""
    def __init__(self, epoch, rows):
        from poseidon_py.poseidon_hash import poseidon_hash, poseidon_hash_many
        level = {number(node): poseidon_hash_many([number(node), epoch, number(award), number(zone)])
                 for node, award, zone in rows}
        self.levels, blank, self.blanks = [], 0, []
        for _ in range(DEPTH):
            self.levels.append(level)
            self.blanks.append(blank)
            level = {i: poseidon_hash(level_at(self.levels[-1], 2 * i, blank), level_at(self.levels[-1], 2 * i + 1, blank))
                     for i in {i // 2 for i in level}}
            blank = poseidon_hash(blank, blank)
        self.root = level[0]

    def path(self, node):
        return [level_at(level, (node >> i) ^ 1, blank) for i, (level, blank) in enumerate(zip(self.levels, self.blanks))]


def level_at(level, i, blank):
    return level.get(i, blank)


async def play(work, account_age, timed):
    from poseidon_py.poseidon_hash import poseidon_hash_many
    from starknet_py.common import create_casm_class
    from starknet_py.hash.casm_class_hash import compute_casm_class_hash
    from starknet_py.hash.hash_method import HashMethod
    from starknet_py.hash.selector import get_selector_from_name
    from starknet_py.net.account.account import Account
    from starknet_py.net.client_models import Call, ResourceBounds, ResourceBoundsMapping
    from starknet_py.net.full_node_client import FullNodeClient
    from starknet_py.net.models import StarknetChainId
    from starknet_py.net.signer.stark_curve_signer import KeyPair
    from starknet_py.net.udc_deployer.deployer import Deployer

    client = FullNodeClient(node_url=f"http://127.0.0.1:{PORT}/rpc")
    given = control("devnet_getPredeployedAccounts")[0]
    account = Account(address=given["address"], client=client, chain=StarknetChainId.SEPOLIA,
                      key_pair=KeyPair.from_private_key(int(given["private_key"], 16)))

    # A new account takes the gas limits of an estimate literally, and the client would set them to 0.
    wide = ResourceBoundsMapping(l1_gas=ResourceBounds(10**9, 0), l1_data_gas=ResourceBounds(10**9, 0),
                                 l2_gas=ResourceBounds(20 * 10**9, 0))

    async def limits(transaction):
        return (await account.estimate_fee(transaction)).to_resource_bounds(1.1, 2)

    async def execute(calls):
        made = await account.sign_invoke_v3(calls, resource_bounds=wide)
        return await account.execute_v3(calls, resource_bounds=await limits(made))

    async def declare(path):
        # The client cannot read a negative number in a hint. Hints are not part of the class hash.
        casm = {**json.loads(Path(f"{path}.casm.json").read_text()), "hints": []}
        compiled = compute_casm_class_hash(create_casm_class(json.dumps(casm)), HashMethod.BLAKE2S)
        text = Path(f"{path}.sierra.json").read_text()
        made = await account.sign_declare_v3(text, compiled, resource_bounds=wide)
        made = await account.sign_declare_v3(text, compiled, resource_bounds=await limits(made))
        made.contract_class.contract_class_version = version(json.loads(text))
        sent = await client.declare(made)
        await client.wait_for_tx(sent.transaction_hash, check_interval=0.1)
        return sent.class_hash

    async def deploy(path, words):
        made = Deployer(account_address=account.address).create_contract_deployment_raw(await declare(path),
                                                                                        raw_calldata=words)
        await send([made.call])
        return made.address

    async def send(calls):
        sent = await execute(calls)
        await client.wait_for_tx(sent.transaction_hash, check_interval=0.1)
        return (await client.get_transaction_receipt(sent.transaction_hash)).execution_resources

    async def view(name, *data):
        return await client.call_contract(Call(pools, get_selector_from_name(name), list(data)))

    await declare(work / "pool_claim/library")
    verifiers = [await declare(work / name / "verifier") for name in CIRCUITS]
    token = await deploy(work / "contracts/TestAsset", [account.address])
    start = int((await client.get_block()).timestamp) + 10
    empty = json.loads(subprocess.check_output(["node", "-e", """const { rootOf } = require(process.argv[1]);
        console.log(JSON.stringify(rootOf([], 32).toString()));""", ROOT / "circuits/test/crypto.cjs"]))
    pools = await deploy(work / "pools/Pools", [token, account.address, start, WEEK, *halves(int(empty)), *verifiers])
    context, = await view("context")
    text = subprocess.check_output(["node", HERE / "story.cjs", str(context), str(poseidon_hash_many(MEMO))], text=True)
    steps = json.loads(text)["steps"]
    control("devnet_setTime", time=start, generate_block=True)
    await send([Call(token, get_selector_from_name("approve"), [pools, 2**64, 0]),
                Call(token, get_selector_from_name("transfer"), [pools, 6 * 10**8, 0])])

    prover, weeks, rows = Prover(work), {}, []
    memo = [len(MEMO), *MEMO]

    def words(call, proof):
        """The arguments of a call, in the order of the contract's interface."""
        f, get = call["f"], lambda *names: [number(call[name]) for name in names]
        if f == "add":
            data = get("node", "zone")
        elif f == "issue":
            week = weeks[number(call["epoch"])] = Awards(number(call["epoch"]), call["rows"])
            data = [*get("epoch"), week.root, *get("budget"), *halves(number(call["zones"]))]
        elif f == "roll":
            node, award, zone = map(number, call["row"])
            data = [node, award, zone, DEPTH, *weeks[number(call["epoch"])].path(node)]
        elif f == "append":
            data = [*get("tree"), *halves(number(call["root"])), len(call["words"]),
                    *(half for x in call["words"] for half in halves(number(x))), *proof]
        elif f in ("deposit", "open"):
            data = [*(get("node") if f == "open" else []), *get("amount"), *halves(number(call["inner"])), *memo]
        else:
            pairs = [*(call["roots"] if f != "stake" else []), *(call["markers"] if f == "stake" else [call["marker"]]),
                     *call["notes"]]
            if f == "stake":
                pairs.insert(0, call["root"])
            first = get("node", "amount") if f != "refresh" else [
                *(half for x in call["record"] for half in halves(number(x))), *get("at")]
            data = [*first, *(half for x in pairs for half in halves(number(x))),
                    *(get("destination") if f == "claim" else []), *memo, *proof]
        return Call(pools, get_selector_from_name(f), data)

    async def refused(call, proof, error):
        try:
            await execute([words(call, proof)])
        except Exception as problem:  # the network's answer carries the contract's message
            if error in str(problem) or error.encode().hex() in str(problem):
                return
            raise
        raise SystemExit(f"{call['f']} was accepted, expected: {error}")

    async def check(expected):
        for want in expected:
            seen = await view("node", number(want["node"]))
            if seen[:8] != [number(x) for x in want["totals"]] or seen[8:10] != [number(want["node"]), number(want["epoch"])]:
                raise SystemExit(f"node {want['node']} differs: {seen}, expected {want}")

    for step in steps:
        proof, more = [], {}
        if "epoch" in step:
            control("devnet_setTime", time=start + WEEK * number(step["epoch"]), generate_block=True)
        if "proof" in step:
            proof, more = prover(step["proof"])
            if more["circuit"] not in timed:
                timed[more["circuit"]] = one_thread(work, more["circuit"])
            more["one_thread_seconds"] = timed[more["circuit"]]
        for wrong in step.get("refuse", []):
            await refused(wrong["call"], proof, wrong["error"])
        calls = [words(call, proof) for call in step["calls"]]
        used = await send(calls)
        if "again" in step:
            await refused(step["calls"][0], proof, step["again"])
        await check(step.get("after", []))
        rows.append(dict(account=account_age, step=step["name"], calls=len(calls), l2_gas=used.l2_gas, l1_data_gas=used.l1_data_gas,
                         calldata=sum(len(call.calldata) for call in calls), **more))
        prove.report(**rows[-1])
    paid, _ = await client.call_contract(Call(token, get_selector_from_name("balance_of"), [0x5AFE]))
    claimed = sum(number(call["amount"]) for step in steps for call in step["calls"]
                  if call["f"] == "claim" and number(call["destination"]))
    if paid != claimed:
        raise SystemExit("the wallet received another amount")
    return rows


def network(work, account_age):
    """Starknet charges everything that an account older than Sierra 1.7.0 calls at a higher rate."""
    account, built = work / "account.json", json.loads((work / "contracts/Account.sierra.json").read_text())
    if account_age == "new":
        built["contract_class_version"] = version(built)
    account.write_text(json.dumps(built))
    log = open(work / "devnet.log", "w")
    process = subprocess.Popen(["starknet-devnet", "--seed", "1", "--accounts", "1", "--port", str(PORT),
                                "--timeout", "600", "--initial-balance", str(10**24), "--chain-id", "TESTNET",
                                "--account-class-custom", str(account)], stdout=log, stderr=log)
    for _ in range(100):
        try:
            control("devnet_getPredeployedAccounts")
            break
        except OSError:
            time.sleep(0.2)
    return process


def main(work):
    work.mkdir(parents=True, exist_ok=True)
    build_one("pools", work)
    build_one("contracts", work)  # the first builds fetch what the others share
    with ProcessPoolExecutor(min(4, os.cpu_count())) as pool:
        for job in [pool.submit(build_one, name, work) for name in CIRCUITS]:
            job.result()
    rows, timed = [], {}
    for account_age in ("new", "old"):
        process = network(work, account_age)
        try:
            rows += asyncio.run(play(work, account_age, timed))
        finally:
            process.terminate()
            process.wait()
    (work / "results.json").write_text(json.dumps(rows, indent=1))


if __name__ == "__main__":
    if len(sys.argv) != 2:
        raise SystemExit(__doc__)
    main(Path(sys.argv[1]).resolve())
