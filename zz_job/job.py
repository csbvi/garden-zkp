import contextlib, inspect, json, os, re, secrets, shutil, subprocess, sys, traceback
from pathlib import Path
from tempfile import TemporaryDirectory
from proof import run
from proof.benchmark import __main__ as bench
from recovery import award

ROOT = Path.cwd(); HERE = ROOT / "zz_job"; TMP = Path(os.environ["RUNNER_TEMP"])
FULL = {}
FAILED = []
PARTS = set(sys.argv[1:]) or {'simulation', 'encoding'}

@contextlib.contextmanager
def step(name):
    print(f"\n##### {name}", flush=True)
    try: yield
    except Exception:
        FAILED.append(name)
        print("STEP FAILED", name, traceback.format_exc()[-1800:], flush=True)

def build(package, label, target="dev"):
    manifest = package / "Scarb.toml"; text = manifest.read_text()
    if "casm = true" not in text:
        text = text.replace("sierra = true", "sierra = true\ncasm = true")
    if (TMP / "libfuncs.json").exists() and "allowed-libfuncs-list" not in text:
        text = text.replace("[[target.starknet-contract]]\n", f'[[target.starknet-contract]]\nallowed-libfuncs-list.path = "{TMP/"libfuncs.json"}"\n')
    manifest.write_text(text)
    p = subprocess.run(["scarb", "build"], cwd=package, capture_output=True, text=True)
    out = p.stdout + p.stderr
    lines = [l for l in out.splitlines() if re.search("libfunc|error|-->|panick", l)]
    print(label, "build", p.returncode, "libfunc/err lines:", lines[:14], flush=True)
    classes = sorted(package.glob("target/dev/*.contract_class.json"))
    classes = [c for c in classes if ".test." not in c.name and "integrationtest" not in c.name and "unittest" not in c.name]
    for c in classes: FULL.setdefault(c.name.split(".")[0].split("_")[-1], c)
    sizes = subprocess.run([sys.executable, "-B", str(ROOT / "scripts/readiness.py"), *map(str, classes)])
    if p.returncode or sizes.returncode or not classes: raise RuntimeError(label + " build or size check failed")

def relation(n, vectors=None):
    """One key for n public inputs, and one proof for each vector. The first is left in place."""
    d = TMP / f"n{n}"; d.mkdir()
    (d / "close.circom").write_text(f"pragma circom 2.2.0;\ntemplate T(n) {{ signal input p[n]; signal input w; signal s[n]; for (var i=0;i<n;i++) {{ s[i] <== p[i]*w; }} }}\ncomponent main {{public [p]}} = T({n});\n")
    run.execute(d, "circom2", "close.circom", "--r1cs", "--sym", "--O2", "--wasm")
    run.setup(d, power=8)
    vectors = vectors or [[secrets.randbits(128 if n == 53 else 253) for _ in range(n)]]
    for i in reversed(range(len(vectors))):
        (d / "i.json").write_text(json.dumps(dict(p=[str(v) for v in vectors[i]], w="5")))
        run.execute(d, "node", "close_js/generate_witness.js", "close_js/close.wasm", "i.json", "w.wtns")
        run.execute(d, "snarkjs", "groth16", "prove", "close.zkey", "w.wtns", "proof0.json", "public0.json")
        assert "OK!" in run.execute(d, "snarkjs", "groth16", "verify", "vk.json", "public0.json", "proof0.json")
        for f in ("proof", "public"): shutil.copyfile(d / f"{f}0.json", d / f"{f}.{i}")
    return d

def use(d, i):
    for f in ("proof", "public"): shutil.copyfile(d / f"{f}.{i}", d / f"{f}0.json")

def add_verifier(package, d, name):
    run.execute(d, "garaga", "gen", "--system", "groth16", "--vk", "vk.json", "--project-name", "local_" + name)
    run.install_verifier(package, d / ("local_" + name), name)

def poseidon_vectors(path):
    P = run.SCALAR_MODULUS if hasattr(run, "SCALAR_MODULUS") else 21888242871839275222246405745257275088548364400416034343698204186575808495617
    modules = Path(shutil.which("circom2")).parent.parent
    d = TMP / "pos"; d.mkdir()
    for lib in ("poseidon.circom", "poseidon_constants.circom"): shutil.copyfile(modules / "circomlib/circuits" / lib, d / lib)
    (d / "h.circom").write_text('pragma circom 2.0.0;\ninclude "./poseidon.circom";\ncomponent main {public [inputs]} = Poseidon(2);\n')
    run.execute(d, "circom2", "h.circom", "--r1cs", "--O2", "--wasm")
    out = []
    for a, b in ((1, 2), (1234556789, 987654321), (P-1, P-2), (secrets.randbelow(P), secrets.randbelow(P))):
        (d / "i.json").write_text(json.dumps(dict(inputs=[str(a), str(b)])))
        run.execute(d, "node", "h_js/generate_witness.js", "h_js/h.wasm", "i.json", "w.wtns")
        run.execute(d, "snarkjs", "wtns", "export", "json", "w.wtns", "w.json")
        h = int(json.loads((d / "w.json").read_text())[1])
        lite = subprocess.run(["node", "-e", f"console.log(require('{modules}/poseidon-lite').poseidon2([{a}n,{b}n]).toString())"], capture_output=True, text=True).stdout.strip()
        print("circomlib", a, b, h, "poseidon-lite agrees", lite == str(h))
        for v in (a, b, h): out += [v & (2**128-1), v >> 128]
    path.write_text("".join(f"{v:#x}\n" for v in out))

def report(package, test, selector):
    out = bench.forge(package, test, "--gas-report")
    print("GAS", test, bench.gas(out, selector), flush=True)

def simulate(tests, words, proof, one):
    import rpc, sim
    from starknet_py.hash.sierra_class_hash import compute_sierra_class_hash
    from starknet_py.hash.casm_class_hash import compute_casm_class_hash
    from starknet_py.hash.address import compute_address
    from starknet_py.hash.selector import get_selector_from_name as sel
    from starknet_py import common
    def load(name):
        path = FULL[name]; cls = json.loads(path.read_text())
        h = compute_sierra_class_hash(common.create_sierra_compiled_contract(json.dumps(cls)))
        # Hints are not part of the compiled class hash, and this parser rejects valid ones.
        casm = json.loads(path.with_name(path.name.replace(".contract_class", ".compiled_contract_class")).read_text())
        casm["hints"], casm["pythonic_hints"] = [], []
        c = compute_casm_class_hash(common.create_casm_class(json.dumps(casm)))
        cls["abi"] = json.dumps(cls["abi"])
        print("HASH", name, hex(h), hex(c), flush=True); return cls, h, c
    TOKEN = 0x36ba4d56fcc9a81594b4ad04d55002520664437ffd4a077cbf893f3c9a480e5
    TOKEN_CLASS = 0x6a99ba396e06b5f17ff899f61c756373ff1d462b3d2a865097a356970b3943a
    TOKEN_CASM = 0x5ab2da79f90ad5af3cb46202a84f655adee6ebbaae8fa82ba13a6401974e1fc
    _, h, c = load("TestAsset")
    if (h, c) != (TOKEN_CLASS, TOKEN_CASM): raise RuntimeError("the live token class was not reproduced")
    print("live token class and compiled class hashes reproduced")
    built = {n: load(n) for n in ("Groth16VerifierBN254", "EntryVerifier", "GardenVault", "CheckpointReader", "N1Groth16VerifierBN254", "Model")}
    UDC = 0x41a78e741e5af2fec34b695679bc6891742439f7afb8484ecd7766661ad02bf
    def deploy(h, args, salt):
        return (UDC, sel("deployContract"), [h, salt, 0, len(args), *args]), compute_address(class_hash=h, constructor_calldata=args, salt=salt, deployer_address=0)
    accounts = sim.senders()
    print("candidate accounts", {k: sorted(v for _, v in g) for k, g in accounts.items()})
    def both(label, make, reverts=None):
        """An account class older than Sierra 1.7.0 makes the node charge the whole call in Cairo steps."""
        for group in ("new", "old"):
            with step(f"simulate {label}, {group} account"): go(label, make, reverts, group)
    def go(label, make, reverts=None, group="new"):
        """Simulate one batch without signatures. Try other public accounts before giving up."""
        problem = "no account"
        # The accounts belong to other people. Keep them out of the public log.
        clean = lambda x: re.sub(r"(contract address: |at address )0x[0-9a-f]+", r"\1(omitted)", str(x))
        for account, version in accounts[group]:
            txs = make(account); start = rpc.rpc(2, "getNonce", ["latest", hex(account)])
            if "result" not in start: problem = clean(start)[:300]; continue
            for i, t in enumerate(txs): t["nonce"] = hex(int(start["result"], 16) + i)
            r = sim.simulate(2, txs)
            if "error" in r: problem = clean(json.dumps(r["error"]))[:900]; print("SIM", label, "retry:", problem[:300], flush=True); continue
            revs = [(x["transaction_trace"].get("execute_invocation") or {}).get("revert_reason") for x in r["result"]]
            expected = (reverts in str(revs[-1])) if reverts else not revs[-1]
            if any(revs[:-1]) or not expected: problem = clean(revs)[-900:]; print("SIM", label, "retry:", problem[-500:], flush=True); continue
            for t, x, rev in zip(txs, r["result"], revs):
                f = x["fee_estimation"]; g = lambda k: int(f[k], 16)
                print("SIM", label, "account", version, t["type"], "calldata", len(t.get("calldata", [])), "l2 used", (x["transaction_trace"].get("execution_resources") or {}).get("l2_gas"), "estimate", g("l2_gas_consumed"), "l1data", g("l1_data_gas_consumed"), "price", g("l2_gas_price"), "fee_STRK", g("overall_fee")/1e18, "reverted", clean(rev)[-120:] if rev else None, flush=True)
            return
        raise RuntimeError(label + ": " + problem)
    dec = lambda a, n: sim.declare(a, 0, built[n][0], hex(built[n][2]))
    for n in built:
        with step("simulate declare " + n): go("declare " + n, lambda a: [dec(a, n)])
    vh, eh, gh, nh = (built[n][1] for n in ("Groth16VerifierBN254", "EntryVerifier", "GardenVault", "N1Groth16VerifierBN254"))
    call, adapter = deploy(eh, [vh], 7)
    vcall, vault = deploy(gh, [TOKEN, TOKEN_CLASS, adapter, eh, 5, 0, 6, 0, 101, 102, 103, 104, 201, 202, 203, 1, 0, 2, 0, 3, 0], 9)
    ncall, single = deploy(nh, [], 11)
    bad = words[:]; bad[20] ^= 1
    check = lambda a, w: [dec(a, "Groth16VerifierBN254"), dec(a, "EntryVerifier"), sim.invoke(a, 0, [call]), sim.invoke(a, 0, [(adapter, sel("verify"), [53, *w, len(proof), *proof])])]
    both("verify53", lambda a: check(a, words))
    with step("simulate altered statement"): go("altered53", lambda a: check(a, bad), reverts="entry mismatch")
    proof1 = (single, sel("verify_groth16_proof_bn254"), [len(one), *one])
    both("verify1", lambda a: [dec(a, "N1Groth16VerifierBN254"), sim.invoke(a, 0, [ncall]), sim.invoke(a, 0, [proof1])])
    # Whole v1 calls, modelled: the statement's hashes, the note-tree append and one proof check.
    mcall, model = deploy(built["Model"][1], [], 13)
    chain = lambda n: (model, sel("chain"), [n, *(v for i in range(n) for v in (secrets.randbits(128), secrets.randbits(125)))])
    append = (model, sel("append"), [secrets.randbits(128), secrets.randbits(125)])
    for label, calls in (("model full seal", [chain(123), append, proof1]), ("model quiet seal", [chain(26), append, proof1]),
                         ("model exit with remainder", [chain(20), append, proof1]), ("model late award", [chain(12), append, proof1]),
                         ("model key change", [chain(22), proof1]), ("model collect", [chain(6), proof1])):
        both(label, lambda a, calls=calls: [dec(a, "N1Groth16VerifierBN254"), sim.invoke(a, 0, [ncall]), dec(a, "Model"), sim.invoke(a, 0, [mcall]), sim.invoke(a, 0, calls)])
    with step("simulate vault deployment"):
        go("vault", lambda a: [dec(a, "EntryVerifier"), sim.invoke(a, 0, [call]), dec(a, "GardenVault"), sim.invoke(a, 0, [vcall]), sim.invoke(a, 0, [(vault, sel("custody"), [])])])

def quick():
    with step("root package"): root_package()
    words = [secrets.randbits(128) for _ in range(53)]
    words[11] = 1
    for i in (33, 34, 35, 48): words[i] = 0
    base = None
    with step("small verifier package"):
        d = relation(53, [words]); base = run.generate_verifier(d)
        tests = base / "tests"; run.write_calldata(d, tests, 0, [])
        one = relation(1); add_verifier(base, one, "n1"); run.write_calldata(one, tests, "n1", [])
        copies = {n: shutil.copytree(base, TMP / n) for n in ("inputs", "trees")}
        build(base, "small")
    if base is None: return
    felts = lambda n: [int(x, 16) for x in (tests / n).read_text().split()]
    p = copies["trees"]
    with step("tree model build"):
        shutil.copyfile(HERE / "trees.cairo", p / "src/trees.cairo"); shutil.copyfile(HERE / "trees_test.cairo", p / "tests/trees_test.cairo")
        with (p / "src/lib.cairo").open("a") as f: f.write("pub mod trees;\n")
        (p / "tests/lib.cairo").write_text("mod trees_test;\n")
        build(p, "trees")
    if "simulation" in PARTS:
        with step("simulation"): simulate(tests, words, felts("proof0.txt"), felts("proofn1.txt"))
    if "encoding" in PARTS:
        for test, selector in (("model_chain_raw", "chain"), ("model_chain_packed", "chain"), ("model_pack", "pack"), ("model_append", "append"),
                               ("model_set_key", "set_key"), ("model_publish_fields", "publish"), ("model_publish_packed", "publish_packed")):
            with step(test): report(p, test, selector)
        p = copies["inputs"]
        with step("input count build"):
            for n, zeros in ((68, 41), (109, 76)):
                full = [secrets.randbits(253) | 1 for _ in range(n)]
                d = relation(n, [full, full[:n-zeros] + [0]*zeros]); add_verifier(p, d, f"n{n}")
                for i in (0, 1):
                    use(d, i); run.write_calldata(d, p / "tests", f"n{n}_{i}", [])
                    print("calldata", n, i, len((p / f"tests/proofn{n}_{i}.txt").read_text().splitlines()), flush=True)
            shutil.copyfile(HERE / "inputs_test.cairo", p / "tests/inputs_test.cairo"); (p / "tests/lib.cairo").write_text("mod inputs_test;\n")
            build(p, "inputs")
        for test in ("inputs_68_full", "inputs_68_quiet", "inputs_109_full", "inputs_109_quiet"):
            with step(test): report(p, test, "verify_groth16_proof_bn254")

def root_package():
    r = TMP / "rootpkg"; r.mkdir()
    for n in ("src", "tests"): shutil.copytree(ROOT / n, r / n)
    for n in ("Scarb.toml", "Scarb.lock"): shutil.copyfile(ROOT / n, r / n)
    build(r, "root")

def full():
    with TemporaryDirectory() as pub, TemporaryDirectory() as private:
        with step("root package"):
            root_package()
        package, times, felts = bench.prepare(Path(private), Path(pub))
        ignore = shutil.ignore_patterns("target", ".snfoundry_cache", "*.fifo")
        P1, P2, P3 = (TMP / n for n in ("p1", "p2", "p3"))
        for p in (P1, P2, P3): shutil.copytree(package, p, ignore=ignore)
        with step("entry package classes"): build(package, "entry")
        with step("direct seal"):
            for n in ("begin.txt", "end.txt"): os.mkfifo(package / n, 0o600)
            out, _ = bench.forge(package, "single_direct_seal", "--gas-report", timed=True)
            print("\n".join(l for l in out.splitlines() if "|" in l or "+--" in l)[:6000])
            print("GAS seal", bench.gas(out, "seal"), "adapter", bench.gas(out, "verify"), "felts", felts)
        with step("claim and award verifiers"):
            try:
                c = TMP / "claimkey"; c.mkdir(); run.compile_entry(c, Path(shutil.which("circom2")).parent.parent, grant=True); run.setup(c, power=12)
                add_verifier(P2, c, "claim")
                with award.prepare() as w: add_verifier(P2, w, "award")
            finally: build(P2, "claim/award")
        with step("growth"):
            subprocess.run([sys.executable, "-B", str(HERE / "growth.py"), str(ROOT / "src/vault.cairo"), str(P3 / "src")], check=True)
            build(P3, "growth")
        with step("probe build"):
            shutil.copyfile(HERE / "probe.cairo", P1 / "src/probe.cairo"); shutil.copyfile(HERE / "probe_test.cairo", P1 / "tests/probe_test.cairo")
            with (P1 / "src/lib.cairo").open("a") as f: f.write("pub mod probe;\n")
            with (P1 / "tests/lib.cairo").open("a") as f: f.write("mod probe_test;\n")
            poseidon_vectors(P1 / "tests/poseidon.txt")
            for n in (1, 2, 40, 53):
                d = relation(n); add_verifier(P1, d, f"n{n}"); run.write_calldata(d, P1 / "tests", f"n{n}", [])
                print("calldata", n, len((P1 / f"tests/proofn{n}.txt").read_text().splitlines()), flush=True)
            build(P1, "probe")
        for test, selector in (("poseidon_vectors", None), ("poseidon_alias", None), ("hash_once", "once"), ("hash_twenty", "twenty"), ("hash_absorb", "absorb"),
                               ("verify_n1", "verify_groth16_proof_bn254"), ("verify_n2", "verify_groth16_proof_bn254"), ("verify_n40", "verify_groth16_proof_bn254"), ("verify_n53", "verify_groth16_proof_bn254"),
                               ("routed_seal", "seal"), ("hopped_seal", "seal")):
            with step(test):
                if selector: report(P1, test, selector)
                else: bench.forge(P1, test)
        with step("hash builtins"):
            for t in ("hash_once", "hash_absorb"): bench.forge(P1, t, "--tracked-resource", "cairo-steps")

if not PARTS <= {"simulation", "encoding", "full"} or ("full" in PARTS and len(PARTS) > 1):
    sys.exit("choose simulation and/or encoding, or full alone")
print("parts", sorted(PARTS), flush=True)
if PARTS & {"simulation", "encoding"}: quick()
if "full" in PARTS: full()
print("\nFAILED PARTS:", FAILED or "none", flush=True)
sys.exit(bool(FAILED))
