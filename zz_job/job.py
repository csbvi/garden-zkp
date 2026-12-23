import contextlib, inspect, json, os, re, secrets, shutil, subprocess, sys, traceback
from pathlib import Path
from tempfile import TemporaryDirectory
from proof import run
from proof.benchmark import __main__ as bench
from recovery import award

ROOT = Path.cwd(); HERE = ROOT / "zz_job"; TMP = Path(os.environ["RUNNER_TEMP"])
FULL = {}

@contextlib.contextmanager
def step(name):
    print(f"\n##### {name}", flush=True)
    try: yield
    except Exception: print("STEP FAILED", name, traceback.format_exc()[-1800:], flush=True)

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
    subprocess.run([sys.executable, "-B", str(ROOT / "scripts/readiness.py"), *map(str, classes)])
    return p.returncode

def relation(n, key):
    d = TMP / f"n{n}"; d.mkdir()
    (d / "close.circom").write_text(f"pragma circom 2.2.0;\ntemplate T(n) {{ signal input p[n]; signal input w; signal s[n]; for (var i=0;i<n;i++) {{ s[i] <== p[i]*w; }} }}\ncomponent main {{public [p]}} = T({n});\n")
    run.execute(d, "circom2", "close.circom", "--r1cs", "--sym", "--O2", "--wasm")
    run.setup(d, power=8)
    bits = 128 if n == 53 else 253
    (d / "i.json").write_text(json.dumps(dict(p=[str(secrets.randbits(bits)) for _ in range(n)], w="5")))
    run.execute(d, "node", "close_js/generate_witness.js", "close_js/close.wasm", "i.json", "w.wtns")
    run.execute(d, "snarkjs", "groth16", "prove", "close.zkey", "w.wtns", "proof0.json", "public0.json")
    assert "OK!" in run.execute(d, "snarkjs", "groth16", "verify", "vk.json", "public0.json", "proof0.json")
    return d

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

def simulate(package):
    import sim
    from starknet_py.hash.sierra_class_hash import compute_sierra_class_hash
    from starknet_py.hash.casm_class_hash import compute_casm_class_hash
    from starknet_py.hash.address import compute_address
    from starknet_py.hash.selector import get_selector_from_name as sel
    from starknet_py import common
    print("casm hash signature", inspect.signature(compute_casm_class_hash))
    def load(name):
        path = FULL[name]; cls = json.loads(path.read_text())
        h = compute_sierra_class_hash(common.create_sierra_compiled_contract(json.dumps(cls)))
        casm = common.create_casm_class(path.with_name(path.name.replace(".contract_class", ".compiled_contract_class")).read_text())
        kw = {}
        for p in inspect.signature(compute_casm_class_hash).parameters.values():
            if "hash" in p.name:
                from starknet_py.hash.hash_method import HashMethod
                print([m.name for m in HashMethod]) if name == "TestAsset" else None
                kw[p.name] = next(m for m in HashMethod if "BLAKE" in m.name.upper())
        c = compute_casm_class_hash(casm, **kw)
        cls["abi"] = json.dumps(cls["abi"])
        print("HASH", name, hex(h), hex(c)); return cls, h, c
    load("TestAsset")
    s = sim.senders()
    print("candidate accounts", len(s))
    names = ["Groth16VerifierBN254", "EntryVerifier", "GardenVault", "Router", "CheckpointReader"]
    built = {n: load(n) for n in names if n in FULL}
    UDC = 0x41a78e741e5af2fec34b695679bc6891742439f7afb8484ecd7766661ad02bf
    def deploy(h, args, salt):
        return (UDC, sel("deployContract"), [h, salt, 0, len(args), *args]), compute_address(class_hash=h, constructor_calldata=args, salt=salt, deployer_address=0)
    def go(label, account, txs):
        n = sim.nonce(1, account)
        for i, t in enumerate(txs): t["nonce"] = hex(n + i)
        r = sim.simulate(1, txs)
        if "error" in r: print("SIM", label, "error", json.dumps(r["error"])[:900], flush=True); return False
        ok = True
        for t, x in zip(txs, r["result"]):
            f = x["fee_estimation"]; tr = x["transaction_trace"]; rev = (tr.get("execute_invocation") or {}).get("revert_reason")
            ok &= not rev
            print("SIM", label, t["type"], "calldata", len(t.get("calldata", [])), "l2", int(f["l2_gas_consumed"], 16), "l1data", int(f["l1_data_gas_consumed"], 16), "price", int(f["l2_gas_price"], 16), "fee STRK", int(f["overall_fee"], 16)/1e18, "revert", str(rev)[:500], flush=True)
        return ok
    tests = package / "tests"
    words = [int(x, 16) for x in (tests / "expected0.txt").read_text().split()]
    proof = [int(x, 16) for x in (tests / "proof0.txt").read_text().split()]
    dec = lambda a, n: sim.declare(a, 0, built[n][0], hex(built[n][2]))
    a = s[0]
    for n in built:
        with step("simulate declare " + n): go("declare " + n, a, [dec(a, n)])
    vh, eh, gh = (built[n][1] for n in ("Groth16VerifierBN254", "EntryVerifier", "GardenVault"))
    call, adapter = deploy(eh, [vh], 7)
    token = 0x36ba4d56fcc9a81594b4ad04d55002520664437ffd4a077cbf893f3c9a480e5
    tokenclass = 0x6a99ba396e06b5f17ff899f61c756373ff1d462b3d2a865097a356970b3943a
    vcall, vault = deploy(gh, [token, tokenclass, adapter, eh, 5, 0, 6, 0, 101, 102, 103, 104, 201, 202, 203, 1, 0, 2, 0, 3, 0], 9)
    bad = proof[:]; bad[60] += 1
    for a in s:
        with step("simulate verify"):
            if go("verify", a, [dec(a, "Groth16VerifierBN254"), dec(a, "EntryVerifier"), sim.invoke(a, 0, [call]),
                 sim.invoke(a, 0, [(adapter, sel("verify"), [53, *words, len(proof), *proof])])]):
                go("altered proof", a, [dec(a, "Groth16VerifierBN254"), dec(a, "EntryVerifier"), sim.invoke(a, 0, [call]),
                   sim.invoke(a, 0, [(adapter, sel("verify"), [53, *words, len(bad), *bad])])])
                go("vault deploy", a, [dec(a, "Groth16VerifierBN254"), dec(a, "EntryVerifier"), sim.invoke(a, 0, [call]), dec(a, "GardenVault"), sim.invoke(a, 0, [vcall]),
                   sim.invoke(a, 0, [(vault, sel("custody"), [])])])
                break

with TemporaryDirectory() as pub, TemporaryDirectory() as private:
    with step("root package"):
        r = TMP / "rootpkg"; r.mkdir()
        for n in ("src", "tests"): shutil.copytree(ROOT / n, r / n)
        for n in ("Scarb.toml", "Scarb.lock"): shutil.copyfile(ROOT / n, r / n)
        build(r, "root")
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
            d = relation(n, None); add_verifier(P1, d, f"n{n}"); run.write_calldata(d, P1 / "tests", f"n{n}", [])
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
    with step("simulation"): simulate(package)
