"""Measure one synthetic settlement day under a real three-party proof.

Everything here is disposable: synthetic accounts, a throwaway setup and three
processes on one host. The circuit is a cost model, not a protocol circuit.
"""

import argparse
from contextlib import contextmanager
import json
import os
from pathlib import Path
import platform
import re
import shutil
import signal
import socket
import statistics
import subprocess
from tempfile import TemporaryDirectory
import threading
from time import monotonic, sleep

HERE = Path(__file__).resolve().parent
MPC = ["--curve", "BN254", "--protocol", "REP3"]
SHAPES = {"node": 0, "contributor": 1}
CIPHERS = {"daily": 0, "cached": 1, "split": 9}
LIMIT = 6 * 3600
DEFAULTS = dict(members=3, slots=8, nodes=2, prior=2, deposits=8, forced=19, history=32,
                cipher="cached", refresh=4, shape="node", packed=0)


def cpus():
    return len(os.sched_getaffinity(0)) if hasattr(os, "sched_getaffinity") else os.cpu_count()


def modules():
    return Path(shutil.which("circom2")).parent.parent


def compiler():
    # The npm build of the same version is 32-bit and stops at 4 GiB.
    return shutil.which("circom") or shutil.which("circom2")


def main_template(point):
    code = CIPHERS[point["cipher"]]
    lanes = point["members"] if code == 0 else point["refresh"]
    return "Day({members},{slots},{nodes},{prior},{deposits},{forced},{history},{code},{lanes},{own},{packed})".format(
        **point, code=code, lanes=lanes, own=SHAPES[point["shape"]])


def run(work, *argv, stdin=None, output=None, reject=False):
    """Run one child. Returns (seconds, peak MiB, CPU seconds, text)."""
    start = monotonic()
    with open(output or work / "log", "wb") as log:
        child = subprocess.Popen(list(map(str, argv)), cwd=work, stdin=subprocess.PIPE,
                                 stdout=log, stderr=subprocess.STDOUT if output is None else None)
        if stdin:
            child.stdin.write(stdin)
        child.stdin.close()
        _, status, usage = os.wait4(child.pid, 0)
        child.returncode = os.waitstatus_to_exitcode(status)
    text = "" if output else (work / "log").read_text(errors="replace")
    if (child.returncode == 0) == reject:
        raise RuntimeError(f"{argv[0]} {argv[1]} exited {child.returncode}: {text[-600:]}")
    return (round(monotonic() - start, 2), peak(usage), round(usage.ru_utime + usage.ru_stime, 1), text)


@contextmanager
def pressure(into, key="host_peak_mib"):
    """Record the most memory and swap the whole host held above its start."""
    def held():
        rows = dict(re.findall(r"(\w+):\s+(\d+)", Path("/proc/meminfo").read_text()))
        return (int(rows["MemTotal"]) - int(rows["MemAvailable"]) + int(rows["SwapTotal"]) - int(rows["SwapFree"])) / 1024
    if platform.system() != "Linux":
        yield
        return
    base, top, done = held(), [0.0], threading.Event()

    def watch():
        while not done.wait(0.5):
            top[0] = max(top[0], held() - base)
    thread = threading.Thread(target=watch, daemon=True)
    thread.start()
    try:
        yield
    finally:
        done.set()
        thread.join()
        into[key] = round(top[0])


def peak(usage):
    unit = 1 if platform.system() == "Darwin" else 1024
    return round(usage.ru_maxrss * unit / 2**20)


def sources(work, main):
    for source in (modules() / "circomlib/circuits").glob("*.circom"):
        shutil.copyfile(source, work / source.name)
    for name in ("day", "faults"):
        shutil.copyfile(HERE / f"{name}.circom", work / f"{name}.circom")
    name = "day" if main.startswith("Day(") else "faults"
    (work / "main.circom").write_text(
        f'pragma circom 2.2.0;\ninclude "{name}.circom";\ncomponent main = {main};\n')


def compile_main(work, main, level=2):
    sources(work, main)
    seconds, rss, _, text = run(work, compiler(), "main.circom", "--r1cs", f"--O{level}")
    count = {k: int(v) for k, v in re.findall(r"(non-linear|linear) constraints: (\d+)", text)}
    # Every private input, one-element arrays included.
    inputs = sum(map(int, re.findall(r"(?:public|private) inputs: (\d+)", text)))
    return dict(constraints=count["non-linear"] + count["linear"], inputs=inputs, compile_seconds=seconds,
                compile_rss_mib=rss)


def check_inputs(given, declared):
    """Fail in seconds, before setup, when the circuit would miss an input.

    Returns the inputs with one-element arrays as plain values: the prover looks
    a single value up by its bare name, without an index.
    """
    def size(value):
        return sum(map(size, value)) if isinstance(value, list) else 1

    def bare(value):
        while isinstance(value, list) and size(value) == 1:
            value = value[0]
        return value
    body = re.search(r"^template Day\(.*?^}", (HERE / "day.circom").read_text(), re.M | re.S)[0]
    names = set(re.findall(r"^    signal input (\w+)", body, re.M))
    if names != set(given):
        raise RuntimeError(f"inputs missing {sorted(names - set(given))}, unknown {sorted(set(given) - names)}")
    total = sum(map(size, given.values()))
    if total != declared:
        raise RuntimeError(f"the circuit takes {declared} input values and {total} were given")
    return {name: bare(value) for name, value in given.items()}


SMALL = {"a": "3"}
GRID = {"a": [["1", "2"], ["3", "4"], ["5", "6"]]}
# Circuits the pinned prover handles, and the smallest ones it does not.
FORMS = [("Gap(1)", SMALL, True), ("Gap(2)", SMALL, False),
         ("GapAtEnd(1)", SMALL, True), ("GapAtEnd(2)", SMALL, False),
         ("Unlike(2)", GRID, True), ("Unlike(1)", GRID, False),
         ("UnlikeSingle(1)", SMALL, True), ("UnlikeSingle(2)", SMALL, False)]
SMALL_DAYS = [dict(members=3, slots=1, prior=1, deposits=1, refresh=1),
              dict(members=4, slots=2, nodes=8, deposits=2, forced=4, refresh=2, shape="contributor", packed=1)]


def day_inputs(work, point):
    run(work, "node", HERE / "input.cjs", modules(), *(point[k] for k in (
        "members", "slots", "nodes", "prior", "deposits", "forced", "history")), CIPHERS[point["cipher"]],
        point["refresh"], SHAPES[point["shape"]], point["packed"], 401, output=work / "all.json")
    data = json.loads((work / "all.json").read_text())
    (work / "all.json").unlink()
    return data["input"], data["words"]


def same_values(work, main, given, delays=()):
    """Compare the prover with ordinary circom on every value of the witness.

    Returns what `check.rs` found, or how it stopped. The first value that
    differs is given by its name in the circuit.
    """
    run(work, compiler(), "main.circom", "--wasm", "--sym", "--O2")
    (work / "input.json").write_text(json.dumps(given))
    run(work, "snarkjs", "wtns", "calculate", "main_js/main.wasm", "input.json", "w.wtns")
    run(work, "snarkjs", "wtns", "export", "json", "w.wtns", "w.json")
    child = subprocess.run(["check", "main.circom", "2", "input.json", "w.json", *map(str, delays)], cwd=work,
                           capture_output=True, text=True)
    rows = [line for line in child.stdout.splitlines() if line.startswith("{")]
    found = json.loads(rows[-1]) if rows else dict(stopped=child.stderr.strip()[-300:])
    for key in [k for k in found if k.endswith("first_wrong")]:
        names = (line.split(",", 3) for line in (work / "main.sym").read_text().splitlines())
        found[key] = next((name for _, at, _, name in names if int(at) == found[key]), found[key])
    return dict(main=main, same=child.returncode == 0, **found)


def check_prover(emit):
    """Everything a long run relies on, in about a minute.

    The pinned prover must compute both small days as ordinary circom does, must
    still fail on the known faults, and must make one proof that verifies.
    """
    good = True
    for main, given, sound in FORMS + [(main_template(p), p, True) for p in (dict(DEFAULTS, **d) for d in SMALL_DAYS)]:
        with TemporaryDirectory(prefix="capacity-") as directory:
            work = Path(directory)
            sources(work, main)
            if "members" in given:
                given = day_inputs(work, given)[0]
            found = dict(same_values(work, main, given), expected_same=sound)
            good &= found["same"] == sound
            emit(main, found)
    with TemporaryDirectory(prefix="capacity-") as directory:
        work, main = Path(directory), "Unlike(2)"
        made = compile_main(work, main)
        (work / "input.json").write_text(json.dumps(GRID))
        certificates(work)
        run(work, "joint", "compile", "main.circom", 2, "day.compiled")
        run(work, "co-circom", "split-input", "--input", "input.json", "--out-dir", ".", "--circuit", "main.circom", *MPC)
        witness(work, 2, engine="library")
        setup(work, made["constraints"], 1)
        prove(work, engine="library")
        squares = [(2 * k + 1) ** 4 for k in range(3)]
        emit("proof", dict(main=main, **verify(work, [str(squares[2] + 10 * squares[1] + 100 * squares[0])])))
    return good


def count(main):
    with TemporaryDirectory(prefix="capacity-") as directory:
        return dict(main=main, **compile_main(Path(directory), main))


class Relay:
    """Count frames between parties and optionally delay them, one hop each way."""

    def __init__(self, delay=0.0):
        self.delay = delay
        self.bytes = [0, 0, 0]
        self.frames = [0, 0, 0]
        self.lock = threading.Lock()
        self.open = []

    def route(self, source, target, port):
        listener = socket.create_server(("127.0.0.1", 0), backlog=16)
        self.open.append(listener)
        threading.Thread(target=self.accept, args=(listener, source, target, port), daemon=True).start()
        return listener.getsockname()[1]

    def accept(self, listener, source, target, port):
        while True:
            try:
                near, _ = listener.accept()
            except OSError:
                return
            while True:
                try:
                    far = socket.create_connection(("127.0.0.1", port))
                    break
                except OSError:
                    sleep(0.05)
            for sock in (near, far):
                sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            for a, b, sender, skip in ((near, far, source, 16), (far, near, target, 0)):
                threading.Thread(target=self.pump, args=(a, b, sender, skip), daemon=True).start()

    def pump(self, a, b, sender, skip):
        from queue import SimpleQueue
        queue = SimpleQueue()
        if self.delay:
            threading.Thread(target=self.drain, args=(queue, b), daemon=True).start()
        header, remaining, total, frames = b"", 0, 0, 0
        try:
            while data := a.recv(1 << 20):
                if self.delay:
                    queue.put((monotonic() + self.delay, data))
                else:
                    b.sendall(data)
                total += len(data)
                # Frames are an eight-byte length and a payload, after a hello.
                at = min(skip, len(data))
                skip -= at
                while at < len(data):
                    if remaining:
                        step = min(remaining, len(data) - at)
                        remaining -= step
                    else:
                        step = min(8 - len(header), len(data) - at)
                        header += data[at:at+step]
                        if len(header) == 8:
                            remaining, header = int.from_bytes(header), b""
                            frames += 1
                    at += step
        except OSError:
            pass
        with self.lock:
            self.bytes[sender] += total
            self.frames[sender] += frames
        if self.delay:
            queue.put(None)
        else:
            self.finish(b)

    def drain(self, queue, b):
        while item := queue.get():
            due, data = item
            if (wait := due - monotonic()) > 0:
                sleep(wait)
            try:
                b.sendall(data)
            except OSError:
                return
        self.finish(b)

    @staticmethod
    def finish(sock):
        try:
            sock.shutdown(socket.SHUT_WR)
        except OSError:
            pass

    def close(self):
        for listener in self.open:
            listener.close()


def certificates(work):
    """One throwaway TLS identity per party, valid for this host for two days."""
    (work / "tls.cnf").write_text("[req]\ndistinguished_name=dn\nx509_extensions=ext\nprompt=no\n"
                                  "[dn]\nCN=localhost\n[ext]\nsubjectAltName=IP:127.0.0.1\n")
    for i in range(3):
        run(work, "openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes",
            "-days", "2", "-config", "tls.cnf", "-keyout", f"key{i}.pem", "-outform", "DER", "-out", f"cert{i}.der")
        run(work, "openssl", "pkcs8", "-topk8", "-nocrypt", "-in", f"key{i}.pem", "-outform", "DER",
            "-out", f"key{i}.der")
        (work / f"key{i}.pem").unlink()


def network(work, relay, encrypted=False):
    held = [socket.create_server(("127.0.0.1", 0)) for _ in range(3)]
    ports = [sock.getsockname()[1] for sock in held]
    for sock in held:
        sock.close()
    for i in range(3):
        text = f'[network]\nmy_id={i}\nbind_addr="127.0.0.1:{ports[i]}"\ntimeout="6h"\nmax_frame_length=2147483648\n'
        if encrypted:
            text += f'key_path="key{i}.der"\n'
        for j in range(3):
            # The lower party dials. Its view of the other goes through the relay.
            port = relay.route(i, j, ports[j]) if relay and i < j else ports[j]
            text += f'[[network.parties]]\nid={j}\ndns_name="127.0.0.1:{port}"\n'
            if encrypted:
                text += f'cert_path="cert{j}.der"\n'
        (work / f"party{i}.toml").write_text(text)


def three(work, stage, command, relay=None, env=None, encrypted=False):
    network(work, relay, encrypted)
    start = monotonic()
    logs = [work / f"{stage}{i}.log" for i in range(3)]
    jobs, seen = {}, {}
    try:
        for i in range(3):
            with open(logs[i], "wb") as log:
                child = subprocess.Popen(command(i), cwd=work,
                                         stdout=log, stderr=subprocess.STDOUT,
                                         env=dict(os.environ, RUST_LOG="info", NO_COLOR="1", **(env or {})))
            jobs[child.pid] = (i, child)
        while jobs:
            pid, status, usage = os.wait4(-1, os.WNOHANG)
            if not pid:
                if monotonic() - start > LIMIT:
                    raise TimeoutError(stage)
                sleep(0.02)
                continue
            i, child = jobs.pop(pid)
            child.returncode = os.waitstatus_to_exitcode(status)
            if child.returncode:
                reason = "killed, most likely out of memory" if child.returncode == -signal.SIGKILL else \
                    f"exit {child.returncode}"
                raise RuntimeError(f"{stage} party {i} {reason}: {logs[i].read_text(errors='replace')[-600:]}")
            seen[i] = (peak(usage), usage.ru_utime + usage.ru_stime)
    finally:
        for _, child in jobs.values():
            child.kill()
            child.wait()
    result = dict(seconds=round(monotonic() - start, 2), peak_rss_mib=max(v[0] for v in seen.values()),
                  cpu_seconds_per_party=round(statistics.mean(v[1] for v in seen.values()), 1))
    # The tool's own timer leaves out process start, circuit parsing and key loading.
    took = [re.search(r"Generate (?:witness|proof) took ([\d.]+) ms", re.sub(r"\x1b\[[\d;]*m", "", log.read_text()))
            for log in logs]
    if all(took):
        result["joint_seconds"] = round(max(float(m[1]) for m in took) / 1000, 2)
    if relay:
        sleep(0.3)
        relay.close()
        result.update(sent_bytes_per_party=relay.bytes, frames_per_party=relay.frames)
    return result


def together(work, relay, *argv):
    """Three operators as threads of one process, sharing circuit and key."""
    network(work, relay, encrypted=True)
    result = {}
    with pressure(result):
        seconds, rss, cpu, text = run(work, "joint", *argv, *(f"party{i}.toml" for i in range(3)))
    told = json.loads(text.splitlines()[-1])
    if relay:
        relay.close()
    return dict(result, seconds=seconds, peak_rss_mib_all_parties=rss, cpu_seconds_all_parties=cpu,
                load_seconds=round(told["load_seconds"], 2),
                joint_seconds=round(max(v["seconds"] for v in told["operators"]), 2),
                sent_bytes_per_party=[v["sent_bytes"] for v in told["operators"]],
                messages_per_party=[v["messages"] for v in told["operators"]])


def released(i, *argv):
    return ["co-circom", *map(str, argv), "--config", f"party{i}.toml", *MPC]


def ordinary_witness(work):
    """Stand-in for the joint witness, to time the proof alone.

    One process computes the witness in the clear with ordinary circom and then
    splits it into the same shares. No operator may do this in a real run.
    """
    result = dict(source="ordinary circom in the clear, then split into shares")
    result["compile_seconds"] = run(work, compiler(), "main.circom", "--wasm", "--O2")[0]
    result["seconds"], result["rss_mib"], _, _ = run(
        work, "node", "--max-old-space-size=32000", modules() / "snarkjs/build/cli.cjs", "wtns", "calculate",
        "main_js/main.wasm", "input.json", "w.wtns")
    result["split_seconds"] = run(work, "co-circom", "split-witness", "--witness", "w.wtns", "--r1cs", "main.r1cs",
                                  "--out-dir", ".", *MPC)[0]
    for i in range(3):
        (work / f"w.wtns.{i}.shared").rename(work / f"w{i}")
    return result


def witness(work, level, relay=None, env=None, engine="command"):
    if engine == "library":
        return together(work, relay, "witness", "day.compiled", "input.json", "w")
    return three(work, "witness", lambda i: released(
        i, "generate-witness", "--input", f"input.json.{i}.shared", "--out", f"w{i}", "--circuit", "main.circom",
        f"-O{level}"), relay, env)


def prove(work, relay=None, engine="command"):
    if engine == "library":
        return together(work, relay, "prove", "day.zkey", "w", "proof", "public")
    return three(work, "proof", lambda i: released(
        i, "generate-proof", "groth16", "--witness", f"w{i}", "--out", f"proof{i}.json", "--zkey", "day.zkey",
        "--public-input", f"public{i}.json"), relay)


def prove_apart(work):
    """One process per operator, each with its own key, for the memory of one."""
    return three(work, "proof", lambda i: ["joint", "prove", "day.zkey", "w", "proof", "public", f"party{i}.toml"],
                 encrypted=True)


def setup(work, constraints, public):
    power = (constraints + public).bit_length()
    node = shutil.which("node")
    options = [node, "--max-old-space-size=32000"]
    cli = modules() / "snarkjs/build/cli.cjs"
    start = monotonic()
    run(work, *options, HERE.parents[1] / "circuits/setup.cjs", modules(), power, cpus(), "phase1.ptau")
    phase1 = round(monotonic() - start, 1)
    _, rss, _, _ = run(work, *options, cli, "groth16", "setup", "main.r1cs", "phase1.ptau", "pre.zkey")
    (work / "phase1.ptau").unlink()
    run(work, *options, cli, "zkey", "contribute", "pre.zkey", "day.zkey", stdin=os.urandom(32).hex().encode() + b"\n")
    (work / "pre.zkey").unlink()
    run(work, *options, cli, "zkey", "export", "verificationkey", "day.zkey", "vk.json")
    return dict(domain_power=power, phase1_seconds=phase1, setup_seconds=round(monotonic() - start, 1),
                setup_rss_mib=rss, zkey_bytes=(work / "day.zkey").stat().st_size)


def verify(work, expected):
    """Check the statement, all three proofs, and that altered outputs fail."""
    for i in range(3):
        if json.loads((work / f"public{i}.json").read_text()) != expected:
            raise RuntimeError("public words differ from the independent statement")
        seconds, _, _, text = run(work, "snarkjs", "groth16", "verify", "vk.json", f"public{i}.json", f"proof{i}.json")
        if "OK!" not in text:
            raise RuntimeError("valid proof was rejected")
    altered = sorted({0, 2 % len(expected), 8 % len(expected), len(expected) - 1})
    for index in altered:
        words = expected[:]
        words[index] = str(int(words[index]) ^ 1)
        (work / "altered.json").write_text(json.dumps(words))
        text = run(work, "snarkjs", "groth16", "verify", "vk.json", "altered.json", "proof0.json", reject=True)[3]
        if "OK!" in text:
            raise RuntimeError("altered output was accepted")
    return dict(verify_seconds=seconds, altered_outputs_rejected=len(altered))


def measure(point, *, repeats=1, traffic=True, rtt_ms=(), slow_ranges=False, witness_only=False,
            level=2, engine="command", split=False, emit=lambda r: None):
    point = dict(DEFAULTS, **point)
    record = dict(point=point, repeats=repeats, simplification=level, engine=engine,
                  network="loopback, one host", status="started")
    try:
        with TemporaryDirectory(prefix="capacity-") as directory:
            work = Path(directory)
            main = main_template(point)
            with pressure(record, "compile_host_peak_mib"):
                record.update(main=main, **compile_main(work, main, level))
            emit(record)
            given, expected = day_inputs(work, point)
            (work / "input.json").write_text(json.dumps(check_inputs(given, record["inputs"])))
            if engine == "library":
                certificates(work)
            if engine == "library" and not split:
                record["prover_compile"] = {}
                with pressure(record["prover_compile"]):
                    seconds, rss, _, _ = run(work, "joint", "compile", "main.circom", level, "day.compiled")
                record["prover_compile"].update(seconds=seconds, rss_mib=rss,
                                                bytes=(work / "day.compiled").stat().st_size)
                emit(record)
            record.update(share_seconds=0, runs=[])
            if not split:
                record["share_seconds"] = run(work, "co-circom", "split-input", "--input", "input.json", "--out-dir",
                                              ".", "--circuit", "main.circom", *MPC)[0]
            for _ in range(repeats):
                trial = dict(witness=ordinary_witness(work) if split else witness(work, level, engine=engine))
                record["runs"].append(trial)
                emit(record)
                if not witness_only:
                    # The key comes after the first witness, so a fault in the
                    # inputs or in the prover shows before the slowest step.
                    if "setup" not in record:
                        held = {}
                        with pressure(held):
                            made = setup(work, record["constraints"], len(expected))
                        record["setup"] = dict(made, **held)
                        emit(record)
                    trial["proof"] = prove(work, engine=engine)
                    record.update(verify(work, expected), proof_bytes=(work / "proof0.json").stat().st_size,
                                  public_bytes=(work / "public0.json").stat().st_size, public_inputs=len(expected))
                    if split:
                        emit(record)
                        trial["proof_apart"] = prove_apart(work)
                        verify(work, expected)
                        continue
                    trial["daily_seconds"] = round(record["share_seconds"] + trial["witness"]["seconds"]
                                                   + trial["proof"]["seconds"] + record["verify_seconds"], 1)
                emit(record)
            if slow_ranges and engine == "command":
                record["witness_without_num2bits_path"] = witness(
                    work, level, env={"CIRCOM_MPC_ACCELERATOR_NUM2BITS": "0"})
            if traffic and engine == "command":
                record["counted"] = dict(witness=witness(work, level, Relay()))
                if not witness_only:
                    record["counted"]["proof"] = prove(work, Relay())
                emit(record)
            for rtt in rtt_ms:
                delayed = dict(rtt_ms=rtt, witness=witness(work, level, Relay(rtt / 2000), engine=engine))
                record.setdefault("delayed", []).append(delayed)
                emit(record)
                if not witness_only:
                    delayed["proof"] = prove(work, Relay(rtt / 2000), engine=engine)
                    verify(work, expected)
                emit(record)
            record["status"] = "complete"
    except (RuntimeError, TimeoutError, KeyError) as error:
        record.update(status="failed", error=str(error)[-900:])
    emit(record)
    return record


def environment():
    def first(path, pattern):
        try:
            return re.search(pattern, Path(path).read_text())[1].strip()
        except (OSError, TypeError):
            return None

    def cgroup(name):
        try:
            group = first("/proc/self/cgroup", r"0::(.*)")
            return next(v.read_text().strip() for v in (
                p / name for p in [Path("/sys/fs/cgroup" + group), *Path("/sys/fs/cgroup" + group).parents])
                if v.exists() and v.read_text().strip() not in ("max", "max 100000"))
        except (OSError, StopIteration, TypeError):
            return None
    return dict(cpu=first("/proc/cpuinfo", r"model name\s*:\s*(.*)"), logical_cpus=os.cpu_count(),
                usable_cpus=cpus(), cpu_quota=cgroup("cpu.max"),
                memory_limit_bytes=cgroup("memory.max"), memory_high_bytes=cgroup("memory.high"),
                host_memory_kib=first("/proc/meminfo", r"MemTotal:\s*(\d+)"),
                swap_kib=first("/proc/meminfo", r"SwapTotal:\s*(\d+)"),
                load_average=os.getloadavg(), kernel=platform.release(), python=platform.python_version(),
                node=subprocess.check_output(["node", "--version"], text=True).strip(),
                compiler=Path(compiler()).name,
                tools="co-circom 0.10.0, circom 2.2.3, circom2 0.2.23, snarkjs 0.7.6, circomlib 2.0.5")


def store(path, section, key, value):
    data = json.loads(path.read_text()) if path.exists() else {}
    data.setdefault(section, {})[key] = value
    scratch = path.with_suffix(".tmp")
    scratch.write_text(json.dumps(data, indent=1, sort_keys=True) + "\n")
    scratch.replace(path)
    print(section, key, json.dumps(value, sort_keys=True), flush=True)


def label(point):
    changed = {k: v for k, v in point.items() if DEFAULTS[k] != v or k in ("members", "cipher")}
    return " ".join(f"{k}={v}" for k, v in sorted(changed.items()))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=("check", "rounds", "point", "count", "sweep"))
    for name, value in DEFAULTS.items():
        parser.add_argument("--" + name, type=type(value), default=value,
                            choices={"cipher": CIPHERS, "shape": SHAPES}.get(name))
    parser.add_argument("--repeats", type=int, default=1)
    parser.add_argument("--rtt-ms", type=float, action="append", default=[])
    parser.add_argument("--slow-ranges", action="store_true")
    parser.add_argument("--no-traffic", action="store_true")
    parser.add_argument("--witness-only", action="store_true")
    parser.add_argument("--count-only", action="store_true", help="rounds: count messages without the operators")
    parser.add_argument("--level", type=int, choices=(1, 2), default=2, help="compiler simplification level")
    parser.add_argument("--engine", choices=("command", "library"), default="command",
                        help="the released prover, or joint.rs: one compile, one key, TLS")
    parser.add_argument("--split-witness", action="store_true",
                        help="time the proof alone: the witness is computed in the clear and split into shares")
    parser.add_argument("--jobs", type=int, default=2, help="parallel compiles while counting")
    parser.add_argument("--plan", help="sweep steps to run, comma separated", default="parts,counts,cached:3:3:2,daily:3:1:2,cached:8:1:2")
    parser.add_argument("--out", type=Path, default=Path("capacity-results.json"))
    args = parser.parse_args()
    args.out = args.out.resolve()
    args.out.parent.mkdir(parents=True, exist_ok=True)
    started = environment()
    store(args.out, "environment", str(int(os.times().elapsed)), started)
    point = {k: getattr(args, k) for k in DEFAULTS}
    failed = False
    if args.mode == "check":
        failed = not check_prover(lambda key, value: store(args.out, "check", key, value))
    elif args.mode == "rounds":
        with TemporaryDirectory(prefix="capacity-") as directory:
            work, main = Path(directory), main_template(point)
            sources(work, main)
            given = day_inputs(work, point)[0]
            if args.count_only:
                (work / "input.json").write_text(json.dumps(given))
                # The level changes only which values the witness keeps.
                text = run(work, "check", "main.circom", "1", "input.json", "-")[3]
                found = json.loads(text.splitlines()[-1])
            else:
                found = same_values(work, main, given, [rtt / 2 for rtt in args.rtt_ms])
        store(args.out, "rounds", label(point), found)
        failed = not found.get("same", True)
    elif args.mode == "count":
        store(args.out, "counts", label(point), count(main_template(point)))
    elif args.mode == "point":
        record = measure(point, repeats=args.repeats, traffic=not args.no_traffic, rtt_ms=args.rtt_ms,
                         slow_ranges=args.slow_ranges, witness_only=args.witness_only, level=args.level, engine=args.engine,
                         split=args.split_witness,
                         emit=lambda r: store(args.out, "timed", label(point), r))
        failed = record["status"] != "complete"
    else:
        from plan import execute
        failed = execute(args, store, label, count, measure, main_template)
    raise SystemExit(int(failed))


if __name__ == "__main__":
    main()
