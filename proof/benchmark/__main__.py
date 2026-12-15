"""One synthetic close. Run with python3 -B -m proof.benchmark on Linux."""
from contextlib import contextmanager
from hashlib import sha256
import errno
import json
import os
from pathlib import Path
import platform
import resource
import shutil
import signal
import subprocess
from tempfile import TemporaryDirectory, TemporaryFile
from time import monotonic, sleep

from integration.records import require
from proof import run
from . import guard

HERE = Path(__file__).resolve().parent


@contextmanager
def stage(name, times):
    start = monotonic()
    yield
    times[name] = monotonic() - start
    print(f"{name} {times[name]:.4f} s", flush=True)


def barrier(path, job, deadline):
    # The test reads one felt immediately before and after seal. No logging or
    # compilation in this interval. Nonblocking open also handles a failed build.
    while job.poll() is None and monotonic() < deadline:
        try:
            fd = os.open(path, os.O_WRONLY | os.O_NONBLOCK)
        except OSError as exc:
            if exc.errno != errno.ENXIO:
                raise
            sleep(0.001)
        else:
            stamp = monotonic()
            try:
                os.write(fd, b"0x1\n")
            finally:
                os.close(fd)
            return stamp
    return None


def forge(package, test, *flags, timed=False):
    cmd = ["snforge", "test", test, "--detailed-resources", *flags]
    deadline = monotonic() + 420
    with TemporaryFile() as log, subprocess.Popen(
        cmd, cwd=package, stdout=log, stderr=subprocess.STDOUT, start_new_session=True,
        env=dict(os.environ, NO_COLOR="1"),
    ) as job:
        try:
            if timed:
                start = barrier(package / "begin.txt", job, deadline)
                end = barrier(package / "end.txt", job, deadline)
            job.wait(timeout=max(0, deadline - monotonic()))
        finally:
            if job.poll() is None:
                os.killpg(job.pid, signal.SIGKILL)
                job.wait()
        log.seek(0)
        output = log.read().decode()
    if job.returncode or "1 passed, 0 failed" not in output or f"::{test} " not in output:
        print(output[-3600:])
        raise RuntimeError(f"expected one passing {test}")
    for line in output.splitlines():
        if line.strip().startswith(("[PASS]", "steps:", "builtins:", "syscalls:", "sierra gas:")):
            print(line.strip(), flush=True)
    if timed:
        require(start is not None and end is not None and end > start)
        return output, end - start
    return output


def gas(output, selector):
    rows = [line.split("|") for line in output.splitlines() if "|" in line]
    row, = [row for row in rows if row[1].strip() == selector]
    require(int(row[6]) == 1 and row[2].strip() == row[3].strip())
    return int(row[2])


def prepare(inner, public):
    times = {}
    modules = Path(shutil.which("circom2")).parent.parent
    with stage("compile", times):
        circuit = run.compile_entry(inner, modules)
        require(circuit == "93fc9b2efcad72b1a1b50179af1415de71f9c110e933d8942b87a485ecd081dd")
    with stage("disposable_setup", times):
        vk = run.setup(inner)
    print(f"r1cs_sha256={circuit} vk_sha256={vk}")
    with stage("generate_verifier", times):
        shutil.copyfile(inner / "vk.json", public / "vk.json")
        package = run.generate_verifier(public)
        tests = package / "tests"
        shutil.copyfile(HERE / "native.cairo", package / "src/native.cairo")
        with (package / "src/lib.cairo").open("a") as lib:
            lib.write("pub mod native;\n")
        for name in ("direct.cairo", "controls.cairo"):
            shutil.copyfile(HERE / name, tests / name)
        shutil.copyfile(run.HERE / "verify.cairo", tests / "test_contract.cairo")
        with (tests / "lib.cairo").open("a") as lib:
            lib.write("mod direct;\nmod controls;\n")

    def prove(index):
        sample = run.rehearse(index=index, bind=run.EntryBinding)
        words, opening, order = run.sources(sample)
        require(len(words) == 53 and all(0 <= n < 2**128 for n in words))
        worker = inner / str(index)
        worker.mkdir()
        for name in ("close.circom", "bounds.circom", "poseidon.circom", "poseidon_constants.circom",
                     "close.zkey", "vk.json"):
            (worker / name).hardlink_to(inner / name)
        run.collaborate(worker, words, opening, order, test_ingestion=False)
        for name in ("proof0.json", "public0.json"):
            shutil.copyfile(worker / name, public / name)
        return words

    # Preserve exactly one measured input and a distinct substitution control.
    with stage("inner", times):
        first = prove(1)
    with stage("calldata", times):
        run.write_calldata(public, tests, 0, 0, [])
    raw = (public / "proof0.json").read_bytes()
    limb_bytes = b"".join(n.to_bytes(16, "big") for n in first)
    print(f"proof_json_bytes={len(raw)} proof_sha256={sha256(raw).hexdigest()} "
          f"statement_sha256={sha256(limb_bytes).hexdigest()}")
    with stage("alternate_control", times):
        # Keep the same key but use an independent signed order in a different slot.
        other = prove(4)
        require(all(first[i:i+2] != other[i:i+2] for i in (15, 24, 41)))
        run.write_calldata(public, tests, 1, 0, [])
    for i, words in enumerate((first, other)):
        (tests / f"expected{i}.txt").write_text("".join(f"{v:#x}\n" for v in words))
    felts = len((tests / "proof0.txt").read_text().splitlines())
    require(0 < felts <= 4096)
    print(f"garaga_felts={felts} seal_felts={felts+13} virtual_publish_felts={felts+55}")
    return package, times, felts


def benchmark(public, gate):
    with TemporaryDirectory() as private:
        package, times, felts = prepare(Path(private), public)
    # Private files are already gone before executing any Cairo or prover checks.
    for name in ("begin.txt", "end.txt"):
        os.mkfifo(package / name, 0o600)
    for trial in ("cold", "warm1", "warm2"):
        with stage(trial + "_harness", times):
            output, elapsed = forge(package, "single_direct_seal", "--gas-report", timed=True)
        seal = gas(output, "seal")
        total = times["inner"] + times["calldata"] + elapsed
        print(f"{trial} seal_s={elapsed:.4f} direct_s={total:.4f} seal_l2={seal} "
              f"adapter_l2={gas(output, 'verify')} "
              f"partial_l2={seal + (felts+13)*5120}", flush=True)
    # This test has one library dispatch, no deployment, and no rejected calls.
    library = forge(package, "single_library_call", "--tracked-resource", "cairo-steps")
    publish = forge(package, "single_virtual_publish", "--tracked-resource", "cairo-steps")
    publish_gas = gas(forge(package, "single_virtual_publish", "--gas-report"), "publish")
    print(f"publish_l2={publish_gas}")
    restrictions = []
    for label, trace in (("library", library), ("publish", publish)):
        blocked = guard.rejected(gate, guard.counters(trace))
        print(label, "unsupported builtins", json.dumps(blocked), flush=True)
        if set(blocked) != {"range_check96", "add_mod", "mul_mod"}:
            raise RuntimeError("missing builtin evidence or guard changed; re-evaluate upstream")
        restrictions.append(blocked)
    require(restrictions[0] == restrictions[1])
    parser = gas(forge(package, "single_mock_seal", "--gas-report"), "seal")
    # Outcome (12), marker span (2) and the nine v2 proof facts.
    print(f"simulated_seal_l2={parser} hypothetical_partial_l2={parser+75_000_000+23*5120}")
    for test in ("check_joint_close", "verified_entry_reaches_custody",
                 "virtual_rejections", "mock_fact_rejections"):
        forge(package, test)
    require((run.HERE / "Scarb.lock").read_bytes() == (package / "Scarb.lock").read_bytes())


def cancel(*_):
    raise SystemExit(130)


if __name__ == "__main__":
    signal.signal(signal.SIGTERM, cancel)
    os.umask(0o077)
    print(platform.machine(), "CPUs", os.cpu_count(), platform.python_version(), flush=True)
    with TemporaryDirectory() as prep, TemporaryDirectory() as out:
        gate = guard.build(Path(prep))
        guard.self_test(gate)
        benchmark(Path(out), gate)
        print("largest_child_peak_rss_KiB", resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss)
