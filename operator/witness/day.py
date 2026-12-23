"""Time three operators on one settlement day over a slow network.

Three processes on one Linux host, each in its own network namespace. The
kernel delays and limits what they send. Every value is then compared with
ordinary circom. Inputs are synthetic.

    day.py prepare WORK CAPACITY [--members ...]   as any user
    day.py measure WORK                            as root

CAPACITY is the directory that holds `day.circom` and `bench.py`. `plan`,
`operator`, `compare`, `circom`, `circom2` and `snarkjs` must be on the path.
Each result is one line of JSON.
"""

import argparse
import json
import os
from pathlib import Path
import re
import socket
import subprocess
import sys
import time

ROUND_TRIP_MS = 20
MBIT = 100
ADDRESS = "10.77.0.{}"
LIMIT = 3600


def emit(name, **values):
    print(json.dumps(dict(result=name, **values)), flush=True)


def sh(command, **options):
    return subprocess.run(command.split(), check=True, capture_output=True, text=True, **options).stdout


def prepare(work, capacity, point):
    sys.dont_write_bytecode = True
    sys.path.insert(0, str(capacity))
    import bench
    point = dict(bench.DEFAULTS, **point)
    work.mkdir(parents=True)
    main = bench.main_template(point)
    bench.sources(work, main)
    (work / "input.json").write_text(json.dumps(bench.day_inputs(work, point)[0]))
    identities(work)

    def stage(name, *command):
        held = {}
        with bench.pressure(held):
            seconds, rss, _, text = bench.run(work, *command)
        rows = [json.loads(row) for row in text.splitlines() if row.startswith("{")]
        emit(name, main=main, seconds=seconds, peak_mib=rss, **held, **(rows[-1] if rows else {}))
    stage("plan", "plan", "main.circom", "day.plan")
    emit("plan file", mib=round((work / "day.plan").stat().st_size / 2**20, 1))
    stage("share", "operator", "share", "day.plan", "input.json", "share")
    stage("circom", bench.compiler(), "main.circom", "--wasm", "--O2")
    stage("ordinary witness", "node", "--max-old-space-size=32000", bench.modules() / "snarkjs/build/cli.cjs",
          "wtns", "calculate", "main_js/main.wasm", "input.json", "day.wtns")


def identities(work):
    """One throwaway TLS identity for each operator, valid for two days."""
    for i in range(3):
        (work / "tls.cnf").write_text("[req]\ndistinguished_name=dn\nx509_extensions=ext\nprompt=no\n"
                                      f"[dn]\nCN=operator{i}\n[ext]\nsubjectAltName=IP:{ADDRESS.format(i + 1)}\n")
        sh(f"openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 2 -config tls.cnf "
           f"-keyout key{i}.pem -outform DER -out cert{i}.der", cwd=work)
        sh(f"openssl pkcs8 -topk8 -nocrypt -in key{i}.pem -outform DER -out key{i}.der", cwd=work)
        (work / f"key{i}.pem").unlink()
        text = (f'[network]\nmy_id = {i}\nbind_addr = "{ADDRESS.format(i + 1)}:7000"\n'
                f'key_path = "key{i}.der"\ntimeout = "10m"\n')
        for j in range(3):
            text += (f'[[network.parties]]\nid = {j}\ndns_name = "{ADDRESS.format(j + 1)}:7000"\n'
                     f'cert_path = "cert{j}.der"\n')
        (work / f"party{i}.toml").write_text(text)


def build_network():
    """Three namespaces on one switch, which has a namespace of its own so that
    the host's firewall does not see the traffic."""
    remove_network()
    sh("ip netns add switch")
    sh("ip -n switch link add bridge type bridge")
    sh("ip -n switch link set bridge up")
    for i in range(3):
        sh(f"ip netns add operator{i}")
        sh(f"ip link add wan netns operator{i} type veth peer name port{i} netns switch")
        sh(f"ip -n operator{i} addr add {ADDRESS.format(i + 1)}/24 dev wan")
        sh(f"ip -n operator{i} link set lo up")
        sh(f"ip -n operator{i} link set wan up")
        sh(f"ip -n switch link set port{i} master bridge up")


def remove_network():
    names = [row.split()[0] for row in sh("ip netns list").splitlines()]
    for name in names:
        if name in ("switch", "operator0", "operator1", "operator2"):
            sh(f"ip netns delete {name}")


def slow_down():
    """An operator's own side delays and limits what it sends, and the switch
    limits what it receives. The queues are long, as a full link's would be."""
    for i in range(3):
        rule = f"root netem limit 100000 rate {MBIT}mbit"
        sh(f"ip netns exec operator{i} tc qdisc add dev wan {rule} delay {ROUND_TRIP_MS / 2}ms")
        sh(f"ip netns exec switch tc qdisc add dev port{i} {rule}")


def probe():
    """What the network really does, before an operator uses it."""
    pings, speeds = [], []
    for a, b in ((0, 1), (1, 2), (2, 0)):
        text = sh(f"ip netns exec operator{a} ping -q -c 10 -i 0.2 {ADDRESS.format(b + 1)}")
        pings.append(float(re.search(r"= [\d.]+/([\d.]+)/", text)[1]))
        child = subprocess.Popen(["ip", "netns", "exec", f"operator{b}", sys.executable, __file__, "receive"],
                                 stdout=subprocess.PIPE, text=True)
        child.stdout.readline()
        sh(f"ip netns exec operator{a} {sys.executable} {__file__} send {ADDRESS.format(b + 1)}")
        speeds.append(round(float(child.communicate()[0])))
    # A virtual machine wakes up late, so the delay may be longer. It is reported.
    if not all(ROUND_TRIP_MS <= ping <= 2 * ROUND_TRIP_MS for ping in pings):
        raise RuntimeError(f"the round trips are {pings} ms and not {ROUND_TRIP_MS}")
    if not all(0.7 * MBIT <= speed <= 1.02 * MBIT for speed in speeds):
        raise RuntimeError(f"the links carry {speeds} Mbit/s and not {MBIT}")
    emit("network", ping_ms=pings, tcp_mbit=speeds)


def receive():
    """Mbit/s of one connection, without the first second."""
    with socket.create_server(("0.0.0.0", 7001)) as server:
        print("ready", flush=True)
        link, _ = server.accept()
        start = time.monotonic()
        first, total = None, 0
        while data := link.recv(1 << 20):
            now = time.monotonic()
            if first:
                total, last = total + len(data), now
            elif now > start + 1:
                first = now
        print(total * 8 / 1e6 / (last - first))


def send(address):
    with socket.create_connection((address, 7001)) as link:
        end = time.monotonic() + 4
        while time.monotonic() < end:
            link.sendall(bytes(1 << 16))


def counters():
    """Bytes each operator put on its link, and packets the network dropped."""
    sent, dropped = [], 0
    for i in range(3):
        row = json.loads(sh(f"ip -n operator{i} -s -j link show wan"))[0]
        sent.append(row["stats64"]["tx"]["bytes"])
        for space, device in ((f"operator{i}", "wan"), ("switch", f"port{i}")):
            text = sh(f"ip netns exec {space} tc -s qdisc show dev {device}")
            dropped += sum(map(int, re.findall(r"dropped (\d+)", text)))
    return sent, dropped


def operators(work):
    """Run all three and return what each reports. One that fails stops all."""
    children, found = [], {}
    for i in range(3):
        child = subprocess.Popen(
            ["ip", "netns", "exec", f"operator{i}", "operator", "witness", f"party{i}.toml", "day.plan", f"share{i}",
             f"witness{i}"], cwd=work, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        children.append(child)
    deadline, error = time.monotonic() + LIMIT, None
    while len(found) < 3:
        for i, child in enumerate(children):
            pid, status, usage = (0, 0, None) if i in found else os.wait4(child.pid, os.WNOHANG)
            if pid:
                child.returncode = os.waitstatus_to_exitcode(status)
                found[i] = dict(peak_mib=usage.ru_maxrss // 1024,
                                cpu_seconds=round(usage.ru_utime + usage.ru_stime, 1))
                if child.returncode and not error:
                    error = f"operator {i}: {child.stderr.read()[-600:]}"
        if (error or time.monotonic() > deadline) and len(found) < 3:
            error = error or "the operators took too long"
            for child in children:
                if child.returncode is None:
                    child.kill()
        time.sleep(0.05)
    if error:
        raise RuntimeError(error)
    return [dict(json.loads(child.stdout.read()), **found[i]) for i, child in enumerate(children)]


def same(work):
    """Every value against ordinary circom. Raises on any difference."""
    child = subprocess.run(["compare", "day.wtns", "witness0", "witness1", "witness2"], cwd=work,
                           capture_output=True, text=True)
    if child.returncode:
        raise RuntimeError(child.stderr.strip()[:200])
    return int(child.stdout)


def measure(work):
    build_network()
    try:
        slow_down()
        probe()
        before, _ = counters()
        found = operators(work)
        after, dropped = counters()
    finally:
        remove_network()
    emit("operators", each=found, link_bytes=[a - b for a, b in zip(after, before)], dropped_packets=dropped)
    emit("comparison", same_values=same(work))


if __name__ == "__main__":
    if sys.argv[1:] == ["receive"]:
        receive()
    elif sys.argv[1:2] == ["send"]:
        send(sys.argv[2])
    else:
        parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
        parser.add_argument("mode", choices=("prepare", "measure"))
        parser.add_argument("work", type=Path)
        parser.add_argument("capacity", type=Path, nargs="?")
        parser.add_argument("--shape", default="node")
        for name in ("members", "slots", "nodes", "prior", "deposits", "forced", "history", "refresh", "packed"):
            parser.add_argument("--" + name, type=int)
        options = {name: value for name, value in vars(parser.parse_args()).items() if value is not None}
        mode, directory = options.pop("mode"), options.pop("work").resolve()
        if mode == "prepare":
            prepare(directory, options.pop("capacity").resolve(), options)
        else:
            measure(directory)
