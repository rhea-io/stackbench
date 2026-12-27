"""A cell on the kernel's stack, started as its launcher says and nothing else, on loopback:

    loopback.py STACKBENCH_LAUNCH APPLICATION [PEER]

or, with PEER, a cell on rdma, in the VM with software RDMA (stacks/rdma/tests/vm), whose client there, PEER, carries
the gate's connections over RDMA.

With one application thread and, where the application binds its threads to CPUs itself, with two: runs the program
with a runner's input, starts its process with its environment on its CPUs, waits for it to be ready, checks that
each worker is on its own CPU (with two, the process may run on both, so only the application can have bound them),
has the plugin's correctness gate served, stops it with its signal and checks that it exits 0 in time and that
nothing was written outside the case's directory, nor in it but by the launcher. Runs with evalsync's interpreter,
the plugins' clients beside it.
"""
from contextlib import closing
import json
import os
from pathlib import Path
import signal
import socket
import subprocess
import sys
import tempfile
import time

from evalsync.manager import ExperimentManager

import h2o_client
import knot_names
import masstree_client
import memcached_client

HOST = "127.0.0.1"
CONNECTIONS = 256
# Requests in flight on each of the connections that held() opens.
DEPTH = 1024
# The runner's budgets.
READY_SECONDS, STOP_SECONDS = 60, 10
# The VM's server side (its init), and a setting that needs more completion entries than its device has.
RDMA = dict(address="10.0.0.2", prefix=24, peers=["10.0.0.1"])
TOO_LARGE, TOO_LARGE_SAYS = dict(slots=64), "max_cqe is too small"
REQUEST_SECONDS = 30
# Longer than each of h2o's own limits on an idle connection (10 s, 5 s), and than knot-bench's (1 s).
IDLE_SECONDS = 11


def affinities(pid):
    """The CPU list of each thread of process <pid>, sorted, as the kernel prints them."""
    return sorted(next(line.split()[1] for line in (task / "status").read_text().splitlines()
                       if line.startswith("Cpus_allowed_list:")) for task in Path(f"/proc/{pid}/task").iterdir())


def threads(pid):
    """The names of the process's threads."""
    return sorted((task / "comm").read_text().strip() for task in Path(f"/proc/{pid}/task").iterdir())


def received(connection, size):
    data = bytearray()
    while len(data) < size:
        chunk = connection.recv(min(1 << 16, size - len(data)))
        assert chunk, f"closed by the server after {len(data)} of {size} bytes: {bytes(data[-200:])}"
        data += chunk
    return bytes(data)


def held(port, request, answer):
    """The input's connections, all open at once, each answered <request> right, DEPTH in flight: <answer> says
    whether some bytes are one right answer, and every answer is as long as the first. They stay open."""
    connections = [socket.create_connection((HOST, port), timeout=REQUEST_SECONDS) for _ in range(CONNECTIONS)]
    connections[0].sendall(request)
    first = connections[0].recv(1 << 16)
    assert answer(first), first
    for connection in connections:
        connection.sendall(request * DEPTH)
    for number, connection in enumerate(connections):
        data = received(connection, len(first) * DEPTH)
        wrong = [found for found in (data[i:i + len(first)] for i in range(0, len(data), len(first))) if not answer(found)]
        assert not wrong, f"connection {number}: {len(wrong)} of {DEPTH} answers wrong, the first {wrong[0]}"
    return connections


def idled(connections, request, answer):
    """Each of <connections>, on which nothing was asked for IDLE_SECONDS, is still open and answers <request> right."""
    time.sleep(IDLE_SECONDS)
    for connection in connections:
        connection.sendall(request)
    assert all(answer(connection.recv(1 << 16)) for connection in connections)


def masstree(directory, port, owners):
    gate = masstree_client.gate(HOST, port, owners, 8192, REQUEST_SECONDS)
    assert not gate["problems"], gate["problems"]
    return sum(phase["requests"] for phase in gate["phases"].values()), []


def memcached(directory, port, owners):
    gate = memcached_client.gate(HOST, port, owners, 2048, REQUEST_SECONDS)
    assert not gate["problems"], gate["problems"]
    expected = dict(num_threads=str(owners), maxconns=str(CONNECTIONS + 1024), maxbytes=str(1 << 30), tcp_nodelay="yes",
                    hashpower_init="20", lru_crawler="no", lru_maintainer_thread="no", slab_reassign="no")
    found = {name: gate["settings"][name] for name in expected}
    assert found == expected, found
    # the load's key set, with no eviction
    preload = memcached_client.preload(HOST, port, 1_000_000, 64, REQUEST_SECONDS, lambda i: b"key:%06d" % i)
    assert not preload["problems"], preload["problems"]
    value = b"VALUE key:000007 0 64\r\n" + b"x" * 64 + b"\r\nEND\r\n"
    connections = held(port, b"get key:000007\r\n", lambda found: found == value)
    with closing(memcached_client.Connection(HOST, port, REQUEST_SECONDS)) as connection:
        assert connection.stats()["evictions"] == "0"
    return sum(phase["requests"] for phase in gate["phases"].values()), connections


def h2o(directory, port, owners):
    small = directory / "docs/small"
    assert small.stat().st_size == 64, small.stat()
    # its own directory: the server's holds what the launcher wrote alone
    with tempfile.TemporaryDirectory() as out:
        status = h2o_client.main(["run", "--host", HOST, "--port", str(port), "--workload", str(directory), "--out", out,
                                  "--timeout", str(REQUEST_SECONDS)])
        summary = json.loads((Path(out) / "client.json").read_text())
    assert status == 0 and "/small" in summary["documents"], summary
    request = b"GET /small HTTP/1.1\r\nHost: h2o\r\n\r\n"

    def answer(found):
        head, _, body = found.partition(b"\r\n\r\n")
        return (head.startswith(b"HTTP/1.1 200 OK\r\n") and b"connection: close" not in head.lower()
                and body == small.read_bytes())

    connections = held(port, request, answer)
    idled(connections, request, answer)
    return summary["keepalive"]["requests"] + summary["churn"]["server_closed"], connections


def knot(directory, port, owners):
    names, _ = knot_names.check(HOST, port, sample=1000, seconds=REQUEST_SECONDS)
    key = knot_names.NAMES - 1
    name = knot_names.PATTERN.format(key=key)
    asked = knot_names.question(name)

    def answer(found):
        return knot_names.judge(name, asked, knot_names.address(key), found[2:]) is None

    # the load's connections and, before they close, as many that open again
    connections = [connection for _ in range(2) for connection in held(port, knot_names.query(asked), answer)]
    idled(connections, knot_names.query(asked), answer)
    return names, connections


# Each application: its port, the thread counts it serves with on the kernel's stack, its gate, which returns the
# requests it had answered right and the connections it leaves open for the stop, and what its log says by its exit.
APPS = dict(masstree=(2117, (1, 2), masstree, "pin-threads enabled"), memcached=(11211, (1,), memcached, ""),
            h2o=(8080, (1, 2), h2o, "is ready to serve requests with"),
            knot=(5353, (1,), knot, "backend=linux workers=1 ready"))


def relayed(peer, port):
    """The process that carries 127.0.0.1:<port + 1000> to the server's <port> over RDMA, ready."""
    relay = subprocess.Popen([peer, f"{RDMA['address']}:{port}", "relay", str(port + 1000), "0"], text=True,
                             stdout=subprocess.PIPE)
    assert relay.stdout.readline() == "relaying\n", f"the relay ended with {relay.wait()}"
    return relay


def launched(program, app, cpus, directory, rdma, **changes):
    """The process that the launcher <program> says to start for a runner's input, its files under <directory>."""
    directory.mkdir()
    given = dict(dir=str(directory), address=HOST, prefix=8, peers=["127.0.0.2"], port=APPS[app][0],
                 connections=CONNECTIONS, mtu=1500, cpus=cpus,
                 nic=dict(interface="lo", pci="0000:03:00.1", driver="mlx5_core"), app=dict(threads=len(cpus)),
                 stack={}) | (RDMA if rdma else {}) | changes
    with tempfile.TemporaryDirectory() as host:
        # Nix's build sandbox has no /sys, where Masstree's launcher reads the host's transparent huge pages
        thp = Path(host) / "sys/kernel/mm/transparent_hugepage"
        thp.mkdir(parents=True)
        for name in ("enabled", "defrag"):
            (thp / name).write_text("always [madvise] never\n")
        found = subprocess.run([program, *([] if Path("/sys/kernel").is_dir() else [host])], input=json.dumps(given),
                               text=True, capture_output=True, check=True)
    assert not found.stderr, found.stderr
    output = json.loads(found.stdout)
    print(json.dumps(given), found.stdout, sep="\n")
    # the VM has loaded its own modules, and only root can write the kernel's buffer limits ("files")
    expected = {"nic", "processes", "settings"} | ({"anon_huge_pages"} if app == "masstree" else set())
    others = {"modules"} if rdma else {"ring_losses", "files"}
    assert output["nic"] == "kernel" and set(output) - others == expected, output
    (process,) = output["processes"]
    assert process["ready"] == {"evalsync": True}, process
    return process, output.get("anon_huge_pages")


def refused(program, app, cpus):
    """A cell on rdma that its device can't hold: the process ends with status 1 before it is ready, and its log says
    why."""
    with tempfile.TemporaryDirectory() as scratch:
        process, _ = launched(program, app, cpus, Path(scratch) / "cell", True, stack=TOO_LARGE)
        experiment = f"stackbench-launch-{os.getpid()}-refused"
        manager = ExperimentManager(experiment, 1)
        try:
            found = subprocess.run(process["argv"], env=dict(os.environ, EVALSYNC_EXPERIMENT_ID=experiment,
                                                             EVALSYNC_CLIENT_ID="server", **process["env"]),
                                   text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, cwd=scratch,
                                   timeout=READY_SECONDS)
            assert found.returncode == 1 and TOO_LARGE_SAYS in found.stdout, found
            assert not manager.all_workers_entered_measurement(), f"ready, and then refused: {found.stdout}"
        finally:
            manager.cleanup()
            for channel in ("STATE", "COMMAND"):
                Path(f"/tmp/{experiment}-{channel}").unlink(missing_ok=True)
        print("refused with status 1:", next(line for line in found.stdout.splitlines() if TOO_LARGE_SAYS in line))


def serve(program, app, cpus, peer=None):
    port, _, gate, said = APPS[app]
    with tempfile.TemporaryDirectory() as scratch:
        directory = Path(scratch) / "cell"
        process, huge_pages = launched(program, app, cpus, directory, bool(peer))
        written = {path: path.read_bytes() for path in directory.rglob("*") if path.is_file()}
        experiment = f"stackbench-launch-{os.getpid()}-{len(cpus)}"
        manager = ExperimentManager(experiment, 1)
        environment = dict(os.environ, EVALSYNC_EXPERIMENT_ID=experiment, EVALSYNC_CLIENT_ID="server", **process["env"])
        log = Path(scratch) / "log"
        with log.open("wb") as sink:
            server = subprocess.Popen(process["argv"], env=environment, stdout=sink, stderr=sink, cwd=scratch,
                                      preexec_fn=lambda: os.sched_setaffinity(0, process["cpus"]))
        open_connections, relay = [], None
        try:
            manager.wait_for_all_measuring(timeout=READY_SECONDS)
            assert manager.all_workers_entered_measurement(), f"not ready in {READY_SECONDS} s: {log.read_text()}"
            bound = affinities(server.pid)
            # one CPU: the process's own affinity binds every thread; more: each worker alone on its own
            assert set(bound) == {str(cpus[0])} if len(cpus) == 1 else all(bound.count(str(c)) == 1 for c in cpus), \
                f"threads on CPUs {bound}, not one worker on each of {cpus}"
            relay = relayed(peer, port) if peer else None
            requests, open_connections = gate(directory, port + 1000 if peer else port, len(cpus))
            print(f"{app}'s threads: {threads(server.pid)}")
            background = {name for name in threads(server.pid) if name.startswith("mc-")} - {"mc-worker", "mc-log"}
            assert not background, f"memcached runs background threads: {background}"
            if huge_pages:
                print("in huge pages, kB:", int(subprocess.check_output([*huge_pages, str(server.pid)])))
            server.send_signal(signal.Signals[process["stop"]])
            status = server.wait(STOP_SECONDS)
            assert status == 0, f"exit status {status} on {process['stop']}: {log.read_text()}"
        finally:
            if server.poll() is None:
                server.kill()
                server.wait()
            for connection in open_connections:
                connection.close()
            if relay:
                relay.kill()
                relay.wait()
            manager.cleanup()
            # the manager's own sockets, which it leaves behind
            for channel in ("STATE", "COMMAND"):
                Path(f"/tmp/{experiment}-{channel}").unlink(missing_ok=True)
        assert said in log.read_text(errors="replace"), log.read_text(errors="replace")
        left = {path: path.read_bytes() for path in directory.rglob("*") if path.is_file()}
        assert left == written, f"{sorted(map(str, left))}, not {sorted(map(str, written))} as the launcher wrote them"
        assert {path.name for path in Path(scratch).iterdir()} == {"cell", "log"}, list(Path(scratch).iterdir())
        print(f"{process['name']} on CPUs {process['cpus']}, its threads on {bound}: {requests} requests of the gate "
              f"answered right, exit status 0 on {process['stop']} with {len(open_connections)} connections open")


def main(program, app, peer=None):
    cpus = sorted(os.sched_getaffinity(0))
    if peer:
        refused(program, app, cpus[:1])
    for threads in (1,) if peer else APPS[app][1]:
        serve(program, app, cpus[:threads], peer)


if __name__ == "__main__":
    main(*sys.argv[1:])
