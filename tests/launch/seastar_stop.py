"""An application on Seastar, started as its launcher says, ends on the launcher's one stop signal:

    unshare --user --map-current-user --keep-caps --net --mount \\
        sh -c 'mount -t tmpfs none /sys/bus/pci && exec "$@"' - \\
        python seastar_stop.py STACKBENCH_LAUNCH APPLICATION TAP_PORT

without a card, hugepages or root: TAP_PORT (tap_port.c, built) gives DPDK a TAP device in the namespace. EAL needs /sys
and the port /dev/net/tun, so this runs on a host, not in Nix's build sandbox. Runs with evalsync's interpreter; launch/
and the plugins' clients are on PYTHONPATH. DPDK_SOURCE is the DPDK tree, for the driver headers DPDK doesn't install:

    cc -shared -fPIC -O2 -Wall -Wextra -Werror -DALLOW_INTERNAL_API $(pkg-config --cflags --libs-only-L libdpdk) \\
        -idirafter DPDK_SOURCE/lib/ethdev -idirafter DPDK_SOURCE/lib/eal/include -o tap_port.so tap_port.c \\
        -Wl,--no-as-needed -lrte_ethdev -lrte_mbuf -lrte_mempool -lrte_eal

An application takes a signal in its own way. masstree's handler writes to a pipe its main thread reads, which sets the
flag a worker looks at; memcached's sets a flag its main thread looks at once a second, which then tells its workers;
h2o's and knot-bench's workers look at the handler's flag themselves. In each a worker waits for packets with a timeout,
and once the load is over nothing but that timeout wakes it. So the plugin's gate is served first (loopback.py), its
connections stay open, and after a pause without a packet the signal is sent, once. SPDK's target isn't here: it polls
without waiting.
"""
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import tempfile
import time

from evalsync.manager import ExperimentManager

import loopback

loopback.HOST = "10.0.0.1"
# One request in flight per connection. With loopback.py's 1,024, h2o's answers stop on this port until the client's
# 30 s run out, with either reactor backend.
loopback.DEPTH = 1
PAUSE_SECONDS = 2


def launched(program, app, directory, scratch):
    """The process the launcher says to start on a host with the hugepages it asks for, which nothing takes here."""
    host = scratch / "host/sys/kernel/mm"
    for size in (2048, 1048576):
        (host / f"hugepages/hugepages-{size}kB").mkdir(parents=True)
        (host / f"hugepages/hugepages-{size}kB/free_hugepages").write_text("65536\n")
    (host / "transparent_hugepage").mkdir()
    for name in ("enabled", "defrag"):
        (host / "transparent_hugepage" / name).write_text("always [madvise] never\n")
    given = dict(dir=str(directory), address=loopback.HOST, prefix=24, peers=["10.0.0.2"], port=loopback.APPS[app][0],
                 connections=loopback.CONNECTIONS, mtu=1500, cpus=sorted(os.sched_getaffinity(0))[:1],
                 nic=dict(interface="tap0", pci="0000:03:00.1", driver="mlx5_core"), app={}, stack={})
    found = subprocess.run([program, str(scratch / "host")], input=json.dumps(given), text=True, capture_output=True)
    assert found.returncode == 0, found.stderr
    (process,) = json.loads(found.stdout)["processes"]
    return process


def main(program, app, tap_port):
    port, _, gate, _ = loopback.APPS[app]
    with tempfile.TemporaryDirectory() as made:
        scratch = Path(made)
        directory, log = scratch / "cell", scratch / "log"
        directory.mkdir()
        process = launched(program, app, directory, scratch)
        experiment = f"seastar-stop-{os.getpid()}"
        manager = ExperimentManager(experiment, 1)
        environment = dict(os.environ, EVALSYNC_EXPERIMENT_ID=experiment, EVALSYNC_CLIENT_ID="server",
                           LD_PRELOAD=tap_port, **process["env"])
        with log.open("wb") as sink:
            server = subprocess.Popen(process["argv"], env=environment, stdout=sink, stderr=sink, cwd=scratch,
                                      preexec_fn=lambda: os.sched_setaffinity(0, process["cpus"]))
        connections = []
        try:
            manager.wait_for_all_measuring(timeout=loopback.READY_SECONDS)
            assert manager.all_workers_entered_measurement(), f"{app} isn't ready: {log.read_text(errors='replace')}"
            requests, connections = gate(directory, port, 1)
            time.sleep(PAUSE_SECONDS)
            began = time.monotonic()
            server.send_signal(signal.Signals[process["stop"]])
            try:
                status = server.wait(loopback.STOP_SECONDS)
            except subprocess.TimeoutExpired:
                sys.exit(f"FAIL: {app} on seastar still runs {loopback.STOP_SECONDS} s after {process['stop']}")
            if status:
                sys.exit(f"FAIL: {app} on seastar: exit status {status} on {process['stop']}: "
                         f"{log.read_text(errors='replace')[-2000:]}")
            print(f"PASS: {app} on seastar: {requests} requests of the gate answered right, exit status 0 on "
                  f"{process['stop']} after {time.monotonic() - began:.2f} s with {len(connections)} connections open")
        finally:
            if server.poll() is None:
                server.kill()
                server.wait()
            for connection in connections:
                connection.close()
            manager.cleanup()
            for channel in ("STATE", "COMMAND"):
                Path(f"/tmp/{experiment}-{channel}").unlink(missing_ok=True)


if __name__ == "__main__":
    main(*sys.argv[1:])
