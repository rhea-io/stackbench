"""A cell on the kernel's stack, started as its launcher says and nothing else, on loopback:

    loopback.py STACKBENCH_LAUNCH

With one application thread and with two: runs the program with a runner's input, starts its process with its
environment on its CPUs, waits for it to be ready, checks that mtd bound each worker to its own CPU (with two, the
process may run on both, so only mtd can have), has masstree_client's correctness gate served, stops it with its
signal and checks that it exits 0 in time and that nothing was written outside the case. Runs with evalsync's
interpreter, masstree_client.py beside it.
"""
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import tempfile

from evalsync.manager import ExperimentManager

import masstree_client

PORT = 2117
GATE_KEYS = 8192
# The runner's budgets.
READY_SECONDS, STOP_SECONDS = 60, 10


def affinities(pid):
    """The CPU list of each thread of process <pid>, sorted, as the kernel prints them."""
    return sorted(next(line.split()[1] for line in (task / "status").read_text().splitlines()
                       if line.startswith("Cpus_allowed_list:")) for task in Path(f"/proc/{pid}/task").iterdir())


def serve(program, cpus):
    with tempfile.TemporaryDirectory() as scratch:
        directory = Path(scratch) / "cell"
        directory.mkdir()
        given = dict(dir=str(directory), address="127.0.0.1", prefix=8, peers=["127.0.0.2"], port=PORT, connections=256,
                     mtu=1500, cpus=cpus, nic=dict(interface="lo", pci="0000:03:00.1", driver="mlx5_core"),
                     app=dict(threads=len(cpus)), stack={})
        found = subprocess.run([program], input=json.dumps(given), text=True, capture_output=True, check=True)
        assert not found.stderr, found.stderr
        output = json.loads(found.stdout)
        print(json.dumps(given), found.stdout, sep="\n")
        assert output["nic"] == "kernel" and set(output) == {"nic", "processes"}, output
        (process,) = output["processes"]
        assert process["ready"] == {"evalsync": True}, process
        experiment = f"stackbench-launch-{os.getpid()}-{len(cpus)}"
        manager = ExperimentManager(experiment, 1)
        environment = dict(os.environ, EVALSYNC_EXPERIMENT_ID=experiment, EVALSYNC_CLIENT_ID="server", **process["env"])
        log = Path(scratch) / "log"
        with log.open("wb") as sink:
            server = subprocess.Popen(process["argv"], env=environment, stdout=sink, stderr=sink, cwd=scratch,
                                      preexec_fn=lambda: os.sched_setaffinity(0, process["cpus"]))
        try:
            manager.wait_for_all_measuring(timeout=READY_SECONDS)
            assert manager.all_workers_entered_measurement(), f"not ready in {READY_SECONDS} s: {log.read_text()}"
            bound = affinities(server.pid)
            # one CPU: the process's own affinity binds every thread; more: each worker alone on its own
            assert set(bound) == {str(cpus[0])} if len(cpus) == 1 else all(bound.count(str(c)) == 1 for c in cpus), \
                f"threads on CPUs {bound}, not one worker on each of {cpus}"
            gate = masstree_client.gate("127.0.0.1", PORT, len(cpus), GATE_KEYS, 30)
            assert not gate["problems"], gate["problems"]
            requests = sum(phase["requests"] for phase in gate["phases"].values())
            server.send_signal(signal.Signals[process["stop"]])
            status = server.wait(STOP_SECONDS)
            assert status == 0, f"exit status {status} on {process['stop']}: {log.read_text()}"
        finally:
            if server.poll() is None:
                server.kill()
                server.wait()
            manager.cleanup()
            # the manager's own sockets, which it leaves behind
            for channel in ("STATE", "COMMAND"):
                Path(f"/tmp/{experiment}-{channel}").unlink(missing_ok=True)
        assert "pin-threads enabled" in log.read_text(errors="replace"), log.read_text(errors="replace")
        assert not list(directory.iterdir()), list(directory.iterdir())
        assert {path.name for path in Path(scratch).iterdir()} == {"cell", "log"}, list(Path(scratch).iterdir())
        print(f"{process['name']} on CPUs {process['cpus']}, its threads on {bound}, pin-threads enabled: {requests} "
              f"requests of the gate answered right, exit status 0 on {process['stop']}")


def main(program):
    cpus = sorted(os.sched_getaffinity(0))
    for threads in (1, 2):
        serve(program, cpus[:threads])


if __name__ == "__main__":
    main(sys.argv[1])
