"""ntcp-lab's server program: the dpdk_echo matrix on the server VF, one run at a time.

    ntcp_lab_driver.py --plan FILE

FILE (JSON, written by guest.py): owners (the harness's), ready (the readiness
marker's path), status (the runs' record), seconds (the most one run takes),
kill_seconds, runs [{name, argv, stdout, stderr}].

One dpdk_echo process drives the whole VF, however many Networks it runs: with
any owner count but 1 this exits 2 at once, before the marker. Otherwise it
writes the marker and runs each argv in order, its standard output and errors in
the run's files, killing a run that outlives `seconds`; after each run the status
file lists {name, exit_status, timed_out, seconds} of every run so far. It exits
0 once every run ended; on SIGTERM it passes the signal to the running dpdk_echo
and exits 143 when that one ended. It opens no socket.
"""
import argparse
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import time

ONE_OWNER = "ntcp-lab runs exactly one network owner"
REFUSED = 2
TERMINATED = 128 + signal.SIGTERM


def save(path, value):
    temporary = Path(f"{path}.tmp")
    temporary.write_text(json.dumps(value, indent=2) + "\n")
    os.replace(temporary, path)


class Driver:
    def __init__(self, plan):
        self.plan, self.child, self.terminated = plan, None, False

    def terminate(self, *_):
        self.terminated = True
        if self.child is not None and self.child.poll() is None:
            self.child.send_signal(signal.SIGTERM)

    def execute(self, run):
        started = time.monotonic()
        timed_out = False
        with open(run["stdout"], "wb") as stdout, open(run["stderr"], "wb") as stderr:
            self.child = subprocess.Popen(run["argv"], stdin=subprocess.DEVNULL, stdout=stdout, stderr=stderr)
            if self.terminated:
                self.child.send_signal(signal.SIGTERM)
            try:
                self.child.wait(self.plan["seconds"])
            except subprocess.TimeoutExpired:
                timed_out = True
                self.child.kill()
                self.child.wait(self.plan["kill_seconds"])
        code, self.child = self.child.returncode, None
        return dict(name=run["name"], exit_status=code, timed_out=timed_out,
                    seconds=round(time.monotonic() - started, 3))

    def main(self):
        owners = self.plan["owners"]
        if owners != 1:
            print(f"{ONE_OWNER}: one dpdk_echo process drives the server VF, the harness asked for {owners} owners",
                  file=sys.stderr, flush=True)
            return REFUSED
        signal.signal(signal.SIGTERM, self.terminate)
        Path(self.plan["ready"]).write_text("ready\n")
        print(f"ntcp-lab: ready, {len(self.plan['runs'])} runs", flush=True)
        records = []
        save(self.plan["status"], records)
        for run in self.plan["runs"]:
            if self.terminated:
                break
            print(f"ntcp-lab: {run['name']}: {' '.join(run['argv'])}", flush=True)
            records.append(self.execute(run))
            save(self.plan["status"], records)
            print(f"ntcp-lab: {run['name']}: exit status {records[-1]['exit_status']}"
                  f"{' (killed)' if records[-1]['timed_out'] else ''} in {records[-1]['seconds']} s", flush=True)
        return TERMINATED if self.terminated else 0


def main(argv=None):
    parser = argparse.ArgumentParser(prog="ntcp_lab_driver.py", description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--plan", required=True)
    args = parser.parse_args(argv)
    return Driver(json.loads(Path(args.plan).read_text())).main()


if __name__ == "__main__":
    sys.exit(main())
