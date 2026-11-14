"""ntcp-lab's guest side: ntcp's dpdk_echo on the server VF against a kernel
TCP echo peer in the client namespace, a functional check of ntcp's
shared-address mode, not a measurement.

prepare() starts the echo peer (ntcp_lab_echo.py) on the client address and the
plugin's port, on the peer CPUs, and gives the client VF a permanent neighbor
entry for the server address (the server VF's MAC): an isolated run sends ARP to
the kernel, which no longer holds that address; and it checks that nstat runs
there. The server is the driver (ntcp_lab_driver.py) on the `server` CPUs: it
marks itself ready and runs the matrix of ntcp_lab_runs.py in order, each run's
output saved under runs/. client() waits for the driver and, whenever it asks,
snapshots the peer's counters before and after a run: `nstat -a -s -z` and
`ethtool -S` on the client VF, in the client namespace on the peer CPUs, each
saved under runs/ (owned, bounded commands of the case, so the driver runs
nothing but dpdk_echo). Around each TSO run it captures what the client VF
receives from the server (ntcp_lab_capture.py): tcpdump starts after the run's
first snapshot, in the client namespace on the observer CPU, and stops before
its second one, or at its bound; the pcap is saved under runs/. For these
captures prepare() turns the client VF's receive offloads that merge segments
off (`ethtool -K`, in the client namespace), recording them before and after,
and stop() (or cleanup()) restores them. prepare() also records the server VF's
device record (the case's identify(): PCI address, kernel driver, vendor and
device, and the DPDK PMD they imply, mlx5 or unknown) and the client VF's MTU,
for the mlx5-only checks and the segment runs' frame bound. It then reads the
runs and their captures; verdict() judges them (ntcp_lab_verdicts.py) and writes
ntcp-lab.json. Both name what dpdk_echo's METRIC t<k>_discarded counts (ntcp's
Counters::discarded, stacks.native.DISCARDED_DEFINITION) as "discarded_definition":
since ntcp fb2ae25 every discard, received or to be sent, wider than before.
Helper modules are installed next to this file.
"""
import json
import os
from pathlib import Path
from signal import SIGKILL, SIGTERM
import time

from plugin import GuestPlugin, Server
import stacks
from stacks import native as stack_native

import ntcp_lab_capture as capture
import ntcp_lab_driver as driver
import ntcp_lab_echo as echo
import ntcp_lab_runs as runs
import ntcp_lab_verdicts as verdicts

HERE = Path(__file__).resolve().parent
PYTHON = "bin/ntcp-lab-python"
TCPDUMP = "bin/ntcp-lab-tcpdump"
EXECUTABLE = "bin/dpdk_echo"
DRIVER = HERE / "ntcp_lab_driver.py"
ECHO = HERE / "ntcp_lab_echo.py"
SUMMARY = "ntcp-lab.json"
POLL = 0.1


class NtcpLab(GuestPlugin):
    def python(self, ctx, script, *argv):
        return [str(Path(ctx.paths["roots"]["guest"]) / PYTHON), "-B", "-s", str(script), *map(str, argv)]

    def link(self, ctx, namespace, interface, name):
        """An interface's `ip -j link show` entry (in `namespace`, if given)."""
        output = ctx.work / f"{name}.json"
        ctx.run(["ip", *(["-n", namespace] if namespace else []), "-j", "link", "show", "dev", interface], name,
                ctx.config["seconds"]["command"], check=True, stdout=output)
        return json.loads(output.read_text())[0]

    def probes(self, ctx):
        """The peer's snapshot: {probe: argv}."""
        return dict(nstat=ctx.client_argv(["nstat", "-a", "-s", "-z"]),
                    ethtool=ctx.client_argv(["ethtool", "-S", ctx.client_interface]))

    def ethtool_k(self, ctx, name):
        """The client VF's capture.OFFLOADS now (`ethtool -k`, saved as <name>.txt)."""
        output = ctx.out / f"{name}.txt"
        ctx.run(ctx.client_argv(["ethtool", "-k", ctx.client_interface]), name, ctx.config["seconds"]["command"],
                check=True, stdout=output)
        found = capture.offloads(output.read_text())
        if capture.OFFLOADS[0] not in found:
            raise RuntimeError(f"ethtool -k {ctx.client_interface} lists no {capture.OFFLOADS[0]}: "
                               f"{output.read_text()[-1000:]}")
        return found

    def offloads_off(self, ctx):
        """The client VF's offloads that merge segments off, for the captures."""
        before = self.ethtool_k(ctx, "peer-offloads-before")
        fixed = [name for name, state in before.items() if state["on"] and state["fixed"]]
        if fixed:
            raise RuntimeError(f"the client VF's {fixed} are on and fixed: a capture would see merged segments")
        record = ctx.ntcp_lab["peer_offloads"] = dict(before=before, off=[n for n, s in before.items() if s["on"]],
                                                      after=None, restored=None)
        if record["off"]:
            argv = ["ethtool", "-K", ctx.client_interface, *(w for name in record["off"] for w in (name, "off"))]
            ctx.run(ctx.client_argv(argv), "peer-offloads-off", ctx.config["seconds"]["command"], check=True)
        record["after"] = self.ethtool_k(ctx, "peer-offloads-after")
        still = [name for name, state in record["after"].items() if state["on"]]
        if still:
            raise RuntimeError(f"the client VF's {still} are still on after ethtool -K ... off")

    def offloads_restore(self, ctx):
        """The client VF's offloads as before offloads_off(), once (cleanup() retries one that failed)."""
        record = getattr(ctx, "ntcp_lab", {}).get("peer_offloads")
        if not record or record["restored"] is not None:
            return
        if record["off"]:
            argv = ["ethtool", "-K", ctx.client_interface, *(w for name in record["off"] for w in (name, "on"))]
            ctx.run(ctx.client_argv(argv), "peer-offloads-restore", ctx.config["seconds"]["command"], check=True)
        now = self.ethtool_k(ctx, "peer-offloads-restored")
        if now != record["before"]:
            raise RuntimeError(f"the client VF's offloads are {now} after the restore, not {record['before']}")
        record["restored"] = now

    def prepare(self, ctx):
        seconds = ctx.config["seconds"]
        # the server VF as the case identified it: its PMD (mlx5 or not) decides the mlx5-only checks
        device = {k: ctx.vfs["server"][k] for k in ("pci", "driver", "vendor", "device")}
        ctx.ntcp_lab = record = dict(port=ctx.ports[0], device=dict(device, pmd=verdicts.pmd(device)))
        ctx.ntcp_lab_peer = None
        ctx.ntcp_lab_captures = {}
        argv = ctx.client_argv(self.python(ctx, ECHO, "--address", ctx.client_address, "--port", ctx.ports[0]))
        record["peer"] = dict(argv=argv)
        proc, log = ctx.start(argv, "echo-peer")
        ctx.ntcp_lab_peer = (proc, log)
        end = time.monotonic() + seconds["peer"]
        while echo.LISTENING not in Path(log).read_text(errors="replace"):
            if proc.poll() is not None:
                raise RuntimeError(f"the echo peer exited ({proc.returncode}): {verdicts.read(log)[-1000:]}")
            if time.monotonic() > end:
                raise RuntimeError(f"the echo peer did not listen in {seconds['peer']} s")
            time.sleep(POLL)
        server_mac = self.link(ctx, None, ctx.server_interface, "server-link")["address"]
        client = self.link(ctx, ctx.client_namespace, ctx.client_interface, "client-link")
        client_mac = client["address"]
        # the segment runs' captures bound every frame by the peer's MTU
        record.update(client_mtu=client["mtu"])
        neighbor = ["ip", "-n", ctx.client_namespace, "neigh", "replace", ctx.server_address, "lladdr", server_mac,
                    "dev", ctx.client_interface, "nud", "permanent"]
        ctx.run(neighbor, "peer-neighbor", seconds["command"], check=True)
        record.update(server_mac=server_mac, client_mac=client_mac, neighbor=neighbor)
        self.offloads_off(ctx)
        # every TSO run's verdict needs the peer's nstat
        ctx.run(self.probes(ctx)["nstat"], "peer-nstat", seconds["command"], check=True,
                stdout=ctx.work / "peer-nstat.txt")

    def server(self, ctx):
        directory = ctx.out / "runs"
        directory.mkdir(parents=True, exist_ok=True)
        matrix = runs.matrix(f"{ctx.paths['variant']}/{EXECUTABLE}", stacks.SERVER_PCI, ctx.server_address,
                             ctx.client_address, ctx.prefix, ctx.ports[0], ctx.ntcp_lab["client_mac"],
                             ctx.cpus["server"], ctx.config["duration"], ctx.config["connections"])
        for index, run in enumerate(matrix):
            stem = directory / f"{index:02d}-{run['name']}"
            run.update(stdout=f"{stem}.stdout", stderr=f"{stem}.stderr",
                       peer={when: dict(wanted=str(ctx.work / f"{stem.name}.{when}.wanted"),
                                        done=f"{stem}.peer-{when}.json", nstat=f"{stem}.{when}.nstat",
                                        ethtool=f"{stem}.{when}.ethtool")
                             for when in verdicts.SNAPSHOTS},
                       capture=dict(pcap=f"{stem}.pcap") if run["request_size"] != runs.REQUEST_SIZE else None)
        seconds = ctx.config["seconds"]
        plan = dict(ready=str(ctx.work / "ready"), status=str(ctx.work / "status.json"),
                    seconds=seconds["run"], kill_seconds=seconds["kill"], peer_seconds=seconds["snapshot"],
                    runs=matrix)
        path = ctx.work / "plan.json"
        path.write_text(json.dumps(plan, indent=2) + "\n")
        ctx.ntcp_lab.update(plan=plan)
        return Server(self.python(ctx, DRIVER, "--plan", path), cpus="server")

    def ready(self, ctx):
        return Path(ctx.ntcp_lab["plan"]["ready"]).exists()

    def start_capture(self, ctx, run):
        """tcpdump on the client VF for a TSO run (ntcp_lab_capture), once it captures; its record."""
        seconds = ctx.config["seconds"]
        program = str(Path(ctx.paths["roots"]["guest"]) / TCPDUMP)
        argv = ctx.client_argv(capture.tcpdump(program, ctx.client_interface, ctx.server_address,
                                               ctx.client_address, ctx.ports[0], run["capture"]["pcap"]),
                               cpus=ctx.cpus["observer"])
        record = dict(argv=argv, pcap=run["capture"]["pcap"], errors=[], exit_status=None, bounded=False)
        ctx.ntcp_lab_captures[run["name"]] = record
        try:
            proc, log = ctx.start(argv, f"capture-{Path(run['stdout']).stem}")
        except Exception as error:
            record["errors"].append(f"tcpdump did not start: {error}")
            return record
        record.update(log=str(log), proc=proc, end=time.monotonic() + seconds["run"] + seconds["kill"])
        end = time.monotonic() + seconds["command"]
        while capture.LISTENING not in verdicts.read(log):
            if proc.poll() is not None or time.monotonic() > end:
                record["errors"].append(f"tcpdump did not capture in {seconds['command']} s"
                                        f" (exit status {proc.poll()}): {verdicts.read(log)[-1000:]}")
                self.stop_capture(ctx, run["name"])
                break
            time.sleep(POLL)
        return record

    def stop_capture(self, ctx, name, bounded=False):
        """End a run's tcpdump (SIGTERM, then SIGKILL) and record its exit and totals."""
        record = ctx.ntcp_lab_captures.get(name)
        proc = record and record.pop("proc", None)
        if proc is None:
            return
        record["bounded"] = bounded and proc.poll() is None
        record.pop("end")
        ctx.signal(proc, SIGTERM)
        try:
            record["exit_status"] = ctx.wait(proc, ctx.config["seconds"]["command"])
        except Exception as error:
            record["errors"].append(f"tcpdump did not end on SIGTERM: {error}")
            ctx.signal(proc, SIGKILL)
            record["exit_status"] = ctx.wait(proc, ctx.config["seconds"]["command"])
        record["stats"] = capture.stats(verdicts.read(record["log"]))
        if Path(record["pcap"]).exists():
            os.chmod(record["pcap"], 0o644)

    def stop_captures(self, ctx):
        for name in list(getattr(ctx, "ntcp_lab_captures", {})):
            self.stop_capture(ctx, name)

    def snapshot(self, ctx, run, when):
        """The peer's snapshot the driver asked for: each probe's output in its file, then `done`
        ({probe: exit status, or the error that ended it}). A TSO run's capture stops before its
        second snapshot and starts after its first."""
        paths, taken = run["peer"][when], {}
        if run["capture"] and when == verdicts.SNAPSHOTS[1]:
            self.stop_capture(ctx, run["name"])
        for probe, argv in self.probes(ctx).items():
            name = f"peer-{Path(run['stdout']).stem}-{when}-{probe}"
            try:
                taken[probe], _ = ctx.run(argv, name, ctx.config["seconds"]["command"], stdout=paths[probe])
            except Exception as error:
                taken[probe] = str(error)
        if run["capture"] and when == verdicts.SNAPSHOTS[0]:
            self.start_capture(ctx, run)
        driver.save(paths["done"], taken)

    def snapshots(self, ctx):
        for name, record in ctx.ntcp_lab_captures.items():
            if "proc" in record and time.monotonic() > record["end"]:
                self.stop_capture(ctx, name, bounded=True)
        for run in ctx.ntcp_lab["plan"]["runs"]:
            for when, paths in run["peer"].items():
                if Path(paths["wanted"]).exists() and not Path(paths["done"]).exists():
                    self.snapshot(ctx, run, when)

    def client(self, ctx):
        seconds = ctx.config["seconds"]["matrix"]
        problems = []
        end = time.monotonic() + seconds
        try:
            while ctx.server.proc.poll() is None and time.monotonic() < end:
                self.snapshots(ctx)
                time.sleep(POLL)
            code = ctx.wait(ctx.server.proc, max(0, end - time.monotonic()))
        except Exception as error:
            code = None
            problems.append(f"the driver did not finish the matrix in {seconds} s: {error}")
        if code not in (0, None):
            problems.append(f"the driver exited with status {code}: {ctx.server_output()[-1000:]}")
        self.stop_captures(ctx)
        try:
            status = {r["name"]: r for r in json.loads(Path(ctx.ntcp_lab["plan"]["status"]).read_text())}
        except (OSError, ValueError):
            status = {}
        done = []
        for run in ctx.ntcp_lab["plan"]["runs"]:
            if run["name"] not in status:
                problems.append(f"{run['name']}: did not run")
                continue
            stdout, stderr = verdicts.read(run["stdout"]), verdicts.read(run["stderr"])
            done.append(dict(name=run["name"], members=run["members"], steering=run["steering"],
                             isolate=run["isolate"], request_size=run["request_size"], ips=run["ips"],
                             cpus=run["cpus"], argv=run["argv"], exit_status=status[run["name"]]["exit_status"],
                             timed_out=status[run["name"]]["timed_out"], seconds=status[run["name"]]["seconds"],
                             metrics=verdicts.metrics(stdout), lines=verdicts.lines(stderr),
                             peer=dict(verdicts.peer(run["peer"]), asked=status[run["name"]]["peer"]),
                             capture=verdicts.capture(ctx.ntcp_lab_captures.get(run["name"]), run["request_size"],
                                                      ctx.ntcp_lab["client_mtu"]) if run["capture"] else None,
                             device=ctx.ntcp_lab["device"],
                             stdout=run["stdout"], stderr=run["stderr"]))
        return dict(driver_exit_status=code, problems=problems, runs=done)

    def stop_peer(self, ctx):
        peer = getattr(ctx, "ntcp_lab_peer", None)
        if peer is None or peer[0].poll() is not None:
            return
        ctx.signal(peer[0], SIGTERM)
        ctx.ntcp_lab["peer"].update(exit_status=ctx.wait(peer[0], ctx.config["seconds"]["command"]),
                                    output=verdicts.read(peer[1])[-1000:])

    def stop(self, ctx):
        code = ctx.stop_server(SIGTERM)
        self.stop_captures(ctx)
        self.stop_peer(ctx)
        problems = [] if code == 0 else [f"the driver exited with status {code} on SIGTERM"]
        try:
            self.offloads_restore(ctx)
        except Exception as error:
            problems.append(f"the client VF's offloads were not restored: {error}")
        return problems

    def verdict(self, ctx, result):
        problems = list(result["problems"])
        for run in result["runs"]:
            run["problems"] = verdicts.problems(run)
            problems += run["problems"]
        reported = verdicts.report(result["runs"])
        for run in result["runs"]:
            run.pop("capture")  # in its segmentation
        verdicts.save(ctx.out / SUMMARY, dict(ctx.ntcp_lab, passed=not problems, problems=problems,
                                              driver_exit_status=result["driver_exit_status"], runs=result["runs"],
                                              discarded_definition=stack_native.DISCARDED_DEFINITION, **reported))
        ctx.case_fields(discarded_definition=stack_native.DISCARDED_DEFINITION,
                        auto_steering={name: r["chosen"] for name, r in reported["auto"].items()},
                        isolate_handoff=reported["isolate"],
                        tso_runs={run["name"]: {k: reported["segmentation"][run["name"]][k]
                                                for k in ("tso_queues", "segmented", "segmentation_refused")}
                                  for run in result["runs"] if run["request_size"] != runs.REQUEST_SIZE})
        return problems

    def cleanup(self, ctx):
        self.stop_captures(ctx)
        self.stop_peer(ctx)
        self.offloads_restore(ctx)


PLUGIN = NtcpLab()
