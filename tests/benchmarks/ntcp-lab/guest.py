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
nothing but dpdk_echo). It then reads the runs; verdict() judges them
(ntcp_lab_verdicts.py) and writes ntcp-lab.json. Helper modules are installed
next to this file.
"""
import json
from pathlib import Path
from signal import SIGTERM
import time

from plugin import GuestPlugin, Server
import stacks

import ntcp_lab_driver as driver
import ntcp_lab_echo as echo
import ntcp_lab_runs as runs
import ntcp_lab_verdicts as verdicts

HERE = Path(__file__).resolve().parent
PYTHON = "bin/ntcp-lab-python"
EXECUTABLE = "bin/dpdk_echo"
DRIVER = HERE / "ntcp_lab_driver.py"
ECHO = HERE / "ntcp_lab_echo.py"
SUMMARY = "ntcp-lab.json"
POLL = 0.1


class NtcpLab(GuestPlugin):
    def python(self, ctx, script, *argv):
        return [str(Path(ctx.paths["roots"]["guest"]) / PYTHON), "-B", "-s", str(script), *map(str, argv)]

    def link_mac(self, ctx, namespace, interface, name):
        """An interface's MAC from `ip -j link show` (in `namespace`, if given)."""
        output = ctx.work / f"{name}.json"
        ctx.run(["ip", *(["-n", namespace] if namespace else []), "-j", "link", "show", "dev", interface], name,
                ctx.config["seconds"]["command"], check=True, stdout=output)
        return json.loads(output.read_text())[0]["address"]

    def probes(self, ctx):
        """The peer's snapshot: {probe: argv}."""
        return dict(nstat=ctx.client_argv(["nstat", "-a", "-s", "-z"]),
                    ethtool=ctx.client_argv(["ethtool", "-S", ctx.client_interface]))

    def prepare(self, ctx):
        seconds = ctx.config["seconds"]
        ctx.ntcp_lab = record = dict(port=ctx.ports[0])
        ctx.ntcp_lab_peer = None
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
        server_mac = self.link_mac(ctx, None, ctx.server_interface, "server-link")
        client_mac = self.link_mac(ctx, ctx.client_namespace, ctx.client_interface, "client-link")
        neighbor = ["ip", "-n", ctx.client_namespace, "neigh", "replace", ctx.server_address, "lladdr", server_mac,
                    "dev", ctx.client_interface, "nud", "permanent"]
        ctx.run(neighbor, "peer-neighbor", seconds["command"], check=True)
        record.update(server_mac=server_mac, client_mac=client_mac, neighbor=neighbor)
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
                             for when in verdicts.SNAPSHOTS})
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

    def snapshot(self, ctx, run, when):
        """The peer's snapshot the driver asked for: each probe's output in its file, then `done`
        ({probe: exit status, or the error that ended it})."""
        paths, taken = run["peer"][when], {}
        for probe, argv in self.probes(ctx).items():
            name = f"peer-{Path(run['stdout']).stem}-{when}-{probe}"
            try:
                taken[probe], _ = ctx.run(argv, name, ctx.config["seconds"]["command"], stdout=paths[probe])
            except Exception as error:
                taken[probe] = str(error)
        driver.save(paths["done"], taken)

    def snapshots(self, ctx):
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
        self.stop_peer(ctx)
        return [] if code == 0 else [f"the driver exited with status {code} on SIGTERM"]

    def verdict(self, ctx, result):
        problems = list(result["problems"])
        for run in result["runs"]:
            run["problems"] = verdicts.problems(run)
            problems += run["problems"]
        reported = verdicts.report(result["runs"])
        verdicts.save(ctx.out / SUMMARY, dict(ctx.ntcp_lab, passed=not problems, problems=problems,
                                              driver_exit_status=result["driver_exit_status"], runs=result["runs"],
                                              **reported))
        ctx.case_fields(auto_steering={name: r["chosen"] for name, r in reported["auto"].items()},
                        isolate_handoff=reported["isolate"],
                        tso_runs={run["name"]: {k: reported["segmentation"][run["name"]][k]
                                                for k in ("tso_queues", "segmented", "segmentation_refused")}
                                  for run in result["runs"] if run["request_size"] != runs.REQUEST_SIZE})
        return problems

    def cleanup(self, ctx):
        self.stop_peer(ctx)


PLUGIN = NtcpLab()
