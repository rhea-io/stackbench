#!/usr/bin/env python3
"""HAProxy on one fresh mlx5 VM, the guest side of runtime_matrix.py.

    runtime_guest.py --manifest MANIFEST

Knot's guest provisioning is reused unchanged: mlx5_guest.Guest (identity
guard, RDMA modules, the two VFs, the peer namespace, hugepages, Caladan
modules, and their restoration), and mlx5_backends (per-backend native
configuration and CPU roles). Only Knot's workload is replaced, and its two
read-only queries (the peer VF counters, the target VF addresses) are
bounded. HAProxy runs on the target VF with the selected variant. An
independent upstream and the case clients (runtime_peer.py) run as separate
processes in the peer namespace, on peer CPUs. HAProxy's servers are the
upstream's listeners. Every phase, Knot's provisioning included, is bounded
by its budget in runtime_peer.guest_budget(). runtime_selftest.py rehearses
the same Workload on loopback.
"""
import argparse
import json
import math
import os
from pathlib import Path
import re
import signal
import socket
import sys
import time
import traceback
import uuid

HERE = Path(__file__).resolve().parent
if not (HERE / "mlx5_guest.py").exists():
    # In the repository. On the VM, Knot's modules are staged next to this one.
    sys.path.append(str(HERE.parents[1] / "knot/tests"))

from evalsync.manager import ExperimentManager  # noqa: E402
from evalsync.proto.sync_pb2 import ServiceState  # noqa: E402
import mlx5_guest  # noqa: E402
from mlx5_backends import configure, roles  # noqa: E402
from mlx5_common import (CANCELLATION_SIGNALS, Failure, defer_cancellation, require,  # noqa: E402
                         save_evidence, session_members, sha, signal_exact)
import runtime_peer  # noqa: E402

PEER_SCRIPT = HERE / "runtime_peer.py"
TARGET, PEER = "198.18.0.1", "198.18.0.2"
# Knot's peer CPUs (9-15), split between the two peer processes.
CLIENT_CPUS, UPSTREAM_CPUS = "9-11", "12-15"
CLIENT_ID = "haproxy"
# F-Stack runs exactly one network owner. The rule text is in default.nix
# (fstackOwnerRule), and runtime_selftest.py checks that the two agree.
OWNER_TAG = "[socket-mux:owners]"
FSTACK_OWNER_RULE = "'nbthread' above 1 (the number of network owners this backend runs)"
# Backends that run a single owner and must refuse a second one.
SINGLE_OWNER = ("fstack",)


class Interrupted(BaseException):
    """A signal or the guest deadline. Not an Exception, so that no phase
    records it and moves on."""


def describe(error):
    return f"{type(error).__name__}: {error}"


def tail(path, size=2000):
    try:
        return Path(path).read_text(errors="replace")[-size:]
    except OSError as error:
        return f"<{error}>"


def owner_of(commands, proc):
    return next(o for p, o in commands.owned if p is proc)


def kill(commands, proc):
    """Stops one owned process session, SIGTERM then SIGKILL."""
    owner = owner_of(commands, proc)
    for sig in (signal.SIGTERM, signal.SIGKILL):
        for member in session_members(owner):
            signal_exact(member, sig)
        end = time.monotonic() + runtime_peer.SIGNAL_WAIT
        while session_members(owner) and time.monotonic() < end:
            proc.poll()
            time.sleep(0.05)
    require(not session_members(owner), f"process survived SIGKILL: {proc.args}")
    proc.wait(timeout=runtime_peer.REAP_SECONDS)


def kernel_listeners(pid, address, ports):
    """Listening kernel TCP sockets of <pid> on <address>:<ports>."""
    local = {"%s:%04X" % (socket.inet_aton(address)[::-1].hex().upper(), port) for port in ports}
    inodes = set()
    for line in Path(f"/proc/{pid}/net/tcp").read_text().splitlines()[1:]:
        fields = line.split()
        if fields[3] == "0A" and fields[1] in local:
            inodes.add("socket:[" + fields[9] + "]")
    owned = set()
    for descriptor in Path(f"/proc/{pid}/fd").iterdir():
        try:
            owned.add(os.readlink(descriptor))
        except FileNotFoundError:
            pass
    return sorted(inodes & owned)


VF_KEYS = ("rx_packets", "tx_packets", "rx_bytes", "tx_bytes")


def vf_delta(before, after):
    delta = {key: after[key] - before[key] for key in VF_KEYS if key in before and key in after}
    require(all(value >= 0 for value in delta.values()), "VF counter reset")
    return delta


def not_run(case, reason):
    return dict(name=case["name"], mode=case["mode"], passed=False, run=False, error="not run: " + reason)


class Workload:
    """One backend at one owner count: the upstream, for a single-owner
    engine the explicit rejection of a second owner before HAProxy's first
    launch, HAProxy under evalsync, every case of runtime_peer.CASES, the
    stop, the release, and a restart on the same engine with one more
    exchange. Each phase is bounded by its budget in
    runtime_peer.guest_budget(); a phase beyond it fails.

    <cmd> runs every process (mlx5_common.Commands); <counters> returns the
    peer VF counters and <network> the data-path evidence of HAProxy's
    process, both None on loopback; each is one query bounded by
    runtime_peer.QUERY_SECONDS.
    """

    def __init__(self, cmd, out, *, python, binary, backend, owners, haproxy_address, peer_address,
                 ports=runtime_peer.PORTS, haproxy_prefix=(), upstream_prefix=(), client_prefix=(),
                 haproxy_env=None, peer_env=None, extra=(), counters=None, network=None, reject_rule=None,
                 result=None, label=None):
        self.cmd, self.out = cmd, Path(out)
        self.python, self.binary = str(python), str(binary)
        self.backend, self.owners = backend, owners
        self.haproxy_address, self.peer_address, self.ports = haproxy_address, peer_address, ports
        self.haproxy_prefix, self.upstream_prefix, self.client_prefix = (list(haproxy_prefix), list(upstream_prefix),
                                                                         list(client_prefix))
        self.haproxy_env = dict(os.environ if haproxy_env is None else haproxy_env)
        self.peer_env = dict(os.environ if peer_env is None else peer_env)
        self.extra = list(extra)
        self.counters, self.network, self.reject_rule = counters, network, reject_rule
        self.result = {} if result is None else result
        self.label = label or f"{backend} owners={owners}"
        self.budget = runtime_peer.guest_budget(reject=reject_rule is not None)["phases"]
        self.control = self.out / "upstream.sock"
        self.upstream = None
        self.managers = []
        (self.out / "cases").mkdir(parents=True, exist_ok=True)

    # -- phases ------------------------------------------------------------

    def phase(self, name, function, *args):
        """Runs one lifecycle check; its failure is recorded, not raised. A
        phase beyond its budget fails: the guest's time plan relies on it."""
        record = dict(passed=False)
        self.result.setdefault("lifecycle", {})[name] = record
        started = time.monotonic()
        try:
            value = function(record, *args)
            record["passed"] = True
            return value
        except Exception as error:
            record.update(error=describe(error), traceback=traceback.format_exc())
            return None
        finally:
            record["seconds"] = round(time.monotonic() - started, 3)
            record["budget"] = budget = self.budget[name]
            if record["seconds"] > budget:
                overrun = f"took {record['seconds']} s, beyond its {budget} s budget"
                record.update(passed=False, error=f"{record['error']}; {overrun}" if "error" in record else overrun)
            print(f"{'PASS' if record['passed'] else 'FAIL'} {self.label} {name}"
                  f"{'' if record['passed'] else ': ' + record['error']}", flush=True)

    def run(self):
        r = self.result
        cases = runtime_peer.plan()
        restart_case = dict(zip(("name", "mode", "seconds"), runtime_peer.RESTART_CASE))
        r["cases"] = []
        r["case_plan"] = cases + [restart_case]
        if self.phase("upstream-start", self.start_upstream) is None:
            r["cases"] = [not_run(c, "the upstream did not start") for c in r["case_plan"]]
        else:
            # Before HAProxy's first launch and any traffic: no earlier stall
            # can take this evidence's time.
            if self.reject_rule:
                self.phase("unsupported-owners", self.reject_owners)
            config = self.write_config("haproxy.cfg", self.owners)
            first, then = ((signal.SIGTERM, signal.SIGINT) if self.owners == 1 else (signal.SIGINT, signal.SIGTERM))
            state = self.phase("ready", self.launch, "haproxy", config)
            if state is None:
                r["cases"] = [not_run(c, "HAProxy did not become ready") for c in r["case_plan"]]
            else:
                r["cases"] = (self.phase("traffic", self.traffic_phase, state, cases)
                              or [not_run(c, "the traffic phase failed") for c in cases])
                if self.counters:
                    self.phase("data-path", self.data_path, r["cases"])
                self.phase("stop", self.stop, state, first)
                self.phase("release", self.release, state)
                again = self.phase("restart", self.launch, "haproxy-restart", config)
                if again is None:
                    r["cases"].append(not_run(restart_case, "the restarted HAProxy did not become ready"))
                else:
                    r["cases"].append(self.run_case(again, restart_case, restart_case["seconds"],
                                                    budget=self.budget["restart-exchange"]))
                    self.phase("restart-stop", self.stop, again, then)
                    self.phase("restart-release", self.release, again)
            self.phase("upstream-stop", self.stop_upstream)
        r["cases_passed"] = sum(bool(c["passed"]) for c in r["cases"])
        r["passed"] = (len(r["cases"]) == len(r["case_plan"]) and all(c["passed"] for c in r["cases"])
                       and all(p["passed"] for p in r["lifecycle"].values()))
        return r["passed"]

    def close(self):
        for manager in self.managers:
            manager.cleanup()
        self.managers.clear()

    # -- upstream ----------------------------------------------------------

    def start_upstream(self, record):
        argv = [*self.upstream_prefix, self.python, "-B", str(PEER_SCRIPT), "upstream", "--control", str(self.control),
                "--address", self.peer_address, "--haproxy-address", self.haproxy_address,
                "--ports", json.dumps(self.ports)]
        self.upstream, log = self.cmd.start(argv, "upstream", env=self.peer_env)
        record.update(argv=argv, log=str(log))
        end = time.monotonic() + runtime_peer.UPSTREAM_START_SECONDS
        while True:
            require(self.upstream.poll() is None, f"the upstream exited ({self.upstream.returncode}): {tail(log)}")
            try:
                runtime_peer.control(self.control, dict(op="ping"), min(1, max(0.05, end - time.monotonic())))
                return True
            except OSError:
                require(time.monotonic() < end, "the upstream did not answer on its control socket")
                time.sleep(0.05)

    def upstream_stats(self):
        return runtime_peer.control(self.control, dict(op="stats"), runtime_peer.CONTROL_SECONDS)

    def stop_upstream(self, record):
        stats = runtime_peer.control(self.control, dict(op="stop"), runtime_peer.CONTROL_SECONDS)
        record.update(accepted=stats["accepted"], unexpected=stats["unexpected"])
        code = self.cmd.wait(self.upstream, runtime_peer.UPSTREAM_EXIT_SECONDS)
        require(code == 0, f"the upstream exited with status {code}")

    # -- HAProxy -----------------------------------------------------------

    def write_config(self, name, owners):
        path = self.out / name
        path.write_text(runtime_peer.haproxy_config(owners, self.haproxy_address, self.peer_address, self.ports))
        return path

    def argv(self, config):
        return ([*self.haproxy_prefix, self.binary, "-f", str(config)] +
                (["--", *self.extra] if self.extra else []))

    def coordinated(self, name):
        experiment = f"haproxy-{name}-{uuid.uuid4().hex[:16]}"
        manager = ExperimentManager(experiment, 1)
        self.managers.append(manager)
        env = {k: v for k, v in self.haproxy_env.items() if not k.startswith("EVALSYNC_")}
        env.update(EVALSYNC_EXPERIMENT_ID=experiment, EVALSYNC_CLIENT_ID=CLIENT_ID)
        return manager, env

    def launch(self, record, name, config):
        """Starts HAProxy under evalsync. Traffic may start only once it
        reported readiness and measurement, that is once every owner
        listens."""
        manager, env = self.coordinated(name)
        argv = self.argv(config)
        started = time.monotonic()
        proc, log = self.cmd.start(argv, name, env=env)
        state = dict(name=name, proc=proc, log=log, manager=manager)
        record.update(argv=argv, config_sha256=sha(config), log=str(log), executable_sha256=sha(self.binary))
        end = started + runtime_peer.READY_SECONDS
        while not manager.all_workers_entered_measurement():
            if proc.poll() is not None:
                raise Failure(f"HAProxy exited with status {proc.returncode} before readiness: {tail(log)}")
            if time.monotonic() >= end:
                kill(self.cmd, proc)
                raise Failure(f"no evalsync readiness within {runtime_peer.READY_SECONDS} s: {tail(log)}")
            manager.wait_for_all_measuring(timeout=min(0.2, max(0.01, end - time.monotonic())))
        require(proc.poll() is None, f"HAProxy exited right after readiness: {tail(log)}")
        record["ready_after"] = round(time.monotonic() - started, 3)
        record["evalsync"] = dict(ready=True, measuring=True)
        tasks = len(os.listdir(f"/proc/{proc.pid}/task"))
        record["threads"] = tasks
        require(tasks >= self.owners + 1, f"{tasks} threads for {self.owners} owners and the controller")
        frontends = sorted(self.ports["frontend"].values())
        if self.backend == "linux":
            # Reported ready: every owner already listens on every frontend.
            listeners = kernel_listeners(proc.pid, self.haproxy_address, frontends)
            record["kernel_listeners"] = listeners
            require(len(listeners) == len(frontends) * self.owners,
                    f"{len(listeners)} kernel listeners when ready instead of {len(frontends) * self.owners}")
        if self.network:
            record["network"] = self.network(proc.pid)
        return state

    def stop(self, record, state, sig):
        proc, manager = state["proc"], state["manager"]
        try:
            require(proc.poll() is None, f"HAProxy had already exited with status {proc.returncode}: "
                    f"{tail(state['log'])}")
            signal_exact(owner_of(self.cmd, proc), sig)
            started = time.monotonic()
            # also fails if any process of HAProxy's session remains
            code = self.cmd.wait(proc, runtime_peer.STOP_SECONDS)
            record.update(signal=sig.name, exit_status=code, seconds_to_exit=round(time.monotonic() - started, 3))
            require(code == 0, f"exit status {code} after {sig.name}: {tail(state['log'])}")
        finally:
            if proc.poll() is None:
                kill(self.cmd, proc)
        manager.wait_for_end_of_all_workers(timeout=runtime_peer.EVALSYNC_END_SECONDS)
        require(manager.connected_workers.get(CLIENT_ID) == ServiceState.DONE, "evalsync DONE missing")
        require(CLIENT_ID in manager.measurement_done_workers, "evalsync end of measurement missing")
        record["evalsync"] = dict(measurement_ended=True, done=True)

    def release(self, record, state):
        proc = state["proc"]
        require(proc.poll() is not None and not session_members(owner_of(self.cmd, proc)),
                "HAProxy processes remain")
        record["processes_released"] = True
        if self.backend == "linux":
            for port in sorted(self.ports["frontend"].values()):
                with socket.socket() as released:
                    released.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                    released.bind((self.haproxy_address, port))
                    released.listen()
            record["kernel_ports_released"] = True
        else:
            # The engine's own sockets cannot be seen from Linux: the restart
            # on the same engine and ports shows them released.
            record["engine_release"] = "checked by the restart"

    def reject_owners(self, record):
        """A single-owner engine must refuse 'nbthread 2' explicitly, before
        any owner starts: never ready, nothing reaches the upstream. Run
        before HAProxy's first launch."""
        tag, rule = self.reject_rule
        config = self.write_config("haproxy-2-owners.cfg", 2)
        before = self.upstream_stats()["accepted"]
        manager, env = self.coordinated("unsupported-owners")
        argv = self.argv(config)
        started = time.monotonic()
        proc, log = self.cmd.start(argv, "unsupported-owners", env=env)
        try:
            code = self.cmd.wait(proc, runtime_peer.REJECT_SECONDS)
        finally:
            if proc.poll() is None:
                kill(self.cmd, proc)
        text = log.read_text(errors="replace")
        line = next((entry for entry in text.splitlines() if tag in entry), "")
        record.update(workers=2, argv=argv, config_sha256=sha(config), log=str(log), returncode=code,
                      seconds=round(time.monotonic() - started, 3), rejection=line)
        require(code != 0, f"nbthread 2 started and exited with status 0: {text[-2000:]}")
        require(rule in line, f"nbthread 2 not rejected by the owner rule ({rule}): {text[-2000:]}")
        require(not re.search(r"thread \d+:|Starting \[", text[:text.index(line)]),
                "an owner started before the rejection")
        time.sleep(0.5)
        require(CLIENT_ID not in manager.connected_workers, "the rejected configuration reported to evalsync")
        after = self.upstream_stats()["accepted"]
        require(after == before, f"connections reached the upstream: {before} before, {after} after")
        record["upstream_accepted_unchanged"] = True

    # -- traffic -----------------------------------------------------------

    def data_path(self, record, cases):
        """The peer VF counters moved in both directions during the cases
        (the sum of their own deltas)."""
        deltas = [case["vf_counter_delta"] for case in cases if case.get("vf_counter_delta")]
        record["cases_counted"] = len(deltas)
        record["vf_counter_delta"] = total = {key: sum(delta.get(key, 0) for delta in deltas) for key in VF_KEYS}
        for direction in ("rx", "tx"):
            require(total[direction + "_packets"] > 0, "no data VF " + direction + " packet delta")

    def traffic_phase(self, record, state, cases):
        results = self.traffic(state, cases)
        record.update(cases_run=sum(bool(c["run"]) for c in results),
                      cases_passed=sum(bool(c["passed"]) for c in results))
        return results

    def traffic(self, state, cases):
        """Runs every case within runtime_peer.TRAFFIC_SECONDS. A case starts
        only with its worst overrun (CASE_TAIL) left beyond its slot, and gets
        its own deadline unless less is left; the budget holds every slot, so
        a case stalled to its deadline never shortens a later one."""
        results = []
        end = time.monotonic() + runtime_peer.TRAFFIC_SECONDS
        reason = None
        for case in cases:
            proc = state["proc"]
            if reason is None and proc.poll() is not None:
                reason = f"HAProxy exited with status {proc.returncode} during an earlier case: {tail(state['log'], 600)}"
            left = end - time.monotonic() - runtime_peer.case_bound(0)
            seconds = min(case["seconds"], math.floor(left * 10) / 10)
            if reason is None and seconds < runtime_peer.MIN_CASE_SECONDS:
                reason = f"the traffic budget of {runtime_peer.TRAFFIC_SECONDS} s is exhausted"
            if reason is not None:
                results.append(not_run(case, reason))
                print(f"FAIL {self.label} {case['name']}: {results[-1]['error']}", flush=True)
                continue
            results.append(self.run_case(state, case, seconds))
        return results

    def run_case(self, state, case, seconds, budget=None):
        """One case's client against HAProxy. At most
        runtime_peer.case_bound(<seconds>); with a <budget>, beyond it fails."""
        name = case["name"]
        output = self.out / "cases" / f"{name}.json"
        record = dict(name=name, mode=case["mode"], seconds=seconds, planned_seconds=case["seconds"], passed=False,
                      run=True)
        started = time.monotonic()
        before = None
        try:
            if self.counters:
                before = self.counters()
            argv = [*self.client_prefix, self.python, "-B", str(PEER_SCRIPT), "client", "--case", name,
                    "--case-id", name, "--control", str(self.control), "--address", self.peer_address,
                    "--haproxy-address", self.haproxy_address, "--ports", json.dumps(self.ports),
                    "--owners", str(self.owners), "--seconds", str(seconds), "--output", str(output)]
            proc, log = self.cmd.start(argv, "client-" + name, env=self.peer_env)
            record["log"] = str(log)
            try:
                code = self.cmd.wait(proc, seconds + runtime_peer.CLIENT_GRACE)
            except Failure:
                if proc.poll() is None:
                    kill(self.cmd, proc)
                    raise Failure(f"the client outlived its {seconds} s deadline")
                raise
            require(output.is_file(), f"the client exited with status {code} without a result: {tail(log)}")
            client = json.loads(output.read_text())
            record.update({key: client.get(key) for key in ("details", "duration", "client_bytes", "upstream_bytes")})
            records = client.get("upstream_records", [])
            record["upstream_connections"] = len({r.get("conn") for r in records})
            record["upstream_peers"] = sorted({r.get("peer") for r in records if r.get("peer")})
            record["result"] = str(output)
            require(client.get("passed") and code == 0, client.get("error") or f"client exit status {code}")
            record["passed"] = True
        except Exception as error:
            record["error"] = describe(error) if not isinstance(error, (Failure, AssertionError)) else str(error)
        finally:
            record["wall_seconds"] = round(time.monotonic() - started, 3)
            if before is not None:
                try:
                    record["vf_counter_delta"] = vf_delta(before, self.counters())
                except Exception as error:
                    record.update(passed=False, error=record.get("error") or "VF counters: " + describe(error))
            record["haproxy_running"] = state["proc"].poll() is None
            if not record["haproxy_running"] and record["passed"]:
                record.update(passed=False, error=f"HAProxy exited with status {state['proc'].returncode}")
            if budget is not None:
                record["budget"] = budget
                total = round(time.monotonic() - started, 3)
                if total > budget:
                    overrun = f"took {total} s, beyond its {budget} s budget"
                    message = f"{record['error']}; {overrun}" if record.get("error") else overrun
                    record.update(passed=False, error=message)
            print(f"{'PASS' if record['passed'] else 'FAIL'} {self.label} {name} ({record['wall_seconds']} s)"
                  f"{'' if record['passed'] else ': ' + str(record.get('error'))[:500]}", flush=True)
        return record


class HaproxyGuest(mlx5_guest.Guest):
    """Knot's guest provisioning and restoration, with HAProxy's workload in
    place of Knot's."""

    def __init__(self, manifest):
        super().__init__(manifest)
        self.peer = "haproxy-peer-" + manifest["uuid"].replace("-", "")[:12]
        self.rejects = self.backend in SINGLE_OWNER
        self.budget = runtime_peer.guest_budget(reject=self.rejects)
        require(manifest["guest_seconds"] == self.budget["total"], "guest time budget mismatch")
        self.work_seconds = runtime_peer.work_seconds(reject=self.rejects)
        self.work_end = time.monotonic() + self.work_seconds
        self.cmd.deadline = self.work_end
        self.workload = None

    def query(self, argv):
        """A read-only guest query, bounded by runtime_peer.QUERY_SECONDS.
        Knot's call() would first run its identity guard again, whose probe
        alone may take 5 s; it already ran before every provisioning step."""
        return self.cmd.output(argv, "query", runtime_peer.QUERY_SECONDS)[1]

    def counters(self):
        # mlx5_guest.Guest.counters, with a bounded query
        text = self.query(["ip", "netns", "exec", self.peer, "ethtool", "-S", "enp0s4"])
        return {key: int(value) for key, value in re.findall(r"^\s+([\w]+):\s*(\d+)\s*$", text, re.M)
                if "packets" in key or "bytes" in key}

    def data_evidence(self, pid):
        addresses = json.loads(self.query(["ip", "-j", "addr", "show", "dev", "enp0s3"]))
        sockets = mlx5_guest.net_sockets(pid)
        if self.backend == "linux":
            require(sockets, "Linux HAProxy owns no kernel INET socket")
        else:
            require(not any(n.get("addr_info") for n in addresses), "native target VF has a kernel IP")
            require(not sockets, "userspace HAProxy owns Linux INET sockets")
        return dict(addresses=addresses, kernel_inet_descriptors=sockets,
                    tasks=[dict(tid=int(p.name), affinity=sorted(os.sched_getaffinity(int(p.name))))
                           for p in Path(f"/proc/{pid}/task").iterdir()])

    def start_daemon(self, argv, cpu, env, build):
        # Knot's native daemon start and readiness (mlx5_guest.Guest.run)
        daemon, log = self.cmd.start(["taskset", "-c", ",".join(map(str, sorted(set(cpu["helper"])))), *argv],
                                     "daemon", env=env)
        end = min(self.cmd.deadline, time.monotonic() + 60)
        while True:
            require(daemon.poll() is None and time.monotonic() < end, "native daemon readiness failed: " + tail(log))
            text = log.read_text(errors="replace")
            if self.backend == "vpp":
                ready = (self.out / "cli.sock").exists() and Path("/run/vpp/app_ns_sockets/default").exists()
            elif self.backend == "tas":
                info = Path("/dev/shm/tas_info")
                ready = (len(re.findall(r"^fast_thread=\d+$", text, re.M)) == self.workers
                         and info.is_file() and bool(int.from_bytes(info.read_bytes()[:8], "little") & 1))
            else:
                raise Failure("no native daemon expected for " + self.backend)
            if ready:
                break
            time.sleep(0.1)
        if self.backend == "vpp":
            for command in ("set interface state native0 up", "set interface ip address native0 198.18.0.1/24"):
                reply = self.call([build["backendLibs"] + "/bin/vppctl", "-s", str(self.out / "cli.sock"),
                                   *command.split()])
                require(not re.search("unknown input|not found|error:", reply, re.I), "VPP CLI failed")
        self.result["daemon"] = dict(argv=argv, log=str(log))

    def run(self):
        # The setup phase, bounded by its budget through the command deadline
        # (Knot's provisioning runs every step as a command).
        started = time.monotonic()
        self.cmd.deadline = min(self.work_end, started + self.budget["phases"]["setup"] - runtime_peer.STEP_SECONDS)
        try:
            arguments = self.setup()
        finally:
            self.cmd.deadline = self.work_end
            self.result["setup"] = dict(seconds=round(time.monotonic() - started, 3),
                                        budget=self.budget["phases"]["setup"])
        self.workload = Workload(self.cmd, self.out, **arguments)
        try:
            self.workload.run()
        finally:
            self.workload.close()

    def setup(self):
        """Knot's platform provisioning and native daemon. Returns the
        Workload's arguments."""
        self.platform()
        build = self.m["build"]
        executable = Path(build["executable"])
        require(sha(executable) == build["executable_sha256"], "guest HAProxy ELF hash mismatch")
        info = json.loads((Path(build["output"]) / "share/haproxy/build.json").read_text())
        for key in ("backend", "backendLibs", "custom_dpdk", "version", "release_sha256", "known_deviations"):
            require(info[key] == build[key], "guest installed build identity mismatch: " + key)
        self.result["installed_build"] = info
        env = {k: v for k, v in os.environ.items() if not k.startswith(("EVALSYNC_", "LD_", "GVISOR_", "VCL_"))
               and k not in ("LIBOS", "CONFIG_PATH")}
        # Knot's native configuration: for Seastar, '--smp' is the owner count
        extra_env, extra, daemon = configure(self.backend, self.workers, self.out, build)
        cpu = roles(self.backend, self.workers)
        self.result["cpu_roles"] = dict(cpu, client=CLIENT_CPUS, upstream=UPSTREAM_CPUS)
        self.result["native"] = dict(env=extra_env, args=extra)
        if daemon:
            self.start_daemon(daemon, cpu, env, build)
        peer = ["ip", "netns", "exec", self.peer, "taskset", "-c"]
        return dict(python=self.m["test_python"], binary=executable, backend=self.backend,
                    owners=self.workers, haproxy_address=TARGET, peer_address=PEER,
                    haproxy_prefix=["taskset", "-c", ",".join(map(str, cpu["target"]))],
                    upstream_prefix=peer + [UPSTREAM_CPUS], client_prefix=peer + [CLIENT_CPUS],
                    haproxy_env={**env, **extra_env}, peer_env=env, extra=extra, counters=self.counters,
                    network=self.data_evidence, reject_rule=(OWNER_TAG, FSTACK_OWNER_RULE) if self.rejects else None,
                    result=self.result, label=f"{self.backend} owners={self.workers}")


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--manifest", required=True, type=Path)
    args = parser.parse_args()
    manifest = json.loads(args.manifest.read_text())
    guest = HaproxyGuest(manifest)

    def interrupted(*_):
        raise Interrupted("guest case interrupted/deadline")

    handlers = {sig: signal.getsignal(sig) for sig in CANCELLATION_SIGNALS}
    try:
        for sig in handlers:
            signal.signal(sig, interrupted)
        signal.setitimer(signal.ITIMER_REAL, guest.work_seconds)
        try:
            guest.run()
        except BaseException as error:
            guest.result.update(passed=False, error=describe(error), traceback=traceback.format_exc())
        finally:
            signal.setitimer(signal.ITIMER_REAL, 0)
            finished = False
            try:
                with defer_cancellation():
                    guest.cleanup()
                    finished = True
            except BaseException as error:
                guest.result.update(passed=False, finalization_error=str(error))
                if not finished:
                    guest.result["cleanup"] = dict(passed=False, unconfirmed=True, errors=[str(error)])
            save_evidence(guest.out / "guest-result.json", guest.result)
    finally:
        for sig, handler in handlers.items():
            signal.signal(sig, handler)
    return 0 if guest.result["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
