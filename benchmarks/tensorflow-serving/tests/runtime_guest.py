#!/usr/bin/env python3
"""TensorFlow Serving on one fresh mlx5 VM, the guest side of runtime_matrix.py.

    runtime_guest.py --manifest MANIFEST

Knot's guest provisioning is reused unchanged: mlx5_guest.Guest (identity
guard, RDMA modules, the two VFs, the peer namespace, hugepages, Caladan
modules, and their restoration) and mlx5_backends (native configuration and
CPU roles, through tfs_live.server_config). Only the workload is TF
Serving's:

- serving case: the native daemon if any, then the server on the first VF
  (198.18.0.1:8500), a grpcurl Predict for readiness, the two validation
  requests, the "one" and "ten" loads and, with a flamegraph, a closed-loop
  load sampled by perf, all from the second VF's namespace on Knot's peer
  CPUs. The client VF's kernel netdev counters are read before the first
  client request and after the last one (the flamegraph load's, if any),
  once the engine has rewritten its statistics, which are then copied:
  both cover every client request.
- refusal case: the server started with two owners on a single-owner
  backend must exit non-zero by itself, and never answer a Predict.

Everything the host keeps is written under <guest directory>/output/case:
case.json, predict/ (completed Predict exchanges only), load/, stats.json
and flamegraph/ for a serving case, case.json and refusal.log (the Predict
attempts) for a refusal case. Every Predict attempt stays in
<guest directory>/output/attempts, perf.data and the perf script in
<guest directory>/perf, which the VM takes with it.
"""
import argparse
import json
import os
from pathlib import Path
import shutil
import signal
import time
import traceback

HERE = Path(__file__).resolve().parent
if not (HERE / "mlx5_guest.py").exists():
    # In the repository. On the VM, Knot's modules are staged next to this one.
    import sys
    sys.path.append(str(HERE.parents[1] / "knot/tests"))

import mlx5_guest  # noqa: E402
from mlx5_common import (CANCELLATION_SIGNALS, Failure, defer_cancellation, require,  # noqa: E402
                         save, save_evidence, session_members, sha, signal_exact)
import tfs_live  # noqa: E402

READY_SECONDS = 300          # model load and the backend's start
ATTEMPT_SECONDS = 15         # one grpcurl Predict
LOAD_SECONDS = 600           # one validation load
REFUSAL_SECONDS = 120        # a refused server exits by itself
STOP_SECONDS = 30
PERF_SCRIPT_SECONDS = 1200
FLAME_TOOL_SECONDS = 300
# kernel settings for symbolized kernel frames, restored at cleanup
SYSCTLS = {"/proc/sys/kernel/perf_event_paranoid": "-1", "/proc/sys/kernel/kptr_restrict": "0"}


def describe(error):
    return f"{type(error).__name__}: {error}"


def tail(path, size=2000):
    try:
        return Path(path).read_text(errors="replace")[-size:]
    except OSError as error:
        return f"<{error}>"


def file_identity(path):
    """A file's identity: (inode, modification time), None while absent."""
    try:
        status = Path(path).stat()
    except FileNotFoundError:
        return None
    return status.st_ino, status.st_mtime_ns


def exe_name(pid):
    try:
        return Path(os.readlink(f"/proc/{pid}/exe")).name
    except OSError:
        return None


class TfsGuest(mlx5_guest.Guest):
    """Knot's guest provisioning and restoration, with TF Serving's workload
    in place of Knot's. The manifest's backend is the platform's (linux for
    the stock binary), its workers the native owner count; "case" names
    the matrix case."""

    def __init__(self, manifest):
        super().__init__(manifest)
        self.peer = "tfs-peer-" + manifest["uuid"].replace("-", "")[:12]
        self.case = manifest["case"]
        self.variant = self.case["variant"]
        self.tools = Path(manifest["tools"])
        self.case_dir = self.out / "case"
        self.case_dir.mkdir()
        self.attempts = 0
        self.perf_dir = HERE / "perf"
        self.sysctls = {}
        self.record = dict(name=self.case["name"], variant=self.variant, owners=self.case["owners"],
                           passed=False, problems=[])
        self.result["case"] = self.record
        # Knot's Guest bounds its commands by the case's time; the guest has
        # its own part of it.
        self.cmd.deadline = time.monotonic() + manifest["guest_seconds"]

    # -- helpers -----------------------------------------------------------

    def tool(self, name):
        return str(self.tools / "bin" / name)

    def peer_argv(self, argv):
        cpus = tfs_live.cpu_list(tfs_live.cpu_budget(self.variant, self.case["owners"] or 1)["client"])
        return ["ip", "netns", "exec", self.peer, "taskset", "-c", cpus, *argv]

    def client_counters(self):
        _, text = self.cmd.output(["ip", "netns", "exec", self.peer, "cat", "/sys/class/net/enp0s4/statistics/tx_bytes",
                                   "/sys/class/net/enp0s4/statistics/rx_bytes"], "client-vf-counters", 15)
        tx, rx = (int(line) for line in text.split())
        return dict(tx_bytes=tx, rx_bytes=rx)

    def predict(self, name, request, seconds=ATTEMPT_SECONDS):
        """One grpcurl Predict of <request> from the client namespace.

        Returns (served, grpcurl exit status, response, grpcurl's log). The
        attempt is written to <out>/attempts/<n>-<name>.{request,response}.json;
        only a completed exchange (status 0 and a response) is copied to
        predict/<name>.request.json and <name>.response.json."""
        build = self.m["build"]
        argv = self.peer_argv([self.tool("tfs-test-grpcurl"), "-plaintext", "-protoset", build["protoset"],
                               "-connect-timeout", "3", "-max-time", str(seconds - 3), "-d", "@",
                               f"{tfs_live.TARGET}:{tfs_live.PORT}", tfs_live.METHOD])
        attempts = self.out / "attempts"
        attempts.mkdir(exist_ok=True)
        self.attempts += 1
        request_path = attempts / f"{self.attempts:04d}-{name}.request.json"
        response_path = attempts / f"{self.attempts:04d}-{name}.response.json"
        request_path.write_text(json.dumps(request, indent=1) + "\n")
        with request_path.open("rb") as source, response_path.open("wb") as destination:
            proc, log = self.cmd.start(argv, "grpcurl", stdin=source, stdout=destination)
        code = self.cmd.wait(proc, seconds + 5)
        response = response_path.read_text(errors="replace")
        served = code == 0 and bool(response.strip())
        if served:
            (self.case_dir / "predict").mkdir(exist_ok=True)
            shutil.copyfile(request_path, self.case_dir / "predict" / f"{name}.request.json")
            shutil.copyfile(response_path, self.case_dir / "predict" / f"{name}.response.json")
        return served, code, response, tail(log, 1000)

    def stop(self, proc, sig=signal.SIGTERM):
        """Stops the server's session; returns its exit status (None if it
        had to be killed)."""
        if proc.poll() is not None:
            return proc.returncode
        owner = next(o for p, o in self.cmd.owned if p is proc)
        signal_exact(owner, sig)
        end = time.monotonic() + STOP_SECONDS
        while proc.poll() is None and time.monotonic() < end:
            time.sleep(0.1)
        status = proc.returncode
        for member in session_members(owner):
            signal_exact(member, signal.SIGKILL)
        proc.wait(10)
        return status

    def set_sysctls(self):
        for path, value in SYSCTLS.items():
            self.sysctls.setdefault(path, Path(path).read_text())
            Path(path).write_text(value + "\n")
            require(Path(path).read_text().strip() == value, f"cannot set {path} to {value}")

    def restore_sysctls(self):
        for path, before in list(self.sysctls.items()):
            Path(path).write_text(before)
            require(Path(path).read_text() == before, f"{path} not restored")
            del self.sysctls[path]

    # -- the case ----------------------------------------------------------

    def run(self):
        self.platform()
        build = self.m["build"]
        executable = Path(build["executable"])
        require(sha(executable) == build["executable_sha256"], "guest server ELF hash mismatch")
        hardware = self.result["hardware"]
        self.record.update(server_vf=dict(pci=tfs_live.SERVER_PCI, host_pci=self.m["host_vfs"][0],
                                          **hardware[tfs_live.SERVER_PCI]),
                           client_vf=dict(pci=tfs_live.CLIENT_PCI, host_pci=self.m["host_vfs"][1],
                                          driver=hardware[tfs_live.CLIENT_PCI]["driver"],
                                          interface=hardware[tfs_live.CLIENT_PCI]["interface"]))
        env = {k: v for k, v in os.environ.items() if not k.startswith(("EVALSYNC_", "LD_", "GVISOR_", "VCL_", "TFS_"))
               and k not in ("LIBOS", "CONFIG_PATH")}
        native = self.out / "native"
        native.mkdir()
        config = tfs_live.server_config(self.variant, self.case["owners"], native, build, build["model"],
                                        self.out / "stats.json", discovery=self.discovery)
        self.record.update(cpus=config["cpus"], native_owners=config["native_owners"], argv=config["argv"],
                           env=config["env"], daemon_argv=config["daemon"])
        daemon = self.start_daemon(config, env) if config["daemon"] else None
        if self.case["kind"] == "refuse":
            self.refuse(config, env)
        else:
            self.serve(config, env, daemon)

    def start_daemon(self, config, env):
        """Knot's native daemon start and readiness (mlx5_guest.Guest.run)."""
        build = self.m["build"]
        cpus = tfs_live.daemon_cpus(self.backend, config["cpus"])
        proc, log = self.cmd.start(["taskset", "-c", tfs_live.cpu_list(cpus), *config["daemon"]], "daemon", env=env)
        end = min(self.cmd.deadline, time.monotonic() + 60)
        while True:
            require(proc.poll() is None and time.monotonic() < end, "native daemon readiness failed: " + tail(log))
            text = log.read_text(errors="replace")
            if self.backend == "vpp":
                ready = (self.out / "native/cli.sock").exists() and Path("/run/vpp/app_ns_sockets/default").exists()
            elif self.backend == "tas":
                info = Path("/dev/shm/tas_info")
                ready = (text.count("fast_thread=") >= self.workers and info.is_file()
                         and bool(int.from_bytes(info.read_bytes()[:8], "little") & 1))
            else:
                ready = "running dataplane" in text
            if ready:
                break
            time.sleep(0.1)
        if self.backend == "vpp":
            # VPP's startup.conf from Knot's configure() names the native directory
            for command in ("set interface state native0 up", "set interface ip address native0 198.18.0.1/24"):
                _, reply = self.cmd.output([build["backendLibs"] + "/bin/vppctl", "-s",
                                            str(self.out / "native" / "cli.sock"), *command.split()], "vppctl", 15)
                require("unknown input" not in reply and "error" not in reply.lower(), "VPP CLI failed: " + reply)
        self.record["daemon"] = dict(pid=proc.pid, log=str(log), exe=exe_name(proc.pid), cpus=cpus)
        return proc

    def server_pid(self, proc):
        """The server process of the session started by <proc> (taskset and
        ip netns exec execute it in place)."""
        owner = next(o for p, o in self.cmd.owned if p is proc)
        for member in [dict(pid=proc.pid)] + session_members(owner):
            if exe_name(member["pid"]) == "tensorflow_model_server":
                return member["pid"]
        raise Failure("no tensorflow_model_server process in the server's session")

    def refuse(self, config, env):
        """A single-owner backend with two owners: the server exits non-zero
        by itself within REFUSAL_SECONDS and never answers a Predict. Every
        Predict attempt is logged to refusal.log; predict/ holds only an
        exchange the server completed (which fails the case)."""
        proc, log = self.cmd.start(config["argv"], "server", env={**env, **config["env"]})
        started = time.monotonic()
        served = False
        attempts = 0
        with (self.case_dir / "refusal.log").open("w") as attempt_log:
            attempt_log.write("readiness Predict request: " + json.dumps(self.readiness_request()) + "\n")
            while proc.poll() is None and time.monotonic() < started + REFUSAL_SECONDS:
                attempts += 1
                at = time.monotonic() - started
                ok, code, response, grpcurl_log = self.predict("readiness", self.readiness_request(), 6)
                served |= ok
                attempt_log.write(f"attempt {attempts} at {at:.3f} s: grpcurl exit status {code}, "
                                  f"{'served' if ok else 'not served'}\n")
                for label, text in (("response", response), ("grpcurl", grpcurl_log)):
                    if text.strip():
                        attempt_log.write(f"  {label}: " + text.strip().replace("\n", "\n    ") + "\n")
                attempt_log.flush()
                time.sleep(1)
            attempt_log.write(f"server running: {proc.poll() is None}, exit status {proc.poll()}, "
                              f"after {time.monotonic() - started:.3f} s\n")
        if proc.poll() is None:
            # still running: not refused
            self.stop(proc, signal.SIGKILL)
            status = None
        else:
            status = proc.returncode
        self.record.update(refused=status not in (None, 0) and not served, served=served, exit_status=status,
                           seconds_to_exit=round(time.monotonic() - started, 3), predict_attempts=attempts,
                           server_log=str(log), server_log_tail=tail(log, 4000))
        self.record["problems"] += tfs_live.refusal_problems(status, served)
        self.record["passed"] = not self.record["problems"]
        self.result["passed"] = self.record["passed"]

    @staticmethod
    def readiness_request():
        return dict(model_spec=dict(name=tfs_live.MODEL_NAME, signature_name="serving_default"),
                    inputs=dict(user_id=dict(dtype="DT_STRING", tensor_shape=dict(dim=[dict(size=1)]),
                                             string_val=["MQ=="]),
                                movie_title=dict(dtype="DT_STRING", tensor_shape=dict(dim=[dict(size=1)]),
                                                 string_val=["VG95IFN0b3J5ICgxOTk1KQ=="])))

    def serve(self, config, env, daemon):
        r = self.record
        problems = r["problems"]
        validation = json.loads(Path(self.m["build"]["validation"]).read_text())["requests"]
        (self.case_dir / "load").mkdir()
        before = self.client_counters()
        proc, log = self.cmd.start(config["argv"], "server", env={**env, **config["env"]})
        r["server_log"] = str(log)
        try:
            # readiness: a grpcurl Predict
            started = time.monotonic()
            attempts = 0
            while True:
                require(proc.poll() is None, f"the server exited with status {proc.returncode} before answering: "
                        + tail(log))
                require(time.monotonic() < started + READY_SECONDS,
                        f"no Predict answered within {READY_SECONDS} s: " + tail(log))
                attempts += 1
                if self.predict("readiness", self.readiness_request())[0]:
                    break
                time.sleep(1)
            r["ready"] = dict(seconds=round(time.monotonic() - started, 3), attempts=attempts)
            pid = self.server_pid(proc)
            r["server_pid"] = pid
            r["kernel_inet_descriptors"] = len(mlx5_guest.net_sockets(pid))
            # validation requests
            r["predict"] = []
            for index, item in enumerate(validation):
                served_ok, code, response, grpcurl_log = self.predict(str(index), item["request"], 60)
                entry = dict(index=index, name=item["name"], pairs=len(item["expected"]), served=served_ok)
                if served_ok:
                    _, worst, found = tfs_live.check_ratings(item["expected"], response)
                    entry["max_difference"] = worst
                else:
                    found = [f"Predict {index} ({item['name']}) failed with status {code}: "
                             + (response[-500:] or grpcurl_log[-500:])]
                entry["problems"] = found
                problems += found
                r["predict"].append(entry)
            # loads
            r["loads"], r["load_results"] = {}, {}
            for name, load in tfs_live.LOADS.items():
                r["loads"][name] = dict(load)
                summary = self.load(name, load, LOAD_SECONDS)
                r["load_results"][name] = summary
                problems += [f"load {name}: {p}" for p in tfs_live.check_load(summary, load["requests"])]
            # a narrower window: the validation requests and loads only
            after_loads = self.client_counters()
            require(proc.poll() is None, f"the server exited with status {proc.returncode} during the loads")
            if self.case["flamegraph"]:
                try:
                    self.flamegraph(proc, pid, daemon)
                except Failure as error:
                    problems.append(f"flamegraph: {error}")
            # The last client request has ended. The engine's statistics are
            # taken once it has rewritten them since, then the client VF's
            # counters, which only grow: both cover every client request, and
            # the counters at least the statistics.
            require(proc.poll() is None, f"the server exited with status {proc.returncode}")
            stats = None
            if self.variant != tfs_live.STOCK:
                stats_file = self.out / "stats.json"
                try:
                    r["stats_wait_seconds"] = tfs_live.await_rewrites(lambda: file_identity(stats_file))
                except tfs_live.StatsTimeout as error:
                    problems.append(str(error))
                stats = json.loads(stats_file.read_text()) if stats_file.is_file() else None
                if stats is not None:
                    save(self.case_dir / "stats.json", stats)
                    r["stats_totals"] = tfs_live.stats_totals(stats)
            after = self.client_counters()
            r["client_vf"].update(tfs_live.client_window(before, after, validation_loads=after_loads))
            if self.variant == tfs_live.STOCK:
                problems += tfs_live.check_client_vf(r["client_vf"])
            else:
                problems += tfs_live.check_stats(stats, self.variant, self.case["owners"], r["client_vf"])
            require(proc.poll() is None, f"the server exited with status {proc.returncode}")
        except Failure as error:
            problems.append(str(error))
        finally:
            r["exit_status_after_sigterm"] = self.stop(proc)
            r["server_log_tail"] = tail(log, 4000)
        r["passed"] = not problems
        self.result["passed"] = r["passed"]

    def load(self, name, load, seconds, duration=None, seed=None, wait=True):
        argv = self.peer_argv([self.m["build"]["client"] + "/bin/tfs-ranking-load",
                               "--target", f"{tfs_live.TARGET}:{tfs_live.PORT}",
                               "--requests", str(load["requests"]), "--candidates", str(load["candidates"]),
                               "--connections", str(load["connections"]), "--concurrency", str(load["concurrency"]),
                               "--seed", str(tfs_live.LOAD_SEEDS.get(name, 0) if seed is None else seed),
                               *(["--duration", str(duration)] if duration else [])])
        output = self.case_dir / "load" / f"{name}.json"
        destination = output.open("wb")
        proc, log = self.cmd.start(argv, "load-" + name, stdout=destination)
        destination.close()
        if not wait:
            return proc, output, log
        try:
            self.cmd.wait(proc, seconds)
        except Failure:
            if proc.poll() is None:
                self.stop(proc, signal.SIGKILL)
            raise Failure(f"load {name} outlived {seconds} s: {tail(log)}")
        try:
            return json.loads(output.read_text())
        except ValueError:
            raise Failure(f"load {name} exited with status {proc.returncode} without a summary: {tail(log)}")

    # -- flamegraph --------------------------------------------------------

    def flamegraph(self, server, pid, daemon):
        """perf over the server (and the native dataplane) during a
        closed-loop one-candidate load, then perf script, collapse and
        flamegraph in the guest, where the binaries are."""
        f = tfs_live.FLAME
        directory = self.case_dir / "flamegraph"
        directory.mkdir()
        self.perf_dir.mkdir()
        targets = {pid: exe_name(pid)}
        if self.variant in tfs_live.DATAPLANE:
            require(daemon is not None and daemon.poll() is None, "the native dataplane is not running")
            targets[daemon.pid] = exe_name(daemon.pid)
        self.set_sysctls()
        load = dict(requests=f["pool"], candidates=f["candidates"], connections=f["connections"],
                    concurrency=f["concurrency"])
        proc, output, log = self.load("flame", load, None, duration=f["load_seconds"], seed=f["seed"], wait=False)
        try:
            self.sample(proc, output, log, targets, directory)
        finally:
            # no client request outlives the flamegraph, even a failed one
            if proc.poll() is None:
                self.stop(proc, signal.SIGKILL)

    def sample(self, proc, output, log, targets, directory):
        """perf record during the running flamegraph load <proc>, then the
        post-processing."""
        f = tfs_live.FLAME
        r = self.record
        problems = r["problems"]
        time.sleep(f["delay"])
        require(proc.poll() is None, f"the flamegraph load exited early: {tail(log)}")
        data = self.perf_dir / "perf.data"
        observer = tfs_live.cpu_list(tfs_live.cpu_budget(self.variant, self.case["owners"])["observer"])
        argv = ["taskset", "-c", observer, self.tool("tfs-test-perf"), "record", "-e", f["event"], "-F",
                str(f["frequency"]), "--call-graph", f["call_graph"], "-m", "64M", "-p",
                ",".join(map(str, targets)), "-o", str(data), "--", "sleep", str(f["seconds"])]
        started = time.monotonic()
        code, record_log = self.cmd.run(argv, "perf-record", f["seconds"] + 120, check=False)
        perf = dict(argv=argv, exit_status=code, seconds=round(time.monotonic() - started, 3),
                    log=record_log[-2000:], targets={str(k): v for k, v in targets.items()},
                    data_bytes=data.stat().st_size if data.exists() else None)
        r["perf"] = perf
        try:
            self.cmd.wait(proc, f["load_seconds"] + 120)
        except Failure:
            self.stop(proc, signal.SIGKILL)
            raise Failure(f"the flamegraph load outlived {f['load_seconds'] + 120} s")
        summary = json.loads(output.read_text())
        problems += [f"flamegraph load: {p}" for p in tfs_live.check_load(summary)]
        require(code == 0 and data.exists(), f"perf record failed ({code}): {record_log[-2000:]}")
        script = self.perf_dir / "perf.script"
        with script.open("wb") as destination:
            code, _ = self.cmd.run([self.tool("tfs-test-perf"), "script", "-i", str(data), "-F",
                                    "comm,pid,tid,time,event,ip,sym,dso", "--no-inline"], "perf-script",
                                   PERF_SCRIPT_SECONDS, check=False, stdout=destination)
        self.restore_sysctls()
        require(code == 0, f"perf script failed with status {code}")
        perf["script_bytes"] = script.stat().st_size
        with script.open(errors="replace") as source:
            by_pid = tfs_live.samples_by_pid(source)
        perf["samples_by_pid"] = {str(k): v for k, v in by_pid.items()}
        commands = [targets[p] for p in targets if by_pid.get(p)]
        folded = directory / f"{self.variant}.folded"
        with folded.open("wb") as destination:
            self.cmd.run([self.tool("tfs-test-collapse-perf"), str(script)], "collapse-perf", FLAME_TOOL_SECONDS,
                         stdout=destination)
        svg = directory / f"{self.variant}.svg"
        with svg.open("wb") as destination:
            self.cmd.run([self.tool("tfs-test-flamegraph"), "--title",
                          f"TensorFlow Serving {self.variant} ({f['event']} {f['frequency']} Hz, "
                          f"{f['seconds']} s)", str(folded)], "flamegraph", FLAME_TOOL_SECONDS, stdout=destination)
        analysis = tfs_live.analyze_folded(folded.read_text(errors="replace"), self.variant)
        meta = tfs_live.flame_meta(self.case["owners"], summary, commands, analysis,
                                   perf=dict(perf, folded_bytes=folded.stat().st_size, svg_bytes=svg.stat().st_size))
        save(directory / f"{self.variant}.meta.json", meta)
        found = tfs_live.flame_problems(analysis, self.variant, commands)
        r["flamegraph"] = dict(samples=analysis["samples"], matches=analysis["matches"], commands=commands,
                               problems=found)
        problems += [f"flamegraph: {p}" for p in found]

    def cleanup(self):
        errors = []
        try:
            self.restore_sysctls()
        except Exception as error:
            errors.append("sysctls: " + describe(error))
        super().cleanup()
        if errors:
            self.result["cleanup"]["errors"] += errors
            self.result["cleanup"]["passed"] = False
            self.result["passed"] = False
        self.record["guest_cleanup"] = self.result["cleanup"]
        save(self.case_dir / "case.json", self.record)
        save(self.out / "guest-result.json", self.result)


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--manifest", required=True, type=Path)
    args = parser.parse_args()
    manifest = json.loads(args.manifest.read_text())
    guest = TfsGuest(manifest)

    def interrupted(*_):
        raise TimeoutError("guest case interrupted/deadline")

    handlers = {sig: signal.getsignal(sig) for sig in CANCELLATION_SIGNALS}
    try:
        for sig in handlers:
            signal.signal(sig, interrupted)
        signal.setitimer(signal.ITIMER_REAL, manifest["guest_seconds"])
        try:
            guest.run()
        except BaseException as error:
            guest.result.update(passed=False, error=describe(error), traceback=traceback.format_exc())
            guest.record["problems"].append(describe(error))
            guest.record["passed"] = False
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
            guest.record["passed"] = bool(guest.record["passed"] and guest.result["passed"])
            save_evidence(guest.case_dir / "case.json", guest.record)
            save_evidence(guest.out / "guest-result.json", guest.result)
    finally:
        for sig, handler in handlers.items():
            signal.signal(sig, handler)
    return 0 if guest.result["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
