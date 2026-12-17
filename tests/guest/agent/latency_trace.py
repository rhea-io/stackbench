"""Guest-side lifecycle for the opt-in latency-breakdown diagnostic
(stacks.LATENCY_BREAKDOWN): initializes the mmap control window, runs the
CO-RE eBPF collector, opens/closes trace windows via load.StackHook (or around
a non-measure client phase), stops the collector cleanly, and runs the offline
5-bucket joiner into latency-breakdown.json.

Standard library only (Python 3.10+); installed into the guest agent beside
case.py by tests/guest/default.nix.
"""
import json
from pathlib import Path
import shutil
from signal import SIGINT, SIGKILL, SIGTERM
import time

import load
from process import Failure, require
import stacks

EBPF_READY_SECONDS = 5.0
EBPF_POLL_SECONDS = 0.1
EBPF_STOP_SECONDS = 10
CTRL_SECONDS = 30
JOIN_SECONDS = 300
TAIL = 4000


def _tail(path, size=TAIL):
    if path is None:
        return ""
    try:
        return Path(path).read_text(errors="replace")[-size:]
    except OSError:
        return ""


class LatencyTraceSession:
    """Manages one case's latency-breakdown trace directory, eBPF collector,
    window transitions, and offline 5-bucket joiner."""

    def __init__(self, system, stack, work_dir, out_dir, trace_tools, server_interface, cpus, port=0,
                 sleep=time.sleep):
        self.system = system
        self.stack = stack
        self.trace_dir = Path(work_dir)
        self.out_dir = Path(out_dir)
        self.trace_tools = Path(trace_tools)
        self.server_interface = server_interface
        self.cpus = sorted(set(cpus))
        self.port = int(port or 0)
        self.sleep = sleep
        self.ebpf_proc = None
        self.ebpf_log = None
        self.window_open = False
        self.finished = False

    def _tool(self, name):
        return str(self.trace_tools / "bin" / name)

    def env_vars(self):
        env = {"STACKBENCH_TRACE_DIR": str(self.trace_dir)}
        if self.stack in stacks.DPDK:
            env["STACKBENCH_DPDK_TRACE"] = "1"
        return env

    def start(self):
        if self.trace_dir.exists():
            shutil.rmtree(self.trace_dir)
        self.trace_dir.mkdir(parents=True, exist_ok=True)

        self.system.run(
            [self._tool("stackbench-trace-ctrl"), "init", str(self.trace_dir)],
            "latency-trace-init",
            CTRL_SECONDS,
            check=True,
        )

        mode = "linux" if self.stack in ("linux", "epoll_uring") else ("afpacket" if self.stack == "gvisor" else "dpdk")
        argv = [
            self._tool("stackbench-ebpf-trace"),
            "--trace-dir", str(self.trace_dir),
            "--mode", mode,
        ]
        if self.cpus:
            argv += ["--cpus", ",".join(str(cpu) for cpu in self.cpus)]
        if mode in ("linux", "afpacket"):
            if self.server_interface:
                argv += ["--iface", str(self.server_interface)]
            if self.port > 0:
                argv += ["--srv-port", str(self.port)]

        proc, log = self.system.start(argv, "latency-trace-ebpf")
        self.ebpf_proc, self.ebpf_log = proc, log

        meta_path = self.trace_dir / "ebpf_meta.json"
        deadline = time.monotonic() + EBPF_READY_SECONDS
        while not meta_path.is_file():
            if proc.poll() is not None:
                require(False, f"stackbench-ebpf-trace exited ({proc.returncode}) before ready: {_tail(log)}")
            require(time.monotonic() < deadline,
                    f"stackbench-ebpf-trace did not write ebpf_meta.json in {EBPF_READY_SECONDS} s: {_tail(log)}")
            self.sleep(EBPF_POLL_SECONDS)

    def open_window(self):
        self.system.run(
            [self._tool("stackbench-trace-ctrl"), "open", str(self.trace_dir)],
            "latency-trace-open",
            CTRL_SECONDS,
            check=True,
        )
        self.window_open = True

    def close_window(self):
        self.system.run(
            [self._tool("stackbench-trace-ctrl"), "close", str(self.trace_dir)],
            "latency-trace-close",
            CTRL_SECONDS,
            check=True,
        )
        self.window_open = False

    def _stop_ebpf(self):
        problems = []
        proc = self.ebpf_proc
        if proc is None:
            return problems
        if proc.poll() is None:
            self.system.signal(proc, SIGINT)
            try:
                code = self.system.wait(proc, EBPF_STOP_SECONDS)
            except Failure:
                problems.append(f"stackbench-ebpf-trace did not exit on SIGINT within {EBPF_STOP_SECONDS} s")
                if proc.poll() is None:
                    self.system.signal(proc, SIGTERM)
                    try:
                        code = self.system.wait(proc, 5)
                    except Failure:
                        self.system.signal(proc, SIGKILL)
                        code = self.system.wait(proc, 5)
                else:
                    code = proc.returncode
        else:
            code = proc.returncode
        if code != 0:
            problems.append(f"stackbench-ebpf-trace exited with status {code}: {_tail(self.ebpf_log)}")
        return problems

    def finish(self):
        if self.finished:
            return None, []
        self.finished = True
        problems = []

        try:
            self.close_window()
        except Exception as error:
            problems.append(f"latency-trace close failed: {error}")

        problems += self._stop_ebpf()

        self.out_dir.mkdir(parents=True, exist_ok=True)
        report_path = self.out_dir / "latency-breakdown.json"
        code, output = self.system.run(
            [
                self._tool("stackbench-trace-join"),
                "--trace-dir", str(self.trace_dir),
                "--stack", str(self.stack),
                "--out", str(report_path),
            ],
            "latency-trace-join",
            JOIN_SECONDS,
            check=False,
        )
        if code != 0:
            problems.append(f"stackbench-trace-join failed ({code}): {output[-TAIL:]}")
            return dict(report=report_path.name, join_status=code), problems
        if not report_path.is_file():
            problems.append(f"stackbench-trace-join did not write {report_path}")
            return dict(report=report_path.name, join_status=code), problems

        report = json.loads(report_path.read_text(encoding="utf-8"))
        meta = report.get("metadata") or {}
        # The buckets partition [t_start, T6] by interval arithmetic: a nonzero error is a joiner bug,
        # never evidence for or against the trace
        err_ns = meta.get("conservation_max_err_ns", 0)
        if err_ns > 0:
            problems.append(f"latency-breakdown joiner arithmetic self-check failed (bucket sum != latency): "
                            f"conservation_max_err_ns {err_ns} > 0")
        # A record BPF or the in-kernel tracer dropped is a sched/irq/softirq span or packet the buckets
        # never see: no breakdown of this cell stands
        for key in ("ebpf_bpf_dropped", "ebpf_records_dropped", "ktrace_records_dropped"):
            if meta.get(key, 0) > 0:
                problems.append(f"latency-breakdown {key} {meta[key]} > 0: the tracer lost records")
        summary = dict(
            report=report_path.name,
            metadata=meta,
            buckets_ns=report.get("buckets_ns"),
            stages_ns=report.get("stages_ns"),
        )
        return summary, problems


class LatencyTraceHook(load.StackHook):
    """load.StackHook that opens/closes the trace ctrl window around each measured window."""

    key = "latency_trace"

    def __init__(self, session):
        self.session = session

    def begin(self, ctx, window):
        self.session.open_window()
        return window

    def end(self, ctx, window, state):
        self.session.close_window()
        return dict(window=state, traced=True), []
