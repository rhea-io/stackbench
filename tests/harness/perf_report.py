"""The report of the profile points (--profile-point; load.Sweep, profiling.WindowProfile) of one case:

    cd tests && python3 -m harness.perf_report OUT/cases/<name> [--window W] [--json FILE] [--unclassified FILE]
        [--top N]
    cd tests && python3 -m harness.perf_report --rules

one report per profile point (window W's alone with --window; --json writes the list of them,
--unclassified {window: its unclassified symbols}). It reads the case's case.json, measure.json
(results.profiles: each window's point record and its perf record) and each profile's files in
cases/<name>/<perf record's directory>/:
  perf-report.txt   perf report --stdio --no-children -g none -n --sort dso,sym: self samples per
                    shared object and symbol of the sampled owner's CPU (owner 0's, or the one the
                    plugin chose: the perf record's owner and choice) over the record's 10 s inside the
                    load loop (parse_report()): of cycles where the guest had a hardware PMU, else
                    of cpu-clock (the perf record's `pmu` and `event_fallback` say which; the report
                    labels a fallback)
  perf-threads.txt  the same per thread (--sort pid; parse_threads())
  perf-stat.csv     perf stat -A -a -C <owner CPUs> -I 1000 -x , of instructions and cycles
                    (parse_stat()), with --profile-counters misses also of the front end's and the data
                    side's misses (profiling.MISS_EVENTS, as the perf record's `misses` names them)
  perf-misses-report.txt, perf-misses.data.gz, perf-probe.csv   with --profile-counters misses: the
                    misses sampled per symbol after perf stat ended, the record, perf stat's probe of
                    the events; referred to, not read
  perf.data.gz, kallsyms.gz, perf-buildids.txt   the record with its DWARF stack dumps, the guest
                    kernel's symbols and the shared objects perf sampled, for call graphs on demand
                    (the perf record's `rerun`), referred to, not read
and prints:
  (a) where the record is, the samples per thread on the sampled CPU, and how many perf named no
      function for (resolution(); the guest failed the case above UNRESOLVED_LIMIT percent);
  (b) per owner CPU: instructions and cycles per second over perf stat's whole intervals inside
      the load loop (counted_in(); a count perf scaled because it shared counters is marked), and per
      request: over the owner's frames per second of the loop on ntcp (its own-flow frames received
      in the window: received - handed_off + handoffs_received, observe.plausibility()), over its
      share of the window's accepted connections times the completed requests on IX (owner_stats;
      an ESTIMATE, labelled so); unavailable where the guest had no PMU (no perf stat ran) or with
      perf's reason where it could not count them; with --profile-counters misses each miss counter per
      request too, every counter counted on every owner and none multiplexed (else the report fails), and
      each event perf counted as a substitute named; on ntcp also each owner's shim counts over the whole
      window (shim_counts(): run_ns, spin_ns, wait_ns, work_ns = run_ns - spin_ns, the spin share), which
      tell how much of the owner's cycles went to busy-polling with nothing ready;
  (c) the samples per group (classify()), each with its hottest symbols and its share of the event
      (`percent`: the sum of its rows' perf report overhead, weighted by each sample's period, cycles
      or nanoseconds, so a sampling period perf adapted does not skew it; rounded per row);
  (d) the UNCLASSIFIED_TOP hottest symbols no rule classifies, with their share and shared object
      (also a JSON list, --unclassified FILE): what the rules should name next.

Classification (classify(), RULES): the first rule that matches a sample's shared object (dso) and
symbol names its group; a sample no rule matches is `unclassified`, a group of its own that no
other absorbs. The rules use symbol names and shared objects only: the release builds keep
symbol tables (.symtab) but no DWARF line tables, so no source file is known per sample. perf
6.12 demangles C++ but leaves Rust's v0 names mangled (_R...), whose crate roots
(C[s<disambiguator>_]<length><name>, rust_crates()) say which crate a function is of: the first
ntcp crate among them (a generic of core or alloc over an ntcp type counts for that crate).
Inlined code counts for the function it was inlined into: DPDK's mempool and mbuf fast paths
(rte_mempool_get_bulk, rte_pktmbuf_free) inlined into the mlx5 PMD's burst functions or into a
stack's own count for those, not for `dpdk-eal-mempool`.
Every stack:
  kernel            perf's [k] samples (the guest kernel and its modules)
  libc              libc, libm, ld-linux, libstdc++, libgcc_s, libatomic, jemalloc (the C and C++
                    runtime and mtd's allocator) and the vDSO
  dpdk-mlx5         the mlx5 PMD: librte_net_mlx5, librte_common_mlx5 and rdma-core's libmlx5 and
                    libibverbs; in a static DPDK its functions [_]mlx5*, rxq_*, txq_*, mprq_*
  dpdk-eal-mempool  every other DPDK library (EAL, mempool, mbuf, ring, ethdev, ...): librte_*;
                    in a static DPDK (or a DPDK inline function a stack's object keeps out of line)
                    [_]rte_*, eal_*, malloc_heap_*, malloc_elem_*, common_ring_*, bucket_*
  socket-mux        frameworks/socket-mux and frameworks/stack-executor: mux_*, stack_*,
                    native_entry, run_entry, root_run, worker_run, local_free, local_key_init,
                    construct_argv, pin_control_thread, thread_cleanup, cleanup_init
  mtd               the benchmark (benchmarks/masstree): C++ functions (demangled, or _Z...) of the
                    server's executable, its C clp.c functions (Clp_*, next_argument, ...) and
                    masstree_*, main, _start
ntcp (all in the server's executable: ntcp, its shim and DPDK link statically):
  ntcp-io-dpdk      ntcp's DPDK adapter: crate ntcp_io_dpdk (native.rs, host.rs, ...) and its C
                    shim.c (ntcp_dpdk_*, external_free; e.g. ntcp_dpdk_receive copies each RX frame
                    out of its mbuf chain, TX copies into a fresh mbuf)
  ntcp-mux          the shim (stacks/ntcp): crate ntcp_mux and its C ABI ntcp_mux_*
  ntcp-core         every other ntcp crate (ntcp, ntcp_native, ntcp_host, ntcp_path, ntcp_arp,
                    ntcp_ip*, ntcp_buffer, ntcp_io, ...)
  rust-std          Rust functions of no ntcp crate: std, core, alloc, compiler_builtins and the
                    crates.io dependencies, monomorphized over no ntcp type
IX (IX, its sockets and libix link into the server's executable, DPDK is shared):
  ix-dpdk           IX's DPDK glue: dp/core/dpdk.c and ethqueue.c (dpdk_init, eth_rx_poll,
                    eth_rx_idle_wait, eth_tx_xmit, eth_send, eth_process_*)
  ix-core           lwIP and IX's dataplane (dp/net, dp/lwip, dp/core but dpdk.c and ethqueue.c),
                    its socket layer (sockets/) and libix: tcp_*, pbuf_*, ip_*, arp_*, ix_*,
                    kern_sys_*, bsys_*, on_*, timer_*, eth_fg_*, ... (IX_CORE)

Standard library only.
"""
import argparse
from dataclasses import dataclass
import json
from pathlib import Path
import re
import sys

KERNEL, LIBC, MLX5, EAL, MUX, APP = "kernel", "libc", "dpdk-mlx5", "dpdk-eal-mempool", "socket-mux", "mtd"
NTCP_IO_DPDK, NTCP_MUX, NTCP_CORE, RUST_STD = "ntcp-io-dpdk", "ntcp-mux", "ntcp-core", "rust-std"
IX_DPDK, IX_CORE = "ix-dpdk", "ix-core"
UNCLASSIFIED = "unclassified"
# Each stack's groups in report order (unclassified last).
GROUPS = {
    "ntcp": (NTCP_CORE, NTCP_MUX, MUX, NTCP_IO_DPDK, MLX5, EAL, APP, RUST_STD, LIBC, KERNEL, UNCLASSIFIED),
    "ix": (IX_CORE, MUX, IX_DPDK, MLX5, EAL, APP, LIBC, KERNEL, UNCLASSIFIED),
}
# perf's names of the guest kernel's shared objects (the kernel's and its modules'), beside its [k] mark;
# not perf's user-space pseudo-objects.
KERNEL_DSO = re.compile(r"^\[(?!(vdso|vsyscall|unknown|heap|stack|anon)\])[a-z0-9_.]+\]$")


@dataclass(frozen=True)
class Rule:
    """A sample of shared object `dso` (a pattern; None: any; APP_DSO: the server's executable) whose
    symbol matches `symbol` (None: any) is of `group` (the group "<rust crate>": rust_group());
    `why` says what the rule stands for."""
    group: str
    dso: str = None
    symbol: str = None
    why: str = ""


APP_DSO = "<server executable>"
NTCP_CRATE = re.compile(r"^ntcp(_[a-z0-9_]+)?$")
# A Rust v0 symbol's crate roots: C, an optional disambiguator s<base62>_, the decimal length of
# the crate's name (after which a name starting with a digit or '_' has a '_' of its own).
CRATE_ROOT = re.compile(r"C(?:s[0-9A-Za-z]*_)?(\d+)(_?)")

COMMON = (
    Rule(LIBC, dso=r"^(libc|libm|libpthread|librt|libdl|ld-linux[-a-z0-9_]*|libstdc\+\+|libgcc_s|libatomic|"
                   r"libjemalloc)\.so", why="the C and C++ runtime, mtd's allocator"),
    Rule(LIBC, dso=r"^\[vdso\]$", why="the vDSO (clock_gettime)"),
    Rule(MLX5, dso=r"^(librte_(net|common)_mlx5|libmlx5|libibverbs)\.so", why="the mlx5 PMD and its rdma-core"),
    Rule(EAL, dso=r"^librte_", why="every other DPDK library"),
)
STATIC_DPDK = (
    Rule(MLX5, APP_DSO, r"^_*(mlx5|rxq_|txq_|mprq_)", "the mlx5 PMD (drivers/net/mlx5, drivers/common/mlx5)"),
    Rule(EAL, APP_DSO, r"^_*(rte_|eal_|malloc_heap_|malloc_elem_|common_ring_|bucket_)",
         "EAL, mempool, mbuf and the other DPDK libraries"),
)
SOCKET_MUX = Rule(MUX, APP_DSO, r"^(mux_\w+|stack_(worker|workers|controller|exec)\w*|native_entry|run_entry|root_run|"
                                r"worker_run|local_free|local_key_init|construct_argv|pin_control_thread|"
                                r"thread_cleanup|cleanup_init)(\.\w+)*$",
                  "frameworks/socket-mux, frameworks/stack-executor")
MTD = (
    Rule(APP, APP_DSO, r"^(_Z|.*(::|\())", "C++ (benchmarks/masstree; a Rust name is not demangled)"),
    Rule(APP, APP_DSO, r"^(Clp_\w+|next_argument|ambiguity_error|compare_options|decode_utf8|encode_utf8|"
                       r"build_string_grow|find_prefix_opt|find_short|finish_string_list|"
                       r"parse_(bool|int|double|string|string_list)|masstree_\w+|main|_start)(\.\w+)*$",
         "benchmarks/masstree C (clp.c, mtd.cc's extern C)"),
)
IX_DPDK_SYMBOLS = (r"^(dpdk_init|eth_rx_poll|eth_rx_idle_wait|eth_tx_xmit|eth_send|eth_process_(poll|recv|recv_queue|"
                   r"send))(\.\w+)*$")
IX_CORE_SYMBOLS = (r"^(tcp_\w+|tcpip_\w+|pbuf_\w+|ip_\w+|ip4_\w+|arp_\w+|icmp_\w+|udp_\w+|inet_chksum\w*|lwip_\w+|"
                   r"calculate_pesudo_chksum|eth_input|eth_fg_\w+|eth_recv_\w+|query_reta|\w*transition_handler_\w+|"
                   r"migrate_\w+|init_migration_cpu|queue_from_fg|enqueue|timer_\w+|__timer_\w+|utimer_\w+|"
                   r"generic_handler|kern_sys_\w+|bsys_\w+|on_\w+|ix_\w+|mem_\w+|__mem_\w+|mempool_\w+|memp_\w+|"
                   r"page_\w+|__page_\w+|cpu_\w+|spin_(un)?lock|sys_now|sys_timer_init|syscall_\w+|cp_\w+|cfg_init|"
                   r"init_\w+|net_\w+|alloc_fd|free_fd|alloc_port|_?free_port|recycle_port_hint|send_pending_pkt|"
                   r"listen_chain_\w+|logk|pcb_remove_called_from_timer|allocate_send_buf|get_msecs|start_cpu|"
                   r"register_signal|sigbus_error|udp_user_addr_free_callback|parse_(arp|batch|cpu|devices|"
                   r"gateway_addr|host_addr|loader_path|maximum_flow|mtu|recv_buffer|rx_descriptor|send_buffer|"
                   r"target_hint\w*|timestamp|tx_descriptor))(\.\w+)*$")
RULES = {
    "ntcp": COMMON + (
        Rule(NTCP_IO_DPDK, APP_DSO, r"^(ntcp_dpdk_\w+|external_free)(\.\w+)*$",
             "crates/io/ntcp-io-dpdk/src/shim.c"),
        Rule(NTCP_MUX, APP_DSO, r"^ntcp_mux_\w+$", "the shim's C ABI (stacks/ntcp, crate ntcp_mux)"),
        Rule("<rust crate>", APP_DSO, r"^_R", "Rust v0: by its first ntcp crate (RUST_CRATES), else rust-std"),
        SOCKET_MUX, *STATIC_DPDK, *MTD),
    "ix": COMMON + (
        Rule(IX_DPDK, APP_DSO, IX_DPDK_SYMBOLS, "stacks/ix/dp/core/dpdk.c, ethqueue.c"),
        SOCKET_MUX, *STATIC_DPDK, *MTD,
        Rule(IX_CORE, APP_DSO, IX_CORE_SYMBOLS, "stacks/ix dp/net, dp/lwip, dp/core, sockets, libix")),
}
# ntcp's crates by group; any other crate of NTCP_CRATE is ntcp-core.
RUST_CRATES = {"ntcp_io_dpdk": NTCP_IO_DPDK, "ntcp_mux": NTCP_MUX}


def rust_crates(symbol):
    """The crates a Rust v0 symbol names, in order (crate roots: CRATE_ROOT and that many characters)."""
    found, at = [], 0
    while True:
        match = CRATE_ROOT.search(symbol, at)
        if match is None:
            return found
        length, start = int(match.group(1)), match.end()
        name = symbol[start:start + length]
        if len(name) == length and re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", name):
            found.append(name)
            at = start + length
        else:
            at = match.start() + 1


def rust_group(symbol):
    for crate in rust_crates(symbol):
        if NTCP_CRATE.match(crate):
            return RUST_CRATES.get(crate, NTCP_CORE)
    return RUST_STD


def classify(stack, executable, dso, kernel, symbol):
    """The group of a sample of `dso` and `symbol` (`kernel`: perf's [k] mark) on `stack` (RULES),
    `executable` the server's executable name; UNCLASSIFIED where no rule matches."""
    if kernel or KERNEL_DSO.match(dso):
        return KERNEL
    for rule in RULES[stack]:
        if rule.dso == APP_DSO:
            if dso != executable:
                continue
        elif rule.dso is not None and not re.search(rule.dso, dso):
            continue
        if rule.symbol is not None and not re.search(rule.symbol, symbol):
            continue
        return rust_group(symbol) if rule.group == "<rust crate>" else rule.group
    return UNCLASSIFIED


# -- perf's text --------------------------------------------------------------

class ReportError(ValueError):
    pass


def require(value, message):
    if not value:
        raise ReportError(message)


SAMPLES = re.compile(r"^# Samples: (\d+)([KMG]?)\s+of event '([^']+)'")
LOST = re.compile(r"^# Total Lost Samples: (\d+)\s*$", re.M)
# perf's symbol of a sample whose address no symbol table names.
UNRESOLVED = re.compile(r"^0x[0-9a-f]+$")
# The most of the samples (percent, period-weighted) perf may name no function for: with the kernel's
# symbols readable it named all but 0.05% (masstree-linux mtd; a stripped git beside it) and 0.11% (a
# Python process; the vDSO, which has no .symtab), without them it named none of the kernel's, 87.9%
# and 1.7% of those records' samples (perf 6.12.58 on the build host, fixtures/perf/).
UNRESOLVED_LIMIT = 1.0
# How many unclassified symbols the report lists.
UNCLASSIFIED_TOP = 50
ROW = re.compile(r"^\s*(\d+\.\d+)%\s+(\d+)\s+(\S+)\s+\[(.)\]\s(.*?)\s*$")
THREAD = re.compile(r"^\s*(\d+\.\d+)%\s+(\d+)\s+(\d+):(.*?)\s*$")
SCALE = {"": 1, "K": 1000, "M": 1000 ** 2, "G": 1000 ** 3}


def header(lines):
    """perf report's sample count (scaled: 12K) and event."""
    for line in lines:
        match = SAMPLES.match(line)
        if match:
            return int(match.group(1)) * SCALE[match.group(2)], match.group(2), match.group(3)
    raise ReportError("perf report has no '# Samples: N of event' line")


def check_total(total, scaled, rows, what):
    require(rows, f"{what}: no samples")
    counted = sum(row["samples"] for row in rows)
    unit = SCALE[scaled[1]]
    require(abs(counted - scaled[0]) < unit, f"{what}: its rows count {counted} samples, its header {scaled[0]}")
    return counted


def parse_report(text):
    """perf report --stdio -n --sort dso,sym (-g none): {event, samples, rows: [{percent, samples, dso,
    kernel, symbol}]}; samples is the rows' sum, which the header's (perhaps scaled) count must agree with."""
    lines = text.splitlines()
    total = header(lines)
    rows = []
    for line in lines:
        if not line.strip() or line.startswith("#"):
            continue
        match = ROW.match(line)
        require(match, f"perf report: unreadable row {line[:200]!r}")
        rows.append(dict(percent=float(match.group(1)), samples=int(match.group(2)), dso=match.group(3),
                         kernel=match.group(4) == "k", symbol=match.group(5)))
    lost = LOST.search(text)
    return dict(event=total[2], samples=check_total(total[0], total[:2], rows, "perf report"), rows=rows,
                lost=int(lost.group(1)) if lost else None)


def resolution(rows):
    """The share of perf report's `rows` (parse_report()) whose symbol perf could not name (UNRESOLVED):
    {unresolved_percent, unresolved_samples, unresolved_by_dso: {dso: percent}, limit_percent}."""
    by_dso = {}
    for row in rows:
        if UNRESOLVED.match(row["symbol"]):
            by_dso[row["dso"]] = by_dso.get(row["dso"], 0.0) + row["percent"]
    return dict(unresolved_percent=round(sum(by_dso.values(), 0.0), 2),
                unresolved_samples=sum(row["samples"] for row in rows if UNRESOLVED.match(row["symbol"])),
                unresolved_by_dso={dso: round(percent, 2) for dso, percent in sorted(by_dso.items(),
                                                                                     key=lambda item: -item[1])},
                limit_percent=UNRESOLVED_LIMIT)


def parse_threads(text):
    """perf report --stdio -n --sort pid: {event, samples, threads: [{percent, samples, tid, comm}]}."""
    lines = text.splitlines()
    total = header(lines)
    rows = []
    for line in lines:
        if not line.strip() or line.startswith("#"):
            continue
        match = THREAD.match(line)
        require(match, f"perf report --sort pid: unreadable row {line[:200]!r}")
        rows.append(dict(percent=float(match.group(1)), samples=int(match.group(2)), tid=int(match.group(3)),
                         comm=match.group(4)))
    return dict(event=total[2], samples=check_total(total[0], total[:2], rows, "perf report --sort pid"),
                threads=rows)


# The PMU perf stat 6.12 names after a generic hardware-cache event it counts on more than one way
# ("L1-icache-load-misses [cpu]" in the data1 guest's -A -I output, not in its plain output).
STAT_PMU = re.compile(r" \[[a-z0-9_]+\]$")


def stat_event(name):
    """The event perf stat prints as `name`, without a STAT_PMU suffix."""
    return STAT_PMU.sub("", name)


def parse_stat(text):
    """perf stat -A -I <ms> -x , output: {cpu: {event (stat_event()): [(seconds since its start, count or None,
    why None, percent of the interval it was counted)]}}, each list in time order (an interval ends at its time,
    begins at the one before or at 0; below 100 percent perf multiplexed the counter and scaled its count)."""
    found = {}
    for line in text.splitlines():
        if not line.strip() or line.startswith("#"):
            continue
        fields = line.split(",")
        require(len(fields) >= 7 and re.fullmatch(r"CPU\d+", fields[1]),
                f"perf stat: not an -A -I -x , row: {line[:200]!r}")
        time, cpu, value, share = float(fields[0]), int(fields[1][3:]), fields[2], float(fields[6])
        event = stat_event(fields[4])
        count, why = (int(value), None) if re.fullmatch(r"\d+", value) else (None, value)
        found.setdefault(cpu, {}).setdefault(event, []).append((time, count, why, share))
    require(found, "perf stat: no counts")
    return found


def counted_in(stat, started, start, end):
    """Per CPU and event, the counts of perf stat's intervals wholly inside [start, end] (CLOCK_REALTIME;
    perf stat started at `started`): {cpu: {event: {count, seconds, intervals[, multiplexed: the least percent
    of an interval it was counted]} or {unavailable: why}}}."""
    result = {}
    for cpu, events in stat.items():
        for event, rows in events.items():
            inside, previous = [], 0.0
            for time, count, why, share in rows:
                if started + previous >= start and started + time <= end:
                    inside.append((time - previous, count, why, share))
                previous = time
            if not inside:
                entry = dict(unavailable="no whole interval inside the load loop")
            elif any(count is None for _, count, _, _ in inside):
                entry = dict(unavailable=next(why for _, count, why, _ in inside if count is None))
            else:
                entry = dict(count=sum(count for _, count, _, _ in inside),
                             seconds=round(sum(seconds for seconds, _, _, _ in inside), 6), intervals=len(inside))
                least = min(share for _, _, _, share in inside)
                if least < 100:
                    entry["multiplexed"] = least
            result.setdefault(cpu, {})[event] = entry
    return result


# -- the report ---------------------------------------------------------------

def read_json(path):
    try:
        return json.loads(Path(path).read_text())
    except (OSError, ValueError) as error:
        raise ReportError(f"{path}: {error}") from None


def owner_requests(stack, point):
    """Per owner (str) its requests of the window, how they were counted and whether it is an estimate:
    ntcp: its own-flow frames received (the NtcpCounters' plausibility); IX: completed x its share of the
    accepted connections (owner_stats)."""
    completed = point["completed"]
    if stack == "ntcp":
        rows = point["stack"]["plausibility"]["owners"]
        frames = {owner: row["own_flow_frames"] for owner, row in rows.items()}
        require(all(type(n) is int for n in frames.values()), f"ntcp owners without frames: {frames}")
        return {owner: dict(requests=n, basis="own-flow frames received", estimate=False) for owner, n in
                frames.items()}
    stats = point.get("owner_stats") or {}
    require(stats.get("owners"), f"{stack}: the window has no owner statistics ({stats.get('unknown')})")
    accepted = {owner: row["accepted"] for owner, row in stats["owners"].items()}
    total = sum(accepted.values())
    require(total > 0, f"{stack}: no connection accepted in the window")
    return {owner: dict(requests=completed * n / total, basis=f"completed x accepted share ({n}/{total})",
                        estimate=True) for owner, n in accepted.items()}


# An ntcp owner's shim counts (launch/stacks/native.py NTCP_SHIM_COUNTS) a report gives beside its counters.
SHIM_TIMES = ("run_ns", "spin_ns", "wait_ns")


def shim_counts(stack, point):
    """{owner: {run_ns, spin_ns, wait_ns, work_ns, spin_share}} of an ntcp window's point record: each owner's
    shim counts over the window (observe.cost()'s parts), None for an owner without them; {} on another stack."""
    if stack != "ntcp":
        return {}
    owners = (point.get("stack") or {}).get("owners") or {}
    found = {}
    for owner, record in owners.items():
        shim = (record or {}).get("shim") or {}
        if not all(type(shim.get(name)) is int for name in SHIM_TIMES):
            found[owner] = None
            continue
        times = {name: shim[name] for name in SHIM_TIMES}
        found[owner] = dict(times, work_ns=times["run_ns"] - times["spin_ns"],
                            spin_share=round(times["spin_ns"] / times["run_ns"], 4) if times["run_ns"] else None)
    return found


def windows(case_dir):
    """The windows of the case's profile points (results.profiles) with a perf record, in order."""
    measure = read_json(Path(case_dir) / "measure.json")
    return [profile["window"] for profile in measure.get("results", {}).get("profiles") or [] if profile.get("perf")]


def build(case_dir, top=8, window=None):
    """The report of the profile point of the case at `case_dir` whose window is `window` (None: the case's
    only one), as a dict."""
    case_dir = Path(case_dir)
    case, measure = read_json(case_dir / "case.json"), read_json(case_dir / "measure.json")
    stack = case["stack"]
    require(stack in RULES, f"no classification rules for stack {stack!r} (rules: {', '.join(RULES)})")
    profiles = [profile for profile in measure.get("results", {}).get("profiles") or [] if profile.get("perf")]
    require(profiles, f"{case_dir}: measure.json has no profile point with its perf record")
    named = [profile["window"] for profile in profiles]
    require(window is not None or len(profiles) == 1,
            f"{case_dir}: profile points of windows {', '.join(named)}: name one")
    require(window is None or window in named, f"{case_dir}: no profile point of window {window!r} "
            f"(windows: {', '.join(named)})")
    profile = profiles[0] if window is None else profiles[named.index(window)]
    perf, point = profile["perf"], profile["record"]
    directory = case_dir / perf["directory"]
    files = {name: directory / file for name, file in perf["files"].items()}
    report = parse_report(files["report"].read_text())
    require(report["event"].split(":")[0] == perf["event"],
            f"perf report's samples are of {report['event']!r}, the profile recorded {perf['event']!r}")
    pmu, fallback = perf["pmu"], perf["event_fallback"]
    require(fallback is not pmu["available"], f"the profile's event_fallback {fallback} beside its PMU {pmu}")
    threads = parse_threads(files["threads"].read_text())
    loop = perf["loop"]
    seconds = loop["end"] - loop["start"]
    require(("stat" in files) is pmu["available"], f"the profile's files {sorted(files)} beside its PMU {pmu}")
    counts = counted_in(parse_stat(files["stat"].read_text()), perf["stat_started"], loop["start"],
                        loop["end"]) if "stat" in files else {}
    groups = {group: dict(samples=0, percent=0.0, symbols=[]) for group in GROUPS[stack]}
    unclassified = []
    for row in report["rows"]:
        group = classify(stack, perf["executable"], row["dso"], row["kernel"], row["symbol"])
        groups[group]["samples"] += row["samples"]
        groups[group]["percent"] += row["percent"]
        groups[group]["symbols"].append(dict(samples=row["samples"], dso=row["dso"], symbol=row["symbol"]))
        if group == UNCLASSIFIED:
            unclassified.append(dict(percent=row["percent"], samples=row["samples"], dso=row["dso"],
                                     symbol=row["symbol"]))
    for entry in groups.values():
        entry["percent"] = round(entry["percent"], 2)
        entry["symbols"] = sorted(entry["symbols"], key=lambda s: -s["samples"])[:top]
    unclassified = sorted(unclassified, key=lambda s: (-s["percent"], -s["samples"]))[:UNCLASSIFIED_TOP]
    requests = owner_requests(stack, point)
    shims = shim_counts(stack, point)
    owners = {}
    for owner, cpu in enumerate(perf["owner_cpus"]):
        events = counts.get(cpu, {})
        row = dict(cpu=cpu, **requests.get(str(owner), dict(requests=None, basis="no count", estimate=False)))
        rate = row["requests"] / seconds if row["requests"] else None
        for event in perf["counters"]:
            entry = events.get(event, dict(unavailable="not counted"))
            row[event] = entry
            if "count" in entry and rate:
                row[f"{event}_per_second"] = round(entry["count"] / entry["seconds"])
                row[f"{event}_per_request"] = round(entry["count"] / entry["seconds"] / rate, 1)
        if all("count" in row[e] for e in ("instructions", "cycles")) and row["cycles"]["count"]:
            row["ipc"] = round(row["instructions"]["count"] / row["cycles"]["count"], 3)
        if not pmu["available"]:
            row["counters_unavailable"] = f"the guest has no PMU (no {pmu['device']})"
        if stack == "ntcp":
            row["shim"] = shims.get(str(owner))
        owners[str(owner)] = row
    misses = perf.get("misses")
    if misses:
        # --profile-counters misses: every owner's counters counted, none multiplexed (the guest checked each
        # interval; this checks those inside the loop again)
        for owner, row in owners.items():
            for event in perf["counters"]:
                require("count" in row[event], f"owner {owner} (CPU {row['cpu']}): perf stat did not count {event} "
                        f"in the load loop: {row[event].get('unavailable')}")
                require("multiplexed" not in row[event], f"owner {owner} (CPU {row['cpu']}): perf stat multiplexed "
                        f"{event} (counted {row[event].get('multiplexed')}% of an interval)")
        misses = dict(events=misses["events"], substitutions=misses["substitutions"],
                      stat_seconds=misses["stat_seconds"], intervals=min(row[e]["intervals"] for row in owners.values()
                                                                        for e in perf["counters"]),
                      sampled=dict(cpu=misses["cpu"], events=list(misses["totals"]), totals=misses["totals"],
                                   frequency=misses["frequency"], record_seconds=misses["record_seconds"],
                                   report=str(directory / misses["files"]["misses_report"]),
                                   data=str(directory / misses["files"]["misses_data"])))
    build_record = case.get("build") or {}
    return dict(case=case["name"], stack=stack, build_type=build_record.get("requested"),
                profile_point=f"{profile['workload']}:{profile['point']}", window=profile["window"],
                deviations=[d for d in measure["results"].get("deviations") or [] if d.get("window") == profile["window"]],
                point=dict(offered_rate=point.get("offered_rate"), throughput_rps=point["throughput_rps"],
                           completed=point["completed"], p99_us=point["p99_us"], valid=point["valid"],
                           connections=point["connections"], mode=point.get("mode"),
                           concurrency=point.get("concurrency"), client_bound=point.get("client_bound")),
                loop=dict(loop, seconds=round(seconds, 6)), sampled=dict(owner=perf["owner"], cpu=perf["cpu"],
                event=perf["event"], fallback=fallback, pmu=pmu, frequency=perf["frequency"],
                call_graph=perf["call_graph"], record_seconds=perf["record_seconds"], samples=report["samples"],
                lost=report["lost"], data=str(files["data"]), kallsyms=str(files["kallsyms"]),
                objects=str(files["objects"]), rerun=perf["rerun"]),
                resolution=dict(resolution(report["rows"]), **perf["checks"]),
                threads=threads["threads"], owners=owners, groups=groups, unclassified=unclassified,
                **({} if misses is None else dict(misses=misses)),
                notes=["groups by symbol name and shared object (no DWARF line tables in a release build)",
                       f"self samples of a bounded record ({perf['record_seconds']} s inside the load loop); call "
                       f"graphs on demand: in {directory}, {perf['rerun']}",
                       "inlined DPDK mempool/mbuf code counts for the function it was inlined into",
                       "a group's % is its share of the event (perf report's period-weighted overhead), its samples "
                       "the sample count",
                       "per-request counts: perf stat's whole intervals in the load loop as a rate, over the "
                       "owner's requests per second of the loop"]
                + ([f"FALLBACK: the guest had no hardware PMU (no {pmu['device']}): samples are cpu-clock "
                    "(hrtimer) ticks, not cycles, and the counters are unavailable"] if fallback else [])
                + ([f"misses (--profile-counters misses): perf stat counted every counter on every owner over the "
                    f"window's first {misses['stat_seconds']} s ({misses['intervals']} whole intervals in the load "
                    f"loop), each 100% of every interval; then a record sampled the misses per symbol on every "
                    f"owner's CPU (no counter shared with perf stat): {misses['sampled']['report']} is CPU "
                    f"{misses['sampled']['cpu']}'s"] if misses else [])
                + [f"SUBSTITUTED: the guest's PMU does not support {event}; counted as {counted} instead"
                   for event, counted in (misses or {}).get("substitutions", {}).items()]
                + (["IX requests per owner are an ESTIMATE: completed x the owner's share of accepted connections"]
                   if stack == "ix" else
                   ["ntcp requests per owner are its own-flow frames received (requests and their ACKs alike)",
                    "ntcp shim counts are the whole window's (the record samples 10 s of it): spin_ns is the run "
                    "time inside epoll_waits that found nothing ready, work_ns = run_ns - spin_ns"]))


def text(result):
    lines = [f"{result['case']}: profile point {result['profile_point']} ({result['window']}), stack {result['stack']}, "
             f"build type {result['build_type']}",
             f"  point: offered {result['point']['offered_rate']} rps, achieved {result['point']['throughput_rps']:.1f} "
             f"rps, {result['point']['completed']} completed, p99 {result['point']['p99_us']} us, "
             f"{result['point']['connections']} connections, valid {result['point']['valid']}; load loop "
             f"{result['loop']['seconds']:.3f} s"
             + ("; CLIENT-BOUND (a load CPU busy beyond the observer's bound: the point measures the client too)"
                if result["point"]["client_bound"] else ""),
             "  deviations of the window: " + ("; ".join(
                 f"{d.get('kind')} ({', '.join(f'{k}={v}' for k, v in d.items() if k not in ('window', 'kind'))[:300]})"
                 for d in result["deviations"]) or "none")]
    s = result["sampled"]
    event = (f"{s['event']} (FALLBACK: the guest has no PMU)" if s["fallback"] else
             f"{s['event']} (hardware, guest PMU {s['pmu']['name']})")
    r = result["resolution"]
    lines += [f"(a) owner {s['owner']} on CPU {s['cpu']}: {s['samples']} samples of {event} at {s['frequency']} Hz "
              f"over {s['record_seconds']} s, {s['lost']} lost, {s['call_graph']} call graphs kept: {s['data']}",
              "    threads on that CPU: " + ", ".join(f"{t['comm']}/{t['tid']} {t['samples']} ({t['percent']}%)"
                                                     for t in result["threads"]),
              f"    symbols: {r['unresolved_percent']}% of the samples unresolved (at most {r['limit_percent']}%"
              + (", ABOVE THE LIMIT)" if r["unresolved_percent"] > r["limit_percent"] else ")")
              + (f": {', '.join(f'{dso} {p}%' for dso, p in r['unresolved_by_dso'].items())}"
                 if r["unresolved_by_dso"] else "")
              + f"; kernel symbols {r['kernel_symbols']}, executable sections {', '.join(r['sections'])}"]
    lines.append("(b) owner  cpu  instr/s        cycles/s       IPC    requests        instr/req  cycles/req  basis")
    for owner, row in result["owners"].items():
        if "instructions_per_second" in row:
            lines.append(f"    {owner:>5}  {row['cpu']:>3}  {row['instructions_per_second']:>13,}  "
                         f"{row['cycles_per_second']:>13,}  {row.get('ipc', 0):>5}  {row['requests']:>14,.1f}  "
                         f"{row['instructions_per_request']:>9,}  {row['cycles_per_request']:>10,}  {row['basis']}"
                         + (" [ESTIMATE]" if row["estimate"] else "")
                         + "".join(f" [{e} MULTIPLEXED: counted {row[e]['multiplexed']}% of the time, scaled]"
                                   for e in ("instructions", "cycles") if "multiplexed" in row[e]))
        else:
            why = row.get("counters_unavailable") or "; ".join(
                f"{e}: {row[e].get('unavailable')}" for e in ("instructions", "cycles") if "unavailable" in row[e])
            lines.append(f"    {owner:>5}  {row['cpu']:>3}  counters unavailable ({why}); requests {row['requests']} "
                         f"({row['basis']})")
    misses = result.get("misses")
    if misses:
        names = [event["counted"] for event in misses["events"]]
        lines.append("    misses per request (perf stat, not multiplexed): owner  cpu  " + "  ".join(
            f"{event['counted']}" + (f" (for {event['event']})" if event["substitute"] else "")
            for event in misses["events"]))
        for owner, row in result["owners"].items():
            lines.append(f"    {owner:>5}  {row['cpu']:>3}  " + "  ".join(
                f"{name}={row.get(f'{name}_per_request')}" for name in names))
        sampled = misses["sampled"]
        lines.append(f"    misses per symbol: CPU {sampled['cpu']}'s samples of {', '.join(sampled['events'])} "
                     f"({sampled['record_seconds']} s at {sampled['frequency']} Hz each) in {sampled['report']}")
    shims = [(owner, row["shim"]) for owner, row in result["owners"].items() if "shim" in row]
    if shims:
        lines.append("    owner  shim run_ns      spin_ns         wait_ns         work_ns         spin share")
        for owner, shim in shims:
            lines.append(f"    {owner:>5}  " + ("shim counts unavailable" if shim is None else
                                                 f"{shim['run_ns']:>15,} {shim['spin_ns']:>15,} {shim['wait_ns']:>15,} "
                                                 f"{shim['work_ns']:>15,} {shim['spin_share']}"))
    lines.append(f"(c) group               samples      %   hottest symbols")
    for group, entry in result["groups"].items():
        hot = "; ".join(f"{sym['symbol'][:70]} {sym['samples']}" for sym in entry["symbols"][:3])
        lines.append(f"    {group:<18} {entry['samples']:>7}  {entry['percent']:>5}   {hot}")
    lines += [f"(d) the {len(result['unclassified'])} hottest unclassified symbols (at most {UNCLASSIFIED_TOP}):",
              "         %  samples  shared object         symbol"]
    for row in result["unclassified"]:
        lines.append(f"    {row['percent']:>6.2f}  {row['samples']:>7}  {row['dso'][:20]:<20}  {row['symbol'][:110]}")
    lines += [f"  note: {note}" for note in result["notes"]]
    return "\n".join(lines)


def rules_text():
    lines = []
    for stack, rules in RULES.items():
        lines.append(f"{stack}: kernel: perf's [k] mark or a [kernel] shared object; then the first rule matching:")
        for rule in rules:
            lines.append(f"  {rule.group:<16} dso {rule.dso or 'any'}; symbol {rule.symbol or 'any'}  ({rule.why})")
        lines.append(f"  {UNCLASSIFIED:<16} anything else")
    return "\n".join(lines)


def main(argv=None):
    parser = argparse.ArgumentParser(prog="python3 -m harness.perf_report",
                                     description="The grouped report of a case's profile point.")
    parser.add_argument("case", nargs="?", type=Path, help="OUT/cases/<name> of a run with --profile-point")
    parser.add_argument("--window", help="the profile point of this window alone (default: every one)")
    parser.add_argument("--json", type=Path, help="also write the reports as a JSON list here")
    parser.add_argument("--unclassified", type=Path,
                        help=f"also write each window's top {UNCLASSIFIED_TOP} unclassified symbols as JSON here")
    parser.add_argument("--top", type=int, default=8, help="hottest symbols kept per group (default 8)")
    parser.add_argument("--rules", action="store_true", help="print the classification rules")
    args = parser.parse_args(argv)
    if args.rules:
        print(rules_text())
        return 0
    if args.case is None:
        parser.error("name a case directory, or --rules")
    try:
        results = [build(args.case, args.top, window) for window in
                   ([args.window] if args.window else windows(args.case) or [None])]
    except (ReportError, OSError, KeyError, TypeError) as error:
        print(f"FAIL: {type(error).__name__}: {error}", file=sys.stderr)
        return 1
    print("\n\n".join(text(result) for result in results))
    if args.json:
        args.json.write_text(json.dumps(results, indent=2) + "\n")
    if args.unclassified:
        args.unclassified.write_text(json.dumps({result["window"]: result["unclassified"] for result in results},
                                                indent=2) + "\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
