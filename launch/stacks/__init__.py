"""Every network stack the live tests run on: the single source of truth.

Host side (planning): STACKS, supported_owners(), case_kind(), native_owners(),
requirements(), guest_roots(), framework_roots(), kernel_params(),
KNOWN_LIMITATIONS, DIAGNOSTICS (diagnostic(), known_limitations()).
Guest side: roles() (CPU roles of the 17-vCPU guest), native.configure() (a
stack's native configuration, environment and daemon), native.daemon_ready(),
platform (per-stack guest setup). Plugins pass in what is theirs (listen
ports, owner count, the workload REQUIREMENTS they declare) and never decide
any of this themselves.

Standard library only: imported by the host harness and, inside the agent
derivation, by the guest's case phase.
"""

import json
from pathlib import Path

_META = json.loads((Path(__file__).with_name("meta.json")).read_text())
_STACK_META = _META["stacks"]

STACKS = ("linux", "gvisor", "ix", "mtcp", "tas", "caladan", "seastar", "vpp", "iip", "fstack", "demikernel",
          "ntcp")
# Stacks only the launcher (launch) starts: no case of the live tests and no row of the table is of them, so no
# list over STACKS names them. rdma needs an RDMA device on both sides and a client that speaks its wire format.
LAUNCHED = ("rdma",)

# Owner counts a stack serves with. fstack and demikernel have exactly one
# native EAL owner: they serve with one. ntcp's owners share the one server
# address, its flows divided among them by hash (stacks/ntcp), and Linux's
# kernel sockets have no owner limit: both also serve with four. IX gives
# each owner a CPU of its configuration's cpu list (up to CFG_MAX_CPU 128,
# stacks/ix/inc/ix/cfg.h) with a queue pair of its own (dp/core/dpdk.c
# rte_eth_dev_configure, dp/core/init.c init_network_cpu) and the RSS flow
# groups j % owners of 512 (init.c init_fgs): it also serves with four. Every
# other stack serves with one or two.
OWNERS = {stack: tuple(_STACK_META[stack]["owners"]) for stack in STACKS + LAUNCHED}
# Owner counts a stack must refuse when asked: the server itself must fail to
# start with them (a refusal case). A requestable count a stack neither serves
# nor must refuse has no case: a run naming the stack (--backend) with it is
# refused, one of every variant (--all) names it as no case (plan.make_cases).
REFUSES = {stack: (2,) if stack in ("fstack", "demikernel") else () for stack in STACKS}
# Owner counts a matrix may request (--workers).
REQUESTABLE = (1, 2, 4)

# ntcp's owners busy-poll the CPUs they share with the application's other threads (observe.py's colocation).
NTCP_SHARED_CPU_WAKEUPS = ("ntcp's busy-polling owners pay for every wakeup of application threads sharing their "
                           "CPUs (e.g. Manticore's Timer, ~1 wake/request).")
# What every case on a stack records of how the stack works, beside its results.
KNOWN_LIMITATIONS = {stack: () for stack in STACKS} | {
    "ntcp": ("ntcp makes protocol progress (ACKs, retransmits, window updates, timers) only inside calls into the "
             "stack. While an owner thread computes without calling in, these are delayed by the length of that "
             "computation.",
             NTCP_SHARED_CPU_WAKEUPS),
    # stacks/ix: dp/core/syscall.c kern_sys_bpoll (its idle wait commented out), sockets/epoll.c
    # ix_sock_epoll_wait, inc/ix/config.h CONFIG_STATS, inc/ix/tcp_stats.h, frameworks/socket-mux/src
    # backend_context.c mux_context_fini and ix.c mux_fini.
    "ix": ("IX's owners busy-poll and never idle: an epoll_wait or blocking call with nothing ready spins in the "
           "dataplane until it times out, so an owner's CPU is busy whatever its load.",
           "IX makes protocol progress (receive, ACKs, retransmits, timers, transmit) only inside calls into the "
           "stack on the owner's thread. While an owner thread computes without calling in, these are delayed by "
           "the length of that computation.",
           "IX's release build counts nothing of its TCP (CONFIG_STATS 0, NET_STATS_INC a no-op): a case records "
           "no TCP counters of it.",
           "IX closes every connection with a reset and has no write half-close: shutdown() fails with EOPNOTSUPP.",
           "An IX owner index cannot be used again in the same process once its owner ended.",
           "socket-mux's IX mux_fini reports no failure: it returns 0 whatever IX's ending did."),
}

# Diagnostics a run may select (run.py --diagnostic NAME): each a labelled
# change of a stack's native configuration that tests a hypothesis about its
# results, never a baseline. {name: dict(stacks= the stacks it applies to (a
# run with it has no case of another), lifts= the KNOWN_LIMITATIONS it removes,
# what= what it changes and why)}. The name goes into the plan, the manifest,
# every case's case.json and measure.json and summary.json ("diagnostic"; None
# in a run without one), and cases of different diagnostics, or of one and of
# none, are never compared (tests/harness/plan.py one_diagnostic()). A
# diagnostic of the load's client instead (timestamps= the Xylem timestamps it
# takes, tests/harness/load.py TIMESTAMPS) applies to every stack and comes
# only with its own plan option (run.py --measure-client-timestamps), never
# --diagnostic.
NTCP_NO_AUTOCORK = "ntcp-no-autocork"
XYLEM_HARDWARE_TIMESTAMPS = "xylem-hardware-timestamps"
XYLEM_KERNEL_TIMESTAMPS = "xylem-kernel-timestamps"
NTCP_OWNER_RESIDENCE = "ntcp-owner-residence"
DIAGNOSTICS = {
    NTCP_NO_AUTOCORK: dict(
        stacks=("ntcp",), lifts=(),
        what="The ntcp-mux shim's pushes never autocork (its configuration's \"autocorking\": false, ntcp's "
             "tcp.autocorking, Linux's net.ipv4.tcp_autocorking 0): every write call's push sends what the "
             "connection may send at once, instead of holding a small write while an earlier data frame of the "
             "connection is still in the DPDK device: whether autocorking explains part of ntcp's cost or latency. "
             "Compare it only with runs of the same diagnostic."),
    XYLEM_HARDWARE_TIMESTAMPS: dict(
        stacks=STACKS, lifts=(), timestamps="hardware",
        what="Xylem takes every latency from the client NIC's hardware timestamps (switched on for the run) and "
             "splits it into network_server_us (the request leaving the client NIC to the response arriving at it) "
             "and host_stack_us (the client's own stack, wakeup and syscalls): its latencies are of another clock "
             "than any other run's. Compare it only with runs of the same diagnostic."),
    XYLEM_KERNEL_TIMESTAMPS: dict(
        stacks=STACKS, lifts=(), timestamps="kernel",
        what="Xylem takes every latency from the client kernel's software timestamps and splits it into "
             "network_server_us (the client kernel's stack to the driver and back) and host_stack_us (the client's "
             "own syscalls and wakeup): its latencies are of another clock than any other run's. Compare it only "
             "with runs of the same diagnostic."),
    NTCP_OWNER_RESIDENCE: dict(
        stacks=("ntcp",), lifts=(),
        what="Every ntcp-mux owner records how long each request stays in it (its configuration's "
             "\"residence\": true): from the NIC's RX hardware timestamp of the request's last byte, mapped to "
             "CLOCK_MONOTONIC by a per-owner clock calibration, to the drive that emits its response (a lower and an "
             "upper bound, and the write's deferral), split at the drive that picked the request up (pickup wait, "
             "time in the owner), with the responses the owner emitted while it waited, every drive's duration by "
             "kind (idle, rx, flush) and the longest of each per window; per window each owner's M/D/1 p99 beside "
             "the measured one and each vCPU's local timer interrupts and steal. It enables RX timestamps on the "
             "port, timestamp records on every connection, a clock pairing every 100 ms and one clock read per "
             "drive. Compare it only with runs of the same diagnostic (shims since residence-plus read the clock "
             "once more per drive than earlier ones)."),
}
# The diagnostic of each Xylem timestamp source (run.py --measure-client-timestamps).
TIMESTAMP_DIAGNOSTICS = {d["timestamps"]: name for name, d in DIAGNOSTICS.items() if "timestamps" in d}

# Stacks whose owner k runs on target CPU k (roles()) alone, and what pins it: a profile point
# (tests/harness/measure.py) samples one owner's CPU, so it needs to know which one that is.
PINNED_OWNERS = {
    "ix": "socket-mux pins owner k to its IX configuration's cpu k (frameworks/socket-mux/src/ix.c "
          "mux_thread_init)",
    "ntcp": "the ntcp-mux shim pins owner k to its configuration's cpus[k] (stacks/ntcp/src/lib.rs "
            "ntcp_mux_thread_init, pin())",
}

# Stacks whose server holds kernel INET sockets while serving; every other one
# serves through its own userspace stack and holds none.
KERNEL_SOCKETS = ("linux",)
# Stacks driving the VF through DPDK's mlx5 PMD (verbs, hugepages).
DPDK = tuple(stack for stack in STACKS if _STACK_META[stack]["device_driver"] == "dpdk")

# The guest topology every stack's native configuration names.
GUEST_CPUS = 17
SERVER_PCI = "0000:00:03.0"
CLIENT_PCI = "0000:00:04.0"
SERVER_ADDRESS = "198.18.0.1"
CLIENT_ADDRESS = "198.18.0.2"
PREFIX = 24
MTU = 1500

# Workload requirements a plugin may declare (plugin.HostPlugin.requirements):
# what its workload needs of whichever stack serves it, stated in workload
# terms. Each stack meets a requirement with native settings of its own
# (native.REQUIRED_SETTINGS) or as it is; a case without requirements gets
# every stack's own defaults.
HALF_CLOSED_RECLAIMED = "half-closed-reclaimed-promptly"
OWNERS_ON_EAL_LCORES = "owners-on-eal-lcores"
REQUIREMENTS = {
    HALF_CLOSED_RECLAIMED: (
        "Half-closed connections are reclaimed promptly: where the stack ends a half-closed connection on a "
        "timer of its own, whatever data still flows on it (after the peer's FIN while its application has not "
        "closed, after its own FIN was acknowledged, or while it drains what its application left queued at "
        "its close), that timer fires within HALF_CLOSED_SECONDS, so that a workload keeping such connections "
        "busy for a few times that long within a short deadline sees what the stack does when it fires."),
    OWNERS_ON_EAL_LCORES: (
        "The application runs its owners on the lcores of DPDK's EAL, owner i on lcore i (SPDK launches its "
        "reactors on them): where the stack's library starts EAL before the application, it starts one lcore per "
        "owner, on that owner's CPU."),
}
# The most a stack meeting HALF_CLOSED_RECLAIMED keeps a half-closed connection
# on such a timer, in whole seconds: the shortest meaningful value
# (native.VPP_TCP_DEFAULTS says why), which workloads outlast by multiples.
HALF_CLOSED_SECONDS = 1

# Paths of a variant's passthru a stack needs in the guest at run time, beside
# the variant itself (daemons, PMDs, plugins).
PASSTHRU_ROOTS = {stack: () if stack == "linux" else ("backendLibs", "custom_dpdk") for stack in STACKS}
# Framework derivations (tests.<name>.<kernel>) a stack needs in the guest.
FRAMEWORK_ROOTS = {stack: ("caladanModules",) if stack == "caladan" else () for stack in STACKS}

# Caladan's 2 MiB pages, for the configuration native.configure() renders: DirectPath qs with unstrided RX,
# no host_mtu (so ETH_DEFAULT_MTU 1500, inc/net/ethernet.h), runtime_kthreads = runtime_guaranteed_kthreads =
# owners (at most 2), iokerneld without vfio. From stacks/caladan (selftest's test_stacks CaladanHugepagesTest
# re-derives these from it):
#   the runtime's shm, one hugetlb memfd iokerneld maps too (runtime/ioqueues.c estimate_shm_space): its
#   control queues (3 lrpc rings of PACKET_QUEUE_MCOUNT messages per kthread) in whole pages, the egress
#   pool (calculate_egress_pool_size: PACKET_QUEUE_MCOUNT * MBUF_DEFAULT_LEN * max(1, guaranteedks) * 8),
#   4 DirectPath pages and the RX pool (directpath_rx_buf_pool_sz: MBUF_DEFAULT_LEN * max(8, guaranteedks) *
#   16 * RQ_NUM_DESC * 2); iokerneld's ingress region INGRESS_MBUF_SHM_SIZE (iokernel/control.c control_init)
#   and DPDK's --socket-mem=128 (iokernel/dpdk.c); and each process's page of large-page metadata
#   (base/page.c page_init).
# At 2 kthreads: 2 + 128 + 8 + 512 = 650 MiB of shm, + 2048 + 128 + 2 * 2 = 2830 MiB, 1415 pages (1 kthread:
# 586 MiB of shm, 2766 MiB total, 1383 pages). Beyond these, both processes take pages on demand that the code
# bounds nowhere (base/page.c lgpage_create under the runtime's slab and smalloc, DPDK's heap past
# --socket-mem): CALADAN_SPARE_PAGES of them.
CALADAN_MTU = 1500
CALADAN_PAGE = 2 << 20
CALADAN_CACHE_LINE = 64                 # CACHE_LINE_SIZE, inc/asm/cpu.h
CALADAN_MBUF = 2048                     # MBUF_DEFAULT_LEN, inc/net/mbuf.h
CALADAN_WINDOW = 0x1FFFF                # TCP_DEFAULT_WIN, runtime/net/tcp.h
CALADAN_RING = 1024                     # RQ_NUM_DESC and SQ_NUM_DESC, runtime/net/directpath/defs.h
CALADAN_DIRECTPATH_PAGES = 4            # estimate_shm_space's PGSIZE_2MB * 4 (unstrided)
CALADAN_QUEUE = 4096                    # PACKET_QUEUE_MCOUNT, runtime/ioqueues.c
CALADAN_INGRESS = 0x80000000            # INGRESS_MBUF_SHM_SIZE, inc/iokernel/shm.h
CALADAN_SOCKET_MEM = 128 << 20          # iokernel/dpdk.c --socket-mem=128
CALADAN_PAGE_META = 2 << 20             # LGPAGE_META_LEN, inc/base/page.h, per process (one NUMA node)
# sizeof on x86-64: control_hdr, thread_spec, runtime_info, q_ptrs (inc/iokernel/control.h), lrpc_msg
# (inc/base/lrpc.h)
CALADAN_SIZEOF = dict(control_hdr=96, thread_spec=168, runtime_info=32, q_ptrs=128, lrpc_msg=16)
CALADAN_SPARE_PAGES = 512


def _align(n, to):
    return -(-n // to) * to


def caladan_hugepage_bytes(kthreads, mtu=CALADAN_MTU):
    """{part: bytes} of the 2 MiB pages a DirectPath qs runtime of <kthreads> and its iokerneld map
    (see CALADAN_MTU above), as stacks/caladan sizes them."""
    # The authors size both pools by MBUF_DEFAULT_LEN and the queues, whatever the MTU and a connection's window: the
    # same for CALADAN_WINDOW and for SPDK's 32 MiB in the version with our repairs.
    del mtu
    size = CALADAN_SIZEOF
    line, page = CALADAN_CACHE_LINE, CALADAN_PAGE
    queue = _align(size["lrpc_msg"] * CALADAN_QUEUE, line)
    control = (_align(size["control_hdr"] + size["thread_spec"] * kthreads, line) + _align(size["runtime_info"], line)
               + kthreads * (_align(size["q_ptrs"], line) + queue + 2 * (queue + _align(4, line))))
    egress = _align(CALADAN_QUEUE * CALADAN_MBUF * max(1, kthreads) * 8, page)
    rx = _align(CALADAN_MBUF * max(8, kthreads) * (16 * CALADAN_RING) * 2, page)
    return dict(control=_align(control, page),
                egress=egress,
                directpath=CALADAN_DIRECTPATH_PAGES * page,
                rx=rx,
                ingress=CALADAN_INGRESS, socket_mem=CALADAN_SOCKET_MEM, page_meta=2 * CALADAN_PAGE_META)


CALADAN_PAGES = max(sum(caladan_hugepage_bytes(kthreads).values()) // CALADAN_PAGE
                    for kthreads in OWNERS["caladan"]) + CALADAN_SPARE_PAGES

# Guest hugepages per stack, reserved at boot by kernel parameters (every case
# is a fresh VM): {page size in KiB: count}. Of TAS's, its shared memory, state
# and EAL take 2,576; the rest is for SPDK, which allocates from that EAL.
def _meta_hugepages(stack):
    info = _STACK_META[stack]
    pages = {}
    if info["hugepages_2m"]:
        pages[2048] = info["hugepages_2m"]
    if info["hugepages_1g"]:
        pages[1048576] = info["hugepages_1g"]
    return pages


HUGEPAGES = {stack: _meta_hugepages(stack) for stack in STACKS + LAUNCHED}
assert HUGEPAGES["caladan"][2048] == CALADAN_PAGES, (
    f"meta.json caladan hugepages_2m ({HUGEPAGES['caladan'][2048]}) != CALADAN_PAGES ({CALADAN_PAGES})"
)
HUGEPAGE_MOUNTS = {2048: "/dev/hugepages", 1048576: "/dev/hugepages1G"}
# In-tree RDMA modules the mlx5 PMD and the NIC sniffer (launch/record/record.py) need, loaded in this order.
RDMA_MODULES = tuple(_META["rdma_modules"])


class StackError(ValueError):
    pass


def require(value, message):
    if not value:
        raise StackError(message)


def known(stack):
    require(stack in STACKS + LAUNCHED, f"unknown stack {stack!r}; stacks: {', '.join(STACKS + LAUNCHED)}")
    return stack


def supported_owners(stack):
    return OWNERS[known(stack)]


def case_kind(stack, owners):
    """'serve' for a supported owner count, 'refuse' for one the stack must refuse
    (REFUSES), None for any other requestable count: no case."""
    require(owners in REQUESTABLE, f"owner count {owners!r} is not one of {REQUESTABLE}")
    if owners in supported_owners(stack):
        return "serve"
    return "refuse" if owners in REFUSES[stack] else None


def native_owners(stack, owners):
    """Owners of the stack's native configuration: the requested count, or in a
    refusal case the largest supported one (the server itself must refuse); a
    count of no case is refused. A case of a variant without owner counts
    (owners None: Variant.per_owner false, e.g. stock or ntcp-lab's ntcp)
    configures the stack's largest supported count."""
    if owners is None:
        return max(supported_owners(stack))
    kind = case_kind(stack, owners)
    require(kind is not None, f"{stack} neither serves nor must refuse {owners} owners "
            f"(serves {list(supported_owners(stack))}, refuses {list(REFUSES[stack])})")
    return owners if kind == "serve" else max(supported_owners(stack))


def diagnostic(name, stack):
    """<name>, a diagnostic of DIAGNOSTICS for a case on <stack>, or None for none;
    an unknown one, or one that does not apply to <stack>, is refused."""
    if name is None:
        return None
    require(name in DIAGNOSTICS, f"unknown diagnostic {name!r}; diagnostics: {', '.join(DIAGNOSTICS)}")
    applies = DIAGNOSTICS[name]["stacks"]
    require(known(stack) in applies,
            f"diagnostic {name} changes {', '.join(applies)} only, not {stack}")
    return name


def known_limitations(stack, diagnostic_name=None):
    """The KNOWN_LIMITATIONS of <stack> in a case of the diagnostic <diagnostic_name>
    (None: none), without those it lifts."""
    lifts = DIAGNOSTICS[diagnostic(diagnostic_name, stack)]["lifts"] if diagnostic_name else ()
    return [limitation for limitation in KNOWN_LIMITATIONS[known(stack)] if limitation not in lifts]


def requirements(declared):
    """A plugin's declared workload requirements as a list; anything but the
    names of REQUIREMENTS, given once each, is refused."""
    require(isinstance(declared, (tuple, list)), f"requirements {declared!r} are not a tuple of names")
    unknown = [name for name in declared if not (isinstance(name, str) and name in REQUIREMENTS)]
    require(not unknown, f"unknown requirements {unknown}; requirements: {', '.join(REQUIREMENTS)}")
    require(len(set(declared)) == len(declared), f"requirements {list(declared)} name one twice")
    return list(declared)


def guest_roots(stack):
    return PASSTHRU_ROOTS[known(stack)]


def framework_roots(stack):
    return FRAMEWORK_ROOTS[known(stack)]


def hugepages(stack, more=None):
    """The hugepages of the stack (HUGEPAGES) and, beside them, <more>, those its application takes itself:
    {size in KiB: count}."""
    pages = dict(HUGEPAGES[known(stack)])
    for size, count in (more or {}).items():
        pages[size] = pages.get(size, 0) + count
    return pages


def kernel_params(stack, more=None):
    """Guest kernel parameters of a case on this stack, whose application takes the hugepages <more> itself."""
    params = []
    for size, count in sorted(hugepages(stack, more).items()):
        params += [f"hugepagesz={size // 1024}M" if size < 1048576 else f"hugepagesz={size // 1048576}G",
                   f"hugepages={count}"]
    return tuple(params)


def roles(stack, owners, site=None):
    """CPU roles in the 17-vCPU guest: target (the server's owners), helper (the
    stack's daemon), peer (clients, in the client namespace), observer (the
    agent, the case phase, perf), and server: every CPU but the peer, observer
    and helper ones, the owners among them, for a server that also runs work
    of its own beside its owners (plugin.Server cpus="server", e.g. TF
    Serving's compute pools; benchmarks/tensorflow-serving/tests/tfs_live.py
    cpu_budget at fd8ed93c). On a bare-metal `site` (site_roles()) the roles
    of its two nodes instead."""
    known(stack)
    if site is not None:
        return site_roles(stack, owners, site)
    if stack == "caladan":
        target, helper = list(range(2, owners + 2)), [0, 1]
    elif stack == "tas":
        target, helper = list(range(1, owners + 1)), [0, *range(5, 5 + owners)]
    elif stack == "vpp":
        target, helper = list(range(owners)), [4, *range(5, 5 + owners)]
    else:
        target, helper = list(range(owners)), []
    peer, observer = list(range(9, 16)), [16]
    server = [cpu for cpu in range(GUEST_CPUS) if cpu not in set(peer + observer + helper)]
    require(set(target) <= set(server), f"{stack}: owner CPUs {target} outside the server CPUs {server}")
    return dict(target=target, helper=helper, peer=peer, observer=observer, server=server)


OBSERVER = roles("linux", 1)["observer"][0]


def helper_count(stack, owners):
    """How many CPUs of its own the stack's daemon needs beside <owners> owners: iokerneld's two, and a main
    CPU and one per owner for tas-dp's fast path and VPP's workers. 0 for a stack without a daemon."""
    info = _STACK_META[known(stack)]
    return info["daemon_base"] + info["daemon_per_owner"] * owners


def housekeeping_count(stack):
    """How many auxiliary CPUs of its own the stack needs beside owners and daemon (e.g. ntcp's status writer)."""
    return _STACK_META[known(stack)]["housekeeping"]


def device_driver(stack):
    """Generic NIC driver class for <stack>: 'kernel', 'dpdk', or 'rdma'."""
    return _STACK_META[known(stack)]["device_driver"]


def daemon_cpus(stack, owners, cpu=None):
    """CPUs of the stack's daemon: the helper ones, and on Caladan also the
    target CPUs iokerneld hands out. <cpu> names them (dict(target=, helper=)),
    by default the guest's roles()."""
    cpu = roles(stack, owners) if cpu is None else cpu
    return sorted(set(cpu["helper"] + (cpu["target"] if stack == "caladan" else [])))


def cpu_list(cpus):
    return ",".join(map(str, cpus))


def cpu_ranges(cpus):
    """The CPUs <cpus>, ascending, with each run of them as first-last ("0-3,6")."""
    runs = []
    for cpu in sorted(set(cpus)):
        if runs and runs[-1][1] == cpu - 1:
            runs[-1][1] = cpu
        else:
            runs.append([cpu, cpu])
    return ",".join(str(first) if first == last else f"{first}-{last}" for first, last in runs)


# A bare-metal site (tests/harness/bare.py, `run.py --site`): the server's case phase runs on one
# node as root, the load on another, each over its experiment port, a PF the site names by PCI
# address and interface (never found by enumerating devices). Only these stacks run there: Linux
# on the PF's netdev, ntcp and IX through DPDK on the PF (NICS: bifurcated, or bound to vfio-pci
# for the case), whose EAL may probe that one device alone (native.check_eal_devices()).
BARE_STACKS = ("linux", "ntcp", "ix")
# The experiment NICs a site may have, by their kernel driver (the site's nic.driver): how a DPDK stack's server
# takes the port ("dpdk": "bifurcated", mlx5's, where the kernel keeps the netdev beside DPDK's flows, or
# "vfio-pci", where the port is bound to vfio-pci for the case and back to its driver after, the kernel without it
# meanwhile), the device arguments EAL's -a gives it ("devargs": mlx5's DV flow engine; none for the Intel PMDs: i40e
# takes no dv_flow_en and would ignore it), the ethdev driver DPDK serves it with ("pmd", rte_eth_dev_info's name),
# and whether it timestamps every frame it receives in hardware (Xylem's hardware timestamps, ntcp's residence
# diagnostic: mlx5 does; i40e and ixgbe timestamp PTP frames only, DPDK's i40e and ixgbe guides, the kernel's
# i40e_ptp.c / ixgbe_ptp.c rx_filter HWTSTAMP_FILTER_PTP_V2_EVENT at most).
# "eal_args" are EAL arguments ntcp's EAL takes on the NIC: i40e's init log at info, whose line of the firmware and
# admin queue API versions (i40e_ethdev.c eth_i40e_dev_init, "FW %d.%d API %d.%d NVM ...") the server log keeps.
NICS = {"mlx5_core": dict(dpdk="bifurcated", devargs="dv_flow_en=1", pmd="mlx5_pci", hardware_timestamps=True,
                          eal_args=()),
        "i40e": dict(dpdk="vfio-pci", devargs="", pmd="net_i40e", hardware_timestamps=False,
                     eal_args=("--log-level=pmd.net.i40e.init:info",)),
        "ixgbe": dict(dpdk="vfio-pci", devargs="", pmd="net_ixgbe", hardware_timestamps=False, eal_args=())}


def site_roles(stack, owners, site):
    """The CPU roles of a case on bare-metal `site` (its JSON: server owner_cpus and observer_cpu,
    client load_cpus): target the first <owners> owner CPUs (one per physical core, their SMT
    siblings left idle), server those same CPUs (every application thread stays on the owners'
    CPUs), no helper, peer the client node's load CPUs and observer the server node's observer CPU.
    Peer CPUs are the client node's, every other role the server node's."""
    require(stack in BARE_STACKS, f"{stack} does not run on bare-metal site {site.get('site')!r} "
            f"(only {', '.join(BARE_STACKS)})")
    owner_cpus, peer = list(site["server"]["owner_cpus"]), list(site["client"]["load_cpus"])
    require(type(owners) is int and 1 <= owners <= len(owner_cpus),
            f"{owners} owners on site {site.get('site')!r}, which has {len(owner_cpus)} owner CPUs")
    target, observer = owner_cpus[:owners], [site["server"]["observer_cpu"]]
    require(observer[0] not in owner_cpus, f"the observer CPU {observer[0]} is an owner CPU")
    return dict(target=target, helper=[], peer=peer, observer=observer, server=list(target))


# Common DPDK mlx5 switches from meta.json, joined by the nine DPDK stacks (fstack excludes rxq_cqe_comp_en).
MLX5_SETTINGS = _META["mlx5_settings"]


def has_fixed(stack):
    """Whether <stack> has a -fixed build; original stacks with one refuse tuning settings."""
    return bool(_STACK_META[known(stack)]["has_fixed"])


def stack_settings(stack):
    """Every tuning setting defined for <stack> in meta.json (its own plus mlx5 switches where enabled)."""
    info = _STACK_META[known(stack)]
    table = dict(info.get("settings", {}))
    if info.get("mlx5"):
        excluded = set(info.get("mlx5_exclude", ()))
        for name, spec in MLX5_SETTINGS.items():
            if name not in excluded:
                table[name] = spec
    return table


def validate_settings(stack, app, fixed, given, *, driver=None, what="stack"):
    """Validate requested tuning settings <given> for (<stack>, <app>, <fixed>) on NIC <driver>.
    Refuses unknown names, settings on an original stack that has a -fixed build, wrong application,
    wrong NIC driver, wrong type, and out-of-range or invalid values."""
    known(stack)
    require(type(given) is dict, f"{what} is {json.dumps(given)}, not an object")
    if not given:
        return {}
    table = stack_settings(stack)
    validated = {}
    for name, value in given.items():
        require(name in table, f"{what}: unknown setting {name!r} for {stack}")
        spec = table[name]
        require(fixed or not has_fixed(stack),
                f"{what}: setting {name!r} requires {stack}-fixed, not original {stack}")
        apps = spec.get("apps")
        require(apps is None or app in apps,
                f"{what}: setting {name!r} is only for {', '.join(apps or ())}, not {app}")
        required_driver = spec.get("driver")
        require(required_driver is None or driver is None or driver == required_driver,
                f"{what}: setting {name!r} requires a {required_driver} NIC, not {driver}")
        if spec["type"] == "integer":
            # type(), not isinstance(): JSON booleans are not integers
            require(type(value) is int, f"{what}: setting {name!r} is {json.dumps(value)}, not an integer")
        else:
            require(type(value) is str, f"{what}: setting {name!r} is {json.dumps(value)}, not a string")
        if "values" in spec:
            require(value in spec["values"],
                    f"{what}: setting {name!r} value {value!r} is not one of {', '.join(map(str, spec['values']))}")
        else:
            require(spec["min"] <= value <= spec["max"],
                    f"{what}: setting {name!r} value {value} is out of range {spec['min']}..{spec['max']}")
        validated[name] = value
    return validated


def eal_device(pci, driver=None, settings=None, *, include_nic_devargs=False):
    """Build EAL's '<pci>[,devarg=value...]' device argument from NICS and requested mlx5 switches."""
    parts = []
    if include_nic_devargs and driver is not None:
        nic_devargs = NICS[driver]["devargs"]
        if nic_devargs:
            parts.append(nic_devargs)
    if settings:
        for name in MLX5_SETTINGS:
            if name in settings:
                parts.append(f"{name}={settings[name]}")
    return f"{pci},{','.join(parts)}" if parts else pci
