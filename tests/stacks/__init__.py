"""Every network stack the live tests run on: the single source of truth.

Host side (planning): STACKS, supported_owners(), case_kind(), native_owners(),
guest_roots(), framework_roots(), kernel_params().
Guest side: roles() (CPU roles of the 17-vCPU guest), native.configure() (a
stack's native configuration, environment and daemon), native.daemon_ready(),
platform (per-stack guest setup). Plugins pass in what is theirs (listen
ports, owner count, named OPTIONS) and never decide any of this themselves.

Standard library only: imported by the host harness and, inside the agent
derivation, by the guest's case phase.
"""

STACKS = ("linux", "gvisor", "ix", "mtcp", "tas", "caladan", "seastar", "vpp", "iip", "fstack", "demikernel")

# Owner counts a stack serves with. fstack and demikernel have exactly one
# native EAL owner: they serve with one and must refuse two.
OWNERS = {stack: (1,) if stack in ("fstack", "demikernel") else (1, 2) for stack in STACKS}
# Owner counts a matrix may request (--workers).
REQUESTABLE = (1, 2)

# Stacks whose server holds kernel INET sockets while serving; every other one
# serves through its own userspace stack and holds none.
KERNEL_SOCKETS = ("linux",)
# Stacks driving the VF through DPDK's mlx5 PMD (verbs, hugepages).
DPDK = tuple(stack for stack in STACKS if stack not in ("linux", "gvisor"))

# The guest topology every stack's native configuration names.
GUEST_CPUS = 17
SERVER_PCI = "0000:00:03.0"
CLIENT_PCI = "0000:00:04.0"
SERVER_ADDRESS = "198.18.0.1"
CLIENT_ADDRESS = "198.18.0.2"
PREFIX = 24
NETMASK = "255.255.255.0"
BROADCAST = "198.18.0.255"

# Named options a plugin may request for a stack (plugin.HostPlugin.stack_options),
# with the value used when it does not.
OPTIONS = {
    # VPP's TCP timers in seconds, as `tcp { <name> <seconds> }` in startup.conf
    # (HAProxy's slow-response checks outlast the defaults: closewait-time and
    # finwait2-time 1 s).
    "vpp_tcp_timers": None,
    # TAS readiness: "exact" (one fast_thread line per owner, Knot) or
    # "at_least" (TF Serving).
    "tas_ready": "exact",
}

# Paths of a variant's passthru a stack needs in the guest at run time, beside
# the variant itself (daemons, PMDs, plugins).
PASSTHRU_ROOTS = {stack: () if stack == "linux" else ("backendLibs", "custom_dpdk") for stack in STACKS}
# Framework derivations (tests.<name>.<kernel>) a stack needs in the guest.
FRAMEWORK_ROOTS = {stack: ("caladanModules",) if stack == "caladan" else () for stack in STACKS}

# Guest hugepages per stack, reserved at boot by kernel parameters (every case
# is a fresh VM): {page size in KiB: count}.
HUGEPAGES = {stack: ({2048: 4096} | ({1048576: 8 if stack == "tas" else 2} if stack in ("ix", "mtcp", "tas") else {}))
             if stack in DPDK else {} for stack in STACKS}
HUGEPAGE_MOUNTS = {2048: "/dev/hugepages", 1048576: "/dev/hugepages1G"}
# In-tree RDMA modules the mlx5 PMD needs, loaded in this order.
RDMA_MODULES = ("mlx5_ib", "ib_uverbs", "rdma_ucm")


class StackError(ValueError):
    pass


def require(value, message):
    if not value:
        raise StackError(message)


def known(stack):
    require(stack in STACKS, f"unknown stack {stack!r}; stacks: {', '.join(STACKS)}")
    return stack


def supported_owners(stack):
    return OWNERS[known(stack)]


def case_kind(stack, owners):
    """'serve' for a supported owner count, 'refuse' for a requestable one the stack must refuse."""
    require(owners in REQUESTABLE, f"owner count {owners!r} is not one of {REQUESTABLE}")
    return "serve" if owners in supported_owners(stack) else "refuse"


def native_owners(stack, owners):
    """Owners of the stack's native configuration: the requested count, or in a
    refusal case the largest supported one (the server itself must refuse)."""
    supported = supported_owners(stack)
    return owners if owners in supported else max(supported)


def options(stack, requested):
    """OPTIONS with a plugin's requested values; unknown names are refused."""
    known(stack)
    unknown = sorted(set(requested) - set(OPTIONS))
    require(not unknown, f"unknown stack options {unknown}; options: {', '.join(OPTIONS)}")
    require(requested.get("tas_ready", "exact") in ("exact", "at_least"), "tas_ready is 'exact' or 'at_least'")
    timers = requested.get("vpp_tcp_timers")
    require(timers is None or (isinstance(timers, dict) and timers and all(
        isinstance(k, str) and k.replace("-", "").isalnum() and type(v) is int and v > 0 for k, v in timers.items())),
        "vpp_tcp_timers maps VPP TCP timer names to positive seconds")
    return dict(OPTIONS, **requested)


def guest_roots(stack):
    return PASSTHRU_ROOTS[known(stack)]


def framework_roots(stack):
    return FRAMEWORK_ROOTS[known(stack)]


def kernel_params(stack):
    """Guest kernel parameters of a case on this stack."""
    params = []
    for size, count in sorted(HUGEPAGES[known(stack)].items()):
        params += [f"hugepagesz={size // 1024}M" if size < 1048576 else f"hugepagesz={size // 1048576}G",
                   f"hugepages={count}"]
    return tuple(params)


def roles(stack, owners):
    """CPU roles in the 17-vCPU guest: target (the server's owners), helper (the
    stack's daemon), peer (clients, in the client namespace), observer (the
    agent, the case phase, perf), and server: every CPU but the peer, observer
    and helper ones, the owners among them, for a server that also runs work
    of its own beside its owners (plugin.Server cpus="server", e.g. TF
    Serving's compute pools; benchmarks/tensorflow-serving/tests/tfs_live.py
    cpu_budget at fd8ed93c)."""
    known(stack)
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


def daemon_cpus(stack, owners):
    """CPUs of the stack's daemon: the helper ones, and on Caladan also the
    target CPUs iokerneld hands out."""
    cpu = roles(stack, owners)
    return sorted(set(cpu["helper"] + (cpu["target"] if stack == "caladan" else [])))


def cpu_list(cpus):
    return ",".join(map(str, cpus))
