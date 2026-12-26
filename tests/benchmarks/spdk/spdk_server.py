"""How the SPDK target (benchmarks/spdk) starts and stops on every stack: the one statement of its command line
and its JSON configuration, for the guest module (guest.py) and for bin/stackbench-launch (tests/launch), each of
which has this file beside it. The guest module's settings are host.py's; launch_config() makes the launcher's."""
from signal import SIGINT

from stacks import HUGEPAGE_MOUNTS

NAME = "nvmf_tgt_userspace"
EXECUTABLE = "bin/nvmf_tgt_userspace"
STOCK_EXECUTABLE = "bin/nvmf_tgt"
# Its only clean exit.
STOP = SIGINT
# What it logs once its configuration is loaded, so that it listens (nvmf_main.c nvmf_tgt_started; stock logs none).
# Its evalsync worker says READY then and never MEASURING, which a runner may wait for as the other servers say it.
READY_LINE = "bench ready."
# utcp's listen() on the load port (benchmarks/spdk/src/userspace_tcp/userspace_tcp.c utcp_sock_create).
LISTEN_BACKLOG = 512
CONFIG_FILE = "config.json"
RPC_SOCKET = "rpc.sock"
# The namespace's bdev, by the kind the configuration names: how it is made and its name.
BDEVS = {"malloc": ("bdev_malloc_create", "Malloc0"), "null": ("bdev_null_create", "Null0")}

# The launcher's subsystem, host.py's: what a client connects to, namespace 1 of it.
NQN = "nqn.2016-06.io.spdk:stackbench"
SERIAL = "STACKBENCH0001"
# The launcher's settings with their defaults, for sequential 128 KiB I/O on a null device: the bdev (BDEVS; null
# keeps no data, malloc is what a client that reads back needs) and its size, the transport's queue depth (an I/O
# queue pair has at most one command less in flight, CAP.MQES and SQSIZE being 0's based, lib/nvmf/ctrlr.c:456,791:
# a client that asks for more is refused), its largest I/O (MDTS) and the largest write in a capsule, beyond which
# the target asks for the data by R2T.
SETTINGS = dict(bdev="null", blocks=262144, block_size=4096, max_queue_depth=128, max_io_size=131072,
                in_capsule_data_size=4096)
# SPDK v23.05's buffers (lib/thread/iobuf.c, its default sizes): small ones for up to 8 KiB, large ones for more,
# of up to IO_UNIT bytes of an I/O each.
IO_UNIT = 131072
SMALL_KIB, LARGE_KIB = 8, 132
SMALL_POOL = 8192
# The transport's cache of either per poll group, and the most of either that may lie in one SPDK thread's caches
# (one thread per owner and the app thread), where no other thread's command gets it: bdev's 128 small and 16
# large, accel's as many (lib/bdev/bdev.c:43, lib/accel/accel.c:32) and the poll group's, which gives back a batch
# of 32 at twice its size.
BUF_CACHE = 32
CACHED_SMALL, CACHED_LARGE = 320, 96
# SPDK's memory beside the buffers: a queue pair's PDUs (nvmf_tcp_qpair_init_mem_resource: two per command of the
# queue depth and one) and the rest (its messages, the bdev layer's I/Os, the poll groups'), 195 MiB with one owner.
PDU_BYTES = 1072
OTHER_MIB = 512
# The stacks on which SPDK starts EAL (nvmf_main.c: nothing in the target has started one before spdk_app_start(); it
# logs "EAL initialized by SPDK"). On the others the stack's library has, on TAS as a secondary process of tas-dp's.
SPDK_EAL = ("linux", "gvisor", "caladan", "vpp")
# The size of the pages it takes its memory in there, in KiB.
PAGE_KIB = 2048


def target_config(config, address):
    """The target's JSON configuration: iobuf's pools, utcp (stock: SPDK's posix sock) and the receive and send
    buffer it asks the stack for on every connection ("socket_buffers", in bytes; utcp's own 2 MiB unless named), the
    namespace's bdev (BDEVS; Malloc unless named), the TCP transport, the subsystem with the namespace and its listener
    on `address`."""
    def call(method, **params):
        return dict(method=method, params=params)
    create, name = BDEVS[config.get("bdev", "malloc")]
    sock, size = "posix" if config["stock"] else "utcp", config.get("socket_buffers")
    asked = [call("sock_impl_set_options", impl_name=sock, recv_buf_size=size, send_buf_size=size)] if size else []
    return dict(subsystems=[
        dict(subsystem="iobuf", config=[call("iobuf_set_options", **config["iobuf"])]),
        dict(subsystem="sock", config=[call("sock_set_default_impl", impl_name=sock), *asked]),
        dict(subsystem="bdev", config=[call(create, name=name, num_blocks=config["blocks"],
                                            block_size=config["block_size"])]),
        dict(subsystem="nvmf", config=[
            call("nvmf_create_transport", **config["transport"]),
            call("nvmf_create_subsystem", nqn=config["nqn"], serial_number=config["serial"], allow_any_host=True),
            call("nvmf_subsystem_add_ns", nqn=config["nqn"], namespace=dict(bdev_name=name, nsid=1)),
            call("nvmf_subsystem_add_listener", nqn=config["nqn"], listen_address=dict(
                trtype="TCP", adrfam="IPv4", traddr=address, trsvcid=str(config["port"])))])])


def lcores(owners, cpus):
    """EAL's lcore map: lcore i on the i-th owner CPU (in turn over them for a refused count)."""
    return ",".join(f"{i}@{cpus[i % len(cpus)]}" for i in range(owners))


def argv(variant, owners, cpus, mem_mib, rpc, config, native_args=(), stock=False):
    """The target of the variant <variant> (its store path) with <owners> reactors on <cpus>, its JSON-RPC socket
    <rpc> and its configuration file <config>; <stock>: upstream's nvmf_tgt with the same SPDK options. Where the
    stack's library starts EAL (nvmf_main.c logs which), --mem-size, --huge-dir, --lcores, --no-pci and --iova-mode do
    nothing: SPDK allocates from that EAL's hugepages and takes its lcores, --owners of them. Where SPDK does
    (SPDK_EAL), its memory is <mem_mib> of hugepages (own_pages()), its own default: all of them mapped and populated as
    it starts, which fails without enough free ones, and each file unlinked before (lib/env_dpdk/init.c --huge-unlink),
    so that none outlives the target. They come from the mount of 2 MiB pages alone: with one of 1 GiB pages beside it,
    DPDK's mempools would take those first, beyond --mem-size (rte_mempool.c rte_mempool_populate_default())."""
    spdk = ["--no-pci", "--mem-size", str(mem_mib), "--huge-dir", HUGEPAGE_MOUNTS[PAGE_KIB],
            "--lcores", lcores(owners, cpus), "--iova-mode", "va", "--num-trace-entries", "0",
            "--disable-cpumask-locks", "--rpc-socket", str(rpc), "--config", str(config)]
    if stock:
        if native_args:
            raise ValueError(f"stock's nvmf_tgt takes no native arguments, not {native_args}")
        return [f"{variant}/{STOCK_EXECUTABLE}", *spdk]
    command = [f"{variant}/{EXECUTABLE}", "--owners", str(owners), *spdk]
    spaced = [arg for arg in native_args if not arg or any(c.isspace() for c in arg)]
    if spaced:
        # nvmf_main.c splits --socket-mux-extras at spaces
        raise ValueError(f"native arguments {spaced} do not survive --socket-mux-extras")
    return command + ["--socket-mux-extras", " ".join(native_args)] if native_args else command


def own_pages(stack, mem_mib):
    """The hugepages SPDK's EAL takes on <stack> beside the stack's own, for a --mem-size of <mem_mib>: {size in KiB:
    count}."""
    return {PAGE_KIB: -(-mem_mib * 1024 // PAGE_KIB)} if stack in SPDK_EAL else {}


def launch_config(settings, connections, owners, port):
    """target_config()'s input for the launcher's <settings> (SETTINGS' names) and the memory SPDK needs with it
    (MiB; from the stack's EAL where that starts first), for <connections> I/O queue pairs, each with an admin queue
    pair of its own at most. A command holds its buffers from its arrival (a write: from before its R2T) until its
    last byte is sent, and a queue pair has max_queue_depth requests: with buffers for each, none waits for one,
    whatever the clients send. Commands of more queue pairs than that share them: one that finds none waits in its
    poll group, in order, and none fails."""
    depth, largest = settings["max_queue_depth"], settings["max_io_size"]
    unit = min(IO_UNIT, largest)
    buffers = connections * depth * -(-largest // unit)
    large = buffers + (owners + 1) * CACHED_LARGE
    small = max(SMALL_POOL, large, connections * depth + (owners + 1) * CACHED_SMALL)
    config = dict(stock=False, port=port, nqn=NQN, serial=SERIAL, bdev=settings["bdev"], blocks=settings["blocks"],
                  block_size=settings["block_size"], iobuf=dict(small_pool_count=small, large_pool_count=large),
                  transport=dict(trtype="TCP", max_queue_depth=depth, max_io_qpairs_per_ctrlr=max(64, connections),
                                 in_capsule_data_size=settings["in_capsule_data_size"], max_io_size=largest,
                                 io_unit_size=unit, num_shared_buffers=max(buffers, owners * BUF_CACHE),
                                 buf_cache_size=BUF_CACHE, c2h_success=True))
    qpair = depth * settings["in_capsule_data_size"] + (2 * depth + 1) * PDU_BYTES
    device = settings["blocks"] * settings["block_size"] if settings["bdev"] == "malloc" else 0
    pools = (small * SMALL_KIB + large * LARGE_KIB) << 10
    return config, OTHER_MIB + -(-(pools + 2 * connections * qpair + device) >> 20)
