"""The parts of a cell: App, a benchmark's in app_<app>.py (its APP), and Stack, in stack_<stack>.py (its STACK), whose
defaults here suit a stack that lives in the application; and what several of them share."""
from dataclasses import dataclass
import glob
import json
from pathlib import Path
import re
from signal import Signals
import socket
import subprocess
import sys

import stacks
from stacks import HUGEPAGE_MOUNTS, NICS, RDMA_MODULES, require
from stacks.native import check_eal_devices

EVALSYNC = dict(evalsync=True)
# Where every EAL of a cell makes its runtime directory. Without it EAL takes the one that systemd names a runner which
# is a service with RuntimeDirectory= (lib/eal/unix/eal_filesystem.c), where nobody looks for its telemetry and its
# leftovers.
EAL_ENVIRONMENT = dict(RUNTIME_DIRECTORY="/var/run")
# EAL's runtime directory in it, without a --file-prefix: every EAL makes it, also one run --in-memory
# (lib/eal/common/eal_common_options.c eal_create_runtime_dir(), DPDK 26.03), and none removes it.
EAL_RUNTIME = "/var/run/dpdk/rte"
# The socket each process of DPDK's mlx5 driver binds, by its pid (drivers/net/mlx5/linux/mlx5_socket.c), and leaves
# behind where it ends without closing the port.
MLX5_SOCKET = "/var/tmp/dpdk_net_mlx5_*"
MODULES = tuple(dict.fromkeys(str(path) for path in (Path(__file__).resolve().parent,
                                                     Path(stacks.__file__).resolve().parents[1])))


def ring_losses(reader, *args):
    return counter("ring_losses", reader, *args)


def counter(name, reader, *args):
    return [sys.executable, "-IBc", f"""import signal, subprocess, sys
signal.signal(signal.SIGALRM, lambda *_: sys.exit("{name}: no answer within 8 seconds"))
signal.alarm(8)
sys.path[:0] = {MODULES!r}
from stacks import require
from {reader.__module__} import {reader.__name__}
try:
    count = {reader.__name__}(*sys.argv[1:])
    require(type(count) is int and count >= 0, f"invalid count {{count!r}}")
    print(count)
except (OSError, ValueError, LookupError, TypeError, subprocess.CalledProcessError) as error:
    sys.exit(f"{name}: {{error}}")""", *args]


def reported(counter, *argv):
    text = subprocess.check_output(argv, text=True)
    found = re.findall(rf"^[ \t]*{counter}[ \t]+([0-9]+)[ \t]*$", text, re.M)
    require(len(found) == 1, f"{argv[0]}: expected one {counter} count in {text[:200]!r}")
    return int(found[0])


def verbs_counter(given):
    """The kernel's count of the frames lost at the port's receive queues that are on mlx5_ib's queue counter: all made
    through Verbs (Linux 6.8 drivers/infiniband/hw/mlx5/qp.c mlx5_ib_modify_wq()) and, where DevX gives DPDK's driver no
    counter of its own, DPDK's (26.03 drivers/net/mlx5/linux/mlx5_os.c mlx5_queue_counter_id_prepare()). `ethtool -S`
    has another counter, of the kernel's own queues alone (en_main.c mlx5e_create_q_counters())."""
    return f"/sys/bus/pci/devices/{given['nic']['pci']}/infiniband/*/ports/1/hw_counters/out_of_buffer"


def verbs_losses(pattern, found="the kernel has"):
    files = glob.glob(pattern)
    require(len(files) == 1, f"{found} {len(files)} files {pattern}")
    return int(Path(files[0]).read_text())


def port_losses(counters, name, pattern):
    """<name> of <counters>, all that DPDK's driver counts, and only where it isn't among them the kernel's: beside a
    counter of the driver's own, the kernel's stays 0 whatever is lost."""
    if name in counters:
        return counters[name]
    return verbs_losses(pattern, f"DPDK's driver does not measure {name}, and the kernel has")


def vpp_losses(counter, pattern, *argv):
    # "detail" includes zero xstats but retains old values on a failed device read (dpdk_priv.h).
    text = subprocess.check_output(argv, text=True)
    listed = re.findall(r"^[ \t]+(\S+)[ \t]+(\S+)[ \t]*$", text.partition("extended stats:")[2], re.M)
    require(listed, f"{argv[0]}: no extended stats in {text[:200]!r}")
    return port_losses({name: int(count) for name, count in listed}, counter, pattern)


def telemetry(path, pci, counter, pattern):
    with socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET) as client:
        client.connect(path)
        size = json.loads(client.recv(1024))["max_output_len"]
        require(type(size) is int and 0 < size <= 16384, f"{path}: invalid DPDK response limit {size!r}")

        def read(command):
            client.sendall(f"{command},0".encode())
            reply = json.loads(client.recv(size))[command]
            require(type(reply) is dict, f"{path}: {command} failed ({reply!r})")
            return reply

        info = read("/ethdev/info")
        require(info["name"] == pci and info["port_id"] == 0 and info["dev_started"] == 1,
                f"{path}: expected port 0 started on {pci}, got {info!r}")
        return port_losses(read("/ethdev/xstats"), counter, pattern)


def dpdk_losses(given, prefix="rte", cli=()):
    # mlx5-stats-fail-loud.patch omits this xstat without DevX. Its baseline survives iip's rte_eth_stats_reset().
    counter = "rx_out_of_buffer" if given["nic"]["driver"] == "mlx5_core" else "rx_missed_errors"
    pattern = verbs_counter(given)
    if cli:
        return ring_losses(vpp_losses, counter, pattern, *cli, "show", "hardware-interfaces", "native0", "detail")
    return ring_losses(telemetry, f"/var/run/dpdk/{prefix}/dpdk_telemetry.v2", given["nic"]["pci"], counter, pattern)


def process(name, argv, env, cpus, ready, stop):
    """A process to start: `ready` is one of {"evalsync": true}, {"log": regex}, {"exec": argv} and {"exit": 0}, a
    one-shot step; `stop` a signal, on which it ends within the runner's 10 s."""
    return dict(name=name, argv=[str(word) for word in argv], env=env, cpus=list(cpus), ready=ready,
                stop=Signals(stop).name)


def in_directory(directory, argv):
    """<argv>, started in <directory> whatever the runner's working directory is; the shell is replaced, so that the
    process is <argv>'s own."""
    return ["/bin/sh", "-c", 'cd "$0" && exec "$@"', directory, *argv]


def dpdk_host(given, leftovers=()):
    """The host fields of a stack that drives the port through DPDK: on mlx5 the kernel driver stays beside it, its
    verbs' modules loaded; any other NIC of stacks.NICS is bound to vfio-pci. <leftovers>: globs outside "dir" the
    stack leaves behind."""
    if NICS[given["nic"]["driver"]]["dpdk"] == "bifurcated":
        return dict(nic="shared", modules=[[name] for name in RDMA_MODULES], leftovers=[*leftovers, MLX5_SOCKET])
    return dict(nic="vfio-pci", modules=[["vfio-pci"]]) | (dict(leftovers=list(leftovers)) if leftovers else {})


def port_mtu(given):
    """The output's "files" entry that has the runner restore the port's MTU: DPDK's mlx5 driver gives the kernel's
    interface the MTU its application configures the port with (25.07, mlx5_dev_configure()), and it stays."""
    nic = given["nic"]
    return {f"/sys/class/net/{nic['interface']}/mtu": str(given["mtu"])} \
        if NICS[nic["driver"]]["dpdk"] == "bifurcated" else {}


@dataclass(kw_only=True)
class App:
    # Rhea also sends these two on stdin, where a live test can supply its own load.
    port: int
    connections: int
    # The process's name, the signal of its clean exit and listen()'s backlog on the load port.
    name = stop = listen_backlog = None
    # The workload's requirements (stacks.REQUIREMENTS names).
    requirements = ()
    # Whether it can bind its owners' threads to CPUs. One that can't serves with one owner where the stack leaves that
    # to the application (Stack.app_pins): the process's own affinity keeps it on its CPU, but the kernel would move
    # several between theirs.
    binds = True
    # The bytes each of its connections must hold in each direction (native.Server.buffers, given["buffers"]); None: the
    # stack's own sizes.
    buffers = None
    # Its settings in the input's "app" with their defaults, beside launch.APP_SETTINGS.
    settings = {}
    # Globs of what it leaves outside "dir" itself, on any stack.
    leftovers = ()

    def host(self, root):
        """The settings it reads of the host under <root>, {name: value}, and the output's fields it adds."""
        return {}, {}

    def hugepages(self, stack, given, owners):
        """The free hugepages it takes itself on the stack <stack> with <owners> owners, beside the stack's:
        {size in KiB: count}."""
        return {}

    def command(self, variant, given, owners, native_args, cores):
        """The argument vector of the variant <variant> for the input <given> with <owners> owners, each bound to its
        CPU of <cores> unless that is empty; the stack's <native_args> passed on. Its files go under given["dir"]; what it
        reads of the store is given["data"] (default.nix)."""
        raise NotImplementedError

    def ready(self, stack):
        """How to see that it is ready, <stack> being how the stack says so (Stack.ready()): the same, for an
        application whose evalsync worker measures from then on."""
        return stack


class Stack:
    # Whether the application binds its owners' threads itself (App.command()'s cores); else the stack does.
    app_pins = False
    # The CPUs it needs beside the owners' and its daemon's (stacks.helper_count()), for threads that stay off both.
    housekeeping = 0
    # Whether its library writes files into its working directory, so that the application starts in "dir".
    writes_here = False
    # Its settings in the input's "stack" with their defaults.
    settings = {}

    def server(self, given):
        """The fields of native.Server it sets beyond the input's."""
        return {}

    def hugepages(self, given):
        """The free hugepages it needs beyond those the live tests run it with (stacks.HUGEPAGES), whose tables may be
        smaller: {size in KiB: count}."""
        return {}

    def host(self, given, native):
        """The output's fields but "processes": "nic", and what else it needs of the host, for its configuration
        <native> (a native.Native)."""
        raise NotImplementedError

    def before(self, given, native):
        """The processes to start before the application, in order: its daemon and one-shot steps."""
        return []

    def ready(self, given, native):
        """How to see that the application is ready."""
        return EVALSYNC


class EalStack(Stack):
    """A stack whose library starts EAL in the application, on the one port of the input."""
    # Whether the device it gives EAL carries the NIC's arguments (stacks.NICS); without, the PMD's defaults hold, which
    # are the same on mlx5 (dv_flow_en 1, DPDK 25.07's mlx5.c mlx5_port_args_config).
    devargs = False
    # Whether it configures the port with an MTU of its own, whatever the input's is: the runner restores the port's.
    sets_mtu = False
    # Globs of what the stack itself leaves outside "dir", beside its EAL.
    leftovers = ()

    def eal_argv(self, native):
        """The arguments the library gives EAL that pick its devices, read back from what render() configured."""
        raise NotImplementedError

    def file_prefix(self, given):
        """EAL's --file-prefix, which its files carry; "rte" unless the library names one."""
        return "rte"

    def host(self, given, native):
        nic, prefix = given["nic"], glob.escape(self.file_prefix(given))
        # the live tests' guard: EAL may probe this one port, never the control NIC
        check_eal_devices(self.eal_argv(native), nic["pci"], f"{native.stack}'s EAL arguments",
                          NICS[nic["driver"]]["devargs"] if self.devargs else "")
        # its hugepages' files, in any mount it may take pages from, and its runtime directory
        host = dpdk_host(given, [*(f"{mount}/{prefix}map_*" for mount in HUGEPAGE_MOUNTS.values()),
                                 f"/var/run/dpdk/{prefix}", *self.leftovers])
        files = port_mtu(given) if self.sets_mtu else {}
        return host | (dict(files=files) if files else {}) | dict(ring_losses=dpdk_losses(given, self.file_prefix(given)))


def written(native, name):
    """The text of the configuration file <name> render() wrote."""
    path, = (path for path in map(Path, native.files) if path.name == name)
    return path.read_text()
