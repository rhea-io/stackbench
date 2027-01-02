"""The parts of a cell: App, a benchmark's in app_<app>.py (its APP), and Stack, in stack_<stack>.py (its STACK), whose
defaults here suit a stack that lives in the application; and what several of them share."""
from dataclasses import dataclass
import glob
import json
import os
from pathlib import Path
import re
from signal import Signals
import socket
import subprocess
import sys
import tempfile

import stacks
from stacks import HUGEPAGE_MOUNTS, NICS, RDMA_MODULES, require
from stacks.native import RX_MISSED_UNMEASURED, check_eal_devices, valid_rx_missed_reason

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


def port_counter(given, reader, *args):
    """A ring_losses command whose source is known only at read time. Both edges of the cell must use the same
    counter. Each successful read prints one JSON object with its count and source, including a zero. On ntcp
    the Verbs fallback preserves the reason rx_missed was unmeasured."""
    path = Path(given["dir"]) / "ring_losses.source"
    path.unlink(missing_ok=True)
    return counter("ring_losses", reader, *args, source_file=str(path))


def pin_source(path, source):
    """Publish only a complete pin. Concurrent readers must agree with the first to publish."""
    def read():
        with open(path, encoding="utf-8", newline="",
                  opener=lambda name, flags: os.open(name, flags | os.O_NOFOLLOW)) as pinned:
            return pinned.read()

    try:
        before = read()
    except FileNotFoundError:
        fd, temporary = tempfile.mkstemp(dir=path.parent, prefix=f".{path.name}.")
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as first:
                first.write(source)
                first.flush()
                # The counter runs as root, but the unprivileged Worker collects the pin after the run.
                os.fchmod(first.fileno(), 0o644)
            os.link(temporary, path)
            return
        except FileExistsError:
            before = read()
        finally:
            os.unlink(temporary)
    require(before == source, f"ring loss source changed from {before!r} to {source!r}")


def checked_count(count):
    require(type(count) is int and count >= 0, f"invalid count {count!r}")
    return count


def counter_output(reading, source_file):
    if source_file is None:
        return checked_count(reading)
    require(type(reading) is dict, f"invalid ring loss reading {reading!r}")
    checked_count(reading.get("count"))
    source = reading.get("source")
    sources = ("rx_missed", "rx_out_of_buffer", "rx_missed_errors", "verbs.out_of_buffer")
    require(type(source) is str and source in sources, f"unknown ring loss source {source!r}")
    fields = {"count", "source"}
    if source == "verbs.out_of_buffer":
        # The glob must keep matching the same file. Its local path stays out of the result.
        reading = reading.copy()
        path = reading.pop("path", None)
        require(type(path) is str and path == path.strip() and "\0" not in path and Path(path).is_absolute(),
                f"invalid Verbs path {path!r}")
        source += f" at {path}"
        if RX_MISSED_UNMEASURED in reading:
            reason = reading[RX_MISSED_UNMEASURED]
            require(valid_rx_missed_reason(reason), f"invalid {RX_MISSED_UNMEASURED} {reason!r}")
            fields.add(RX_MISSED_UNMEASURED)
    require(reading.keys() == fields, f"unexpected ring loss fields {reading.keys() - fields!r}")
    encoded = json.dumps(reading)
    pin_source(Path(source_file), source)
    return encoded


def counter(name, reader, *args, source_file=None):
    return [sys.executable, "-IBc", f"""import signal, subprocess, sys
signal.signal(signal.SIGALRM, lambda *_: sys.exit("{name}: no answer within 8 seconds"))
signal.alarm(8)
sys.path[:0] = {MODULES!r}
from parts import counter_output
from {reader.__module__} import {reader.__name__}
try:
    print(counter_output({reader.__name__}(*sys.argv[1:]), {source_file!r}))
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
    if given["nic"]["driver"] != "mlx5_core":
        return ""
    return f"/sys/bus/pci/devices/{given['nic']['pci']}/infiniband/*/ports/1/hw_counters/out_of_buffer"


def verbs_reading(pattern):
    files = glob.glob(pattern)
    require(len(files) == 1, f"the kernel has {len(files)} files {pattern}")
    text = Path(files[0]).read_text().strip()
    require(re.fullmatch("[0-9]+", text), f"{files[0]}: invalid count {text!r}")
    return dict(count=int(text), source="verbs.out_of_buffer", path=files[0])


def verbs_losses(pattern):
    # Caladan DirectPath always uses Verbs. Its command has only one possible source.
    return verbs_reading(pattern)["count"]


def port_losses(counters, name, pattern, unmeasured=None):
    """Prefer the driver's own counter, even at zero. Only a missing xstat or ntcp's explicit unmeasured reason
    permits the kernel's Verbs counter, which stays 0 beside a counter of the driver's own."""
    if unmeasured is not None:
        require(name == "rx_missed" and name in counters and counters[name] is None
                and valid_rx_missed_reason(unmeasured), f"invalid {RX_MISSED_UNMEASURED} {unmeasured!r} for {name}")
    elif name in counters:
        return dict(count=checked_count(counters[name]), source=name)
    why = unmeasured or f"DPDK's driver does not measure {name}"
    require(pattern and (name == "rx_out_of_buffer" or unmeasured is not None),
            f"{why}, no Verbs counter on this NIC for {name}")
    try:
        reading = verbs_reading(pattern)
    except (OSError, ValueError) as error:
        raise stacks.StackError(f"{why}, and {error}") from None
    if unmeasured is not None:
        reading[RX_MISSED_UNMEASURED] = unmeasured
    return reading


def vpp_losses(counter, pattern, *argv):
    # "detail" includes zero xstats but retains old values on a failed device read (dpdk_priv.h).
    text = subprocess.check_output(argv, text=True)
    stats = text.partition("extended stats:")[2]
    listed = re.findall(r"^[ \t]+(\S+)[ \t]+(\S+)[ \t]*$", stats, re.M)
    require(listed, f"{argv[0]}: no extended stats in {text[:200]!r}")
    # An incomplete or duplicate counter line is not evidence that the driver omitted the xstat.
    mentions = re.findall(rf"^[ \t]*{re.escape(counter)}\b", stats, re.M)
    require(len(mentions) == sum(name == counter for name, _ in listed) <= 1, f"{argv[0]}: invalid {counter} line")
    require(all(re.fullmatch("[0-9]+", count) for _, count in listed), f"{argv[0]}: invalid extended stats")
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
        require(info["name"] == pci and type(info["port_id"]) is int and info["port_id"] == 0
                and type(info["dev_started"]) is int and info["dev_started"] == 1,
                f"{path}: expected port 0 started on {pci}, got {info!r}")
        stats = read("/ethdev/xstats")
        require(stats and all(type(value) is int and value >= 0 for value in stats.values()),
                f"{path}: invalid extended stats")
        return port_losses(stats, counter, pattern)


def dpdk_losses(given, prefix="rte", cli=()):
    # mlx5-stats-fail-loud.patch omits this xstat without DevX. Its baseline survives iip's rte_eth_stats_reset().
    counter = "rx_out_of_buffer" if given["nic"]["driver"] == "mlx5_core" else "rx_missed_errors"
    pattern = verbs_counter(given)
    if cli:
        return port_counter(given, vpp_losses, counter, pattern, *cli, "show", "hardware-interfaces", "native0", "detail")
    return port_counter(given, telemetry, f"/var/run/dpdk/{prefix}/dpdk_telemetry.v2", given["nic"]["pci"], counter,
                        pattern)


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
                          driver=nic["driver"], settings=given.get("tuning"), include_nic_devargs=self.devargs)
        # its hugepages' files, in any mount it may take pages from, and its runtime directory
        host = dpdk_host(given, [*(f"{mount}/{prefix}map_*" for mount in HUGEPAGE_MOUNTS.values()),
                                 f"/var/run/dpdk/{prefix}", *self.leftovers])
        files = port_mtu(given) if self.sets_mtu else {}
        return host | (dict(files=files) if files else {}) | dict(ring_losses=dpdk_losses(given, self.file_prefix(given)))


def written(native, name):
    """The text of the configuration file <name> render() wrote."""
    path, = (path for path in map(Path, native.files) if path.name == name)
    return path.read_text()
