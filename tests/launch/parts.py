"""The parts of a cell: App, a benchmark's in app_<app>.py (its APP), and Stack, in stack_<stack>.py (its STACK), whose
defaults here suit a stack that lives in the application; and what several of them share."""
from signal import Signals

from stacks import NICS, RDMA_MODULES

EVALSYNC = dict(evalsync=True)
# EAL's runtime directory as root, without a --file-prefix: every EAL makes it, also one run --in-memory
# (lib/eal/common/eal_common_options.c eal_create_runtime_dir(), DPDK 26.03), and none removes it.
EAL_RUNTIME = "/var/run/dpdk/rte"


def process(name, argv, env, cpus, ready, stop):
    """A process to start: `ready` is one of {"evalsync": true}, {"log": regex}, {"exec": argv} and {"exit": 0}, a
    one-shot step; `stop` a signal, on which it ends within the runner's 10 s."""
    return dict(name=name, argv=[str(word) for word in argv], env=env, cpus=list(cpus), ready=ready,
                stop=Signals(stop).name)


def dpdk_host(given, leftovers=()):
    """The host fields of a stack that drives the port through DPDK: on mlx5 the kernel driver stays beside it, its
    verbs' modules loaded; any other NIC of stacks.NICS is bound to vfio-pci. <leftovers>: globs outside "dir" the
    stack leaves behind."""
    found = dict(nic="shared", modules=[[name] for name in RDMA_MODULES]) \
        if NICS[given["nic"]["driver"]]["dpdk"] == "bifurcated" else dict(nic="vfio-pci", modules=[["vfio-pci"]])
    return found | (dict(leftovers=list(leftovers)) if leftovers else {})


def port_mtu(given):
    """The output's "files" entry that has the runner restore the port's MTU: DPDK's mlx5 driver gives the kernel's
    interface the MTU its application configures the port with (25.07, mlx5_dev_configure()), and it stays."""
    nic = given["nic"]
    return {f"/sys/class/net/{nic['interface']}/mtu": str(given["mtu"])} \
        if NICS[nic["driver"]]["dpdk"] == "bifurcated" else {}


class App:
    # The process's name, the signal of its clean exit and listen()'s backlog on the load port.
    name = stop = listen_backlog = None
    # The workload's requirements (stacks.REQUIREMENTS names).
    requirements = ()
    # Whether it can bind its owners' threads to CPUs. One that can't serves with one owner where the stack leaves that
    # to the application (Stack.app_pins): the process's own affinity keeps it on its CPU, but the kernel would move
    # several between theirs.
    binds = True
    # Its settings in the input's "app" with their defaults, beside launch.APP_SETTINGS.
    settings = {}

    def command(self, variant, given, owners, native_args, cores):
        """The argument vector of the variant <variant> for the input <given> with <owners> owners, each bound to its
        CPU of <cores> unless that is empty; the stack's <native_args> passed on. Its files go under given["dir"]."""
        raise NotImplementedError


class Stack:
    # Whether the application binds its owners' threads itself (App.command()'s cores); else the stack does.
    app_pins = False
    # The CPUs it needs beside the owners' and its daemon's (stacks.helper_count()), for threads that stay off both.
    housekeeping = 0
    # Its settings in the input's "stack" with their defaults.
    settings = {}

    def server(self, given):
        """The fields of native.Server it sets beyond the input's."""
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
