"""Caladan in a cell: iokerneld on two CPUs of its own (control, then dataplane), its runtime in the application.

The setting "datapath" is "directpath" (the default: the runtime drives queues of the port itself, `enable_directpath
qs`) or "iokernel" (every packet through iokerneld). The runtime says which one it runs on once it has set it up, and
the application's readiness holds only with the one asked for: a DirectPath that cannot be set up ends the process.

iokerneld schedules the runtime's kernel threads through the module ksched, built here for the running kernel by its
headers and the host's compiler, or taken with fake_idle from the module root the setting "modules" names, on a host
without either (tests.caladanModules, the live tests' guests).
"""
import os
from pathlib import Path
import re
import shutil
from signal import SIGINT
import subprocess

from stacks import NICS, native, platform, require

from parts import EVALSYNC, Stack, dpdk_host, dpdk_losses, port_mtu, process, ring_losses, verbs_counter, verbs_losses

# As the guest loads it (tests/guest/agent/guest.py KSCHED_PARAMS, KSCHED_MAJOR).
KSCHED_PARAMS = ("enable_pmu=0", "nouintr=1")
KSCHED_DEVICE, KSCHED_MAJOR = "/dev/ksched", 280
# The host's own compiler builds its modules, whatever the caller's environment holds.
BUILD_ENVIRONMENT = dict(PATH="/usr/sbin:/usr/bin:/sbin:/bin")
# The runtime's log line of each datapath in force (runtime/net/directpath/mlx5/mlx5_init_common.c, net/core.c); not
# "directpath enabled", which it prints as it reads its configuration (cfg.c).
IN_FORCE = {"directpath": "directpath: qs ready rxq={threads} txq={threads}", "iokernel": "WARNING: DIRECTPATH DISABLED"}
# iokerneld's (iokernel/main.c), once every one of its parts has started.
RUNNING = "running dataplane"
# Its socket, its hugepages' files, in either mount (EAL takes pages from both), and EAL's runtime directory
# (iokernel/dpdk.c).
LEFTOVERS = (KSCHED_DEVICE, "/run/iokernel.sock", "/dev/hugepages/rtemap_*", "/dev/hugepages1G/rtemap_*",
             "/var/run/dpdk/rte")
# /proc/meminfo's line for the host's default hugepage size.
HUGEPAGESIZE = re.compile(r"^Hugepagesize:\s*(\d+)\s*kB\s*$", re.M)


class Caladan(Stack):
    settings = dict(datapath="directpath", modules="")
    # The host the launcher runs on; tests use another.
    root = Path("/")

    def default_hugepages(self):
        """The runtime's memfd_create() takes hugepages of the host's default size and sizes them as 2 MiB."""
        path = self.root / "proc/meminfo"
        found = HUGEPAGESIZE.search(path.read_text()) if path.is_file() else None
        require(found and found[1] == "2048", f"caladan needs a default hugepage size of 2048 kB; {path} reports "
                f"{f'{found[1]} kB' if found else 'no Hugepagesize'}")

    def server(self, given):
        datapath = given["stack"]["datapath"]
        require(datapath in IN_FORCE, f"stack: datapath is {datapath!r}, not one of {', '.join(IN_FORCE)}")
        driver = given["nic"]["driver"]
        require(datapath != "directpath" or NICS[driver]["dpdk"] == "bifurcated",
                f"DirectPath drives mlx5 queues, not a NIC of {driver}: only datapath iokernel does")
        self.default_hugepages()
        return dict(directpath=datapath == "directpath", fixed=given["fixed"])

    def host(self, given, configured):
        host = dpdk_host(given, LEFTOVERS)
        # DirectPath makes its queues through Verbs on any card (runtime/net/directpath/mlx5/mlx5_init_verbs.c).
        host["ring_losses"] = dpdk_losses(given) if given["stack"]["datapath"] == "iokernel" \
            else ring_losses(verbs_losses, verbs_counter(given))
        host["modules"] += self.modules(given, configured)
        sysctls = (setting.partition("=") for setting in platform.CALADAN_SYSCTLS)
        # iokerneld configures the port with IOKERNEL_MAX_MTU, whatever host_mtu is
        return host | dict(files=port_mtu(given) | {f"/proc/sys/{name.replace('.', '/')}": value
                                                    for name, _, value in sysctls})

    def modules(self, given, configured):
        """ksched and its parameters, before it fake_idle where a module root brings it and the host has no cpuidle
        driver, whose idle state ksched takes over."""
        cpuidle = self.root / "sys/devices/system/cpu/cpuidle"
        driver, governor = ((cpuidle / name).read_text().strip() for name in ("current_driver", "current_governor_ro"))
        release, given_root = os.uname().release, given["stack"]["modules"]
        if given_root:
            built = Path(given_root) / "lib/modules" / release / "extra"
            wanted = [*([["fake_idle.ko"]] if driver == "none" else []), ["ksched.ko", *KSCHED_PARAMS]]
            for name, *_ in wanted:
                require((built / name).is_file(), f"stack: modules has no {built / name}")
        else:
            require(driver != "none", "the host has no cpuidle driver, whose idle state ksched takes over")
            built, wanted = self.build(given, configured, release), [["ksched.ko", *KSCHED_PARAMS]]
        require(governor != "ladder", "the host's cpuidle governor is ladder, under which ksched's idle state is not "
                "chosen: menu or teo")
        return [[str(built / name), *parameters] for name, *parameters in wanted]

    def build(self, given, configured, release):
        """The directory under "dir" in which ksched.ko was built for the running kernel <release>."""
        source, directory = Path(configured.daemon.backend_libs) / "share/caladan/ksched", Path(given["dir"]) / "ksched"
        # the store's files are read-only, the build writes beside them
        shutil.copytree(source, directory, copy_function=shutil.copyfile)
        directory.chmod(0o755)
        command = ["make", "-C", str(self.root / "lib/modules" / release / "build"), f"M={directory}", "modules"]
        found = subprocess.run(command, env=BUILD_ENVIRONMENT, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                               stderr=subprocess.STDOUT, text=True, errors="replace")
        require(found.returncode == 0 and (directory / "ksched.ko").is_file(),
                f"ksched was not built for {release}: `{' '.join(command)}` exited with status {found.returncode}:\n"
                f"{found.stdout}")
        return directory

    def before(self, given, configured):
        # its own CPUs: the application's, which it hands out, is only in its argument vector
        cpus = [cpu for cpu in configured.daemon.cpus if cpu not in given["cpus"][:configured.owners]]
        device = f"rm -f {KSCHED_DEVICE} && mknod -m 600 {KSCHED_DEVICE} c {KSCHED_MAJOR} 0"
        return [process("ksched-device", ["/bin/sh", "-c", device], {}, cpus, dict(exit=0), SIGINT),
                process("iokerneld", configured.daemon.argv, {}, cpus, dict(log=RUNNING), SIGINT)]

    def ready(self, given, configured):
        line = IN_FORCE[given["stack"]["datapath"]].format(threads=configured.owners)
        return EVALSYNC | dict(log=line)


STACK = Caladan()
