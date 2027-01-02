"""VPP in a cell: the vpp process on CPUs of its own, the main thread's and then one worker's per application thread;
the application is its client through VCL (vcl.conf) and the application socket in /run/vpp.

The port gets its address through VPP's CLI once VPP runs, a one-shot step per command. VPP leaves an mlx5 port with
its kernel driver: it binds a whitelisted port to UIO, but none of Mellanox's (dpdk/device/init.c
dpdk_bind_devices_to_uio()).
"""
from pathlib import Path
import re
from signal import SIGTERM

from stacks.native import VPP_APP_SOCKET, check_eal_devices, ready_commands, vpp_cli

from parts import Stack, dpdk_host, dpdk_losses, port_mtu, process, written

# VPP listens for its CLI and, its session layer enabled, for applications (native.daemon_ready()).
LISTENS = '[ -S "$1" ] && [ -S "$2" ]'
# vppctl exits 0 for a refused command too. The commands run here answer nothing when they are obeyed, so that any
# answer is a refusal ("Interface in the error state", "unknown interface `native0 up'").
OBEYED = 'answer=$("$@" 2>&1); status=$?; printf "%s\\n" "$answer"; [ "$status" -eq 0 ] && [ -z "$answer" ]'
# The sum of every thread's "<n> segments retransmitted" (tcp_worker_stats_t rxt_segs), a line that `show tcp stats`
# leaves out while it is 0; an answer that names no thread is none.
# Diagnosis only: the full answers stay in the Run's directory, where the runner starts this once before the load and
# once after it. A frame that the full send ring refuses is in `show errors` and in the interface's tx-error alone.
RETRANSMITS = '''answer=$("$@") || exit 1
case $answer in *Thread*) ;; *) printf "%s\\n" "$answer" >&2; exit 1 ;; esac
kept=vpp-counters-before.txt
[ ! -e "$kept" ] || kept=vpp-counters-after.txt
{
  printf "== show tcp stats\\n%s\\n" "$answer"
  for what in errors "interface native0" "hardware-interfaces native0 detail"; do
    printf "== show %s\\n" "$what"
    "$1" "$2" "$3" show $what || exit 1
  done
} > "$kept" || exit 1
total=0
while read -r count what; do
  case $what in "segments retransmitted"*) total=$((total + count)) ;; esac
done <<END
$answer
END
echo "$total"'''
# Its runtime directory (native.py's startup.conf) and that of its EAL, which names itself vpp and runs --in-memory.
LEFTOVERS = (str(Path(VPP_APP_SOCKET).parents[1]), "/var/run/dpdk/vpp")


def shell(script, *arguments):
    return ["/bin/sh", "-c", script, "sh", *arguments]


class Vpp(Stack):
    # Its buffers and EAL's pools alone are of hugepages, fewer than the live tests' at any size of its rings
    # (native.vpp_rings(): 40 pages a worker at MTU 9000); the connections' fifos are of the kernel's own pages.
    def host(self, given, configured):
        nic = given["nic"]
        startup = written(configured, "startup.conf")
        eal = []
        for pci, body in re.findall(r"\bdev\s+(\S+)\s*\{([^}]*)\}", startup):
            found = re.search(r"\bdevargs\s+(\S+)", body)
            eal.extend(["-a", f"{pci},{found.group(1)}" if found else pci])
        check_eal_devices(eal, nic["pci"], "vpp's EAL arguments",
                          driver=nic["driver"], settings=given.get("tuning"), include_nic_devargs=False)
        # VPP configures the port MTU through DPDK (dpdk/device/common.c), which mlx5 leaves on the kernel interface
        files = port_mtu(given)
        return dpdk_host(given, LEFTOVERS) | (dict(files=files) if files else {}) \
            | dict(retransmits=shell(RETRANSMITS, *vpp_cli(configured.daemon), "show", "tcp", "stats"),
                   ring_losses=dpdk_losses(given, cli=vpp_cli(configured.daemon)))

    def before(self, given, configured):
        daemon = configured.daemon
        listens = shell(LISTENS, vpp_cli(daemon)[-1], VPP_APP_SOCKET)
        return [process("vpp", daemon.argv, {}, daemon.cpus, dict(exec=listens), SIGTERM),
                *(process(f"vpp-cli-{number}", shell(OBEYED, *command), {}, daemon.cpus, dict(exit=0), SIGTERM)
                  for number, command in enumerate(ready_commands(daemon), 1))]


STACK = Vpp()
