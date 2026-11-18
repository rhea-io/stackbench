"""`run.py --benchmark B --backend V ... --site FILE`: a benchmark's matrix on a bare-metal site.

A site is two nodes with a real NIC each, no VM: the server node runs every case's guest case
phase (tests/guest/agent/case.py, bare_node.py) as root over ssh, on its experiment port (a PF the
site names by PCI address and interface: a bifurcated mlx5 port the kernel keeps, or an Intel port
bound to vfio-pci for each DPDK case and back after, stacks.NICS), and the client node runs the
load (Xylem in its root namespace, on the kernel's driver) on its own experiment port, launched by
the server node over ssh (tests/guest/agent/remote.py). What is reused unchanged: the plan
(plan.py), the guest spec (matrix.guest_spec), the plugin's guest side, the stacks' native
configuration (configured for the site: stacks.site_roles(), native.configure(site=)), the
Observer and the load sweep. What a VM run has and this has not: VFs, leases, QEMU, store images,
sudo on this host; the host intrusion of a measured case is the windows' foreign threads on both
nodes (observe.py "foreign").

The site file (load_site()) is JSON, written from the nodes' facts (nothing is ever found by
enumerating a node's devices): {site: label, prefix, root (the case roots on both nodes, under
remote.ROOT_PREFIX), irqbalance ("stop": stopped for the run on both nodes and started again after,
if it ran; anything else refuses a node where it runs), machine (the nodes' CPU, a flake
machines.<cpu>: every case is built for it, never for this host's), nic: {driver (the experiment
NIC's kernel driver, one of stacks.NICS), dpdk (how DPDK takes the port: NICS[driver]'s), speed_mbps
(the link's speed as ethtool shows it on the nodes, checked each case)}, server: {PORT, owner_cpus
(one per physical core on the port's NUMA node; a case of N owners takes the first N), observer_cpu},
client: {PORT, load_cpus (likewise), irq_cpus (the client port's queues, one IRQ each: the load CPUs
themselves, each queue's IRQ and XPS on the load CPU that uses it, bare_node.py), observer_cpu, ssh (the server node's ssh words to reach
the client node, after the site tools' ssh)}, nodes: {server, client: {ssh: this host's ssh words up
to the node, store: the nix copy store URI, ssh_options: NIX_SSHOPTS, measure: the node's measure lock
wrapper, gcroots and nix_store (where and with which nix-store every copied root becomes a GC root of the
node: its automatic GC keeps them), idle_units (optional: systemd units that must be idle before each case,
never stopped)}, and the server's optional agent_identity (a key this host's own ssh-agent holds and the
server node's ssh forwards, for the case phase's ssh to the client node)}, notes (optional: labels every
plan, case and summary carries, e.g. a firmware caveat)}, where PORT is pci, interface, address, mac,
numa_node (the port's), firmware (ethtool -i's firmware-version, checked each case) and control:
{interface, pci} (the node's ssh port, which no DPDK argument, bind or route may touch). The roles are
the file's alone: the node named server is the only one a port is ever bound on. A site without every one
of those, with a port whose PCI address is not one, a port on the control port's device, or a NIC
whose DPDK path the file misstates, is refused before anything runs. A NIC without hardware
timestamps (stacks.NICS: i40e, ixgbe) refuses Xylem's hardware timestamps and ntcp's residence
diagnostic: no point is ever measured on a clock the NIC does not keep.

Unprivileged throughout: plan, evaluate, build, the plugin's build checks, then `nix copy` of every
case's roots, the agent and the site's tools (tests.bareTools) to both nodes, then with both
nodes' measure locks held (remote.py hold through each node's measure wrapper) and irqbalance
stopped as the site says, per case: its spec put on the server node, its case phase run there
(sudo), its results fetched into cases/<name>/ and case.json written; summary.json last. Every
plan, case and summary carries "site".

--out: as a matrix's (matrix.py), with cases/<name>/host/ holding this host's logs of the case and
no vm/.
"""
import json
import os
from pathlib import Path
import re
import shlex
import subprocess
import sys
import tarfile
import tempfile
import time
import traceback
from dataclasses import replace

from . import measure as measuring, plan as planning, plugins
from .load import HARDWARE
from .boot import new_run, prepare_out
from .matrix import distribute, guest_spec, built_view, report
from .nix import NIX, Nix, select_kernel
from .plugin import RESERVED_FIELDS
from .process import Cancelled, Commands, defer_cancellation, require, save
import stacks
from stacks import native as stack_native

KIND = "bare"
BARE_TOOLS = ("tests", "bareTools")
# The plugins whose guest sides a site runs: each launches no DPDK process of its own beside its
# server's stack (ntcp-lab's dpdk_echo, for one, names the guest's PCI address itself).
BENCHMARKS = ("masstree",)
ROOT_PREFIX = "/tmp/stackbench-"
PCI = re.compile(r"[0-9a-f]{4}:[0-9a-f]{2}:[0-9a-f]{2}\.[0-7]")
INTERFACE = re.compile(r"[A-Za-z0-9_.-]{1,15}")
IPV4 = re.compile(r"\d{1,3}(\.\d{1,3}){3}")
UNIT = re.compile(r"[A-Za-z0-9@_.-]+\.service")
MAC = re.compile(r"[0-9a-f]{2}(:[0-9a-f]{2}){5}")
LABEL = re.compile(r"[a-z0-9-]+")
HOLD_SECONDS = 1800
# The case phase's cleanup on a site's server node (its spec's timeouts cleanup), in place of a guest's
# plan.GUEST_CLEANUP_SECONDS: stopping each of the phase's processes scans the node's /proc several times
# (process.session_members), and a host has some 500 processes to a guest's 150 while a measured case owns some
# 360 (every remote op is one), so its cleanup takes minutes (75 s at 41 ms a scan on c220g5) where a guest's
# takes seconds. The case's agent and case bounds grow by the difference.
SITE_CLEANUP_SECONDS = 600
# A node's units (site nodes.<role>.idle_units, e.g. a scheduler's worker that claims the measured cores but must
# be idle in the lease) are idle when their cgroup ran at most IDLE_SHARE of one CPU over IDLE_SAMPLE_SECONDS;
# a busy one is waited for up to IDLE_WAIT_SECONDS, never stopped.
IDLE_SHARE = 0.02
IDLE_SAMPLE_SECONDS = 5
IDLE_WAIT_SECONDS = 900
AGENT_SECONDS = 10
COPY_SECONDS = 3600
SSH_SECONDS = 60


def log(message):
    print(f"bare: {message}", file=sys.stderr, flush=True)


def check_cpus(path, role, cpus, name):
    require(isinstance(cpus, list) and cpus and all(type(c) is int and c >= 0 for c in cpus)
            and len(set(cpus)) == len(cpus), f"{path}: {role} {name} {cpus!r}")


def load_site(path):
    """The site file's JSON, refused unless it names everything a run needs (module docstring)."""
    site = json.loads(Path(path).read_text())
    require(isinstance(site, dict), f"{path}: not a JSON object")
    require(type(site.get("site")) is str and LABEL.fullmatch(site["site"]), f"{path}: site {site.get('site')!r}")
    require(type(site.get("prefix")) is int and 8 <= site["prefix"] <= 30, f"{path}: prefix {site.get('prefix')!r}")
    root = site.get("root")
    require(type(root) is str and root.startswith(ROOT_PREFIX) and os.path.normpath(root) == root,
            f"{path}: root {root!r} is not a directory under {ROOT_PREFIX}")
    nic = site.get("nic")
    require(isinstance(nic, dict) and set(nic) == {"driver", "dpdk", "speed_mbps"},
            f"{path}: nic {nic!r} (driver, dpdk, speed_mbps)")
    require(nic["driver"] in stacks.NICS, f"{path}: nic driver {nic['driver']!r}, not one of {', '.join(stacks.NICS)}")
    require(nic["dpdk"] == stacks.NICS[nic["driver"]]["dpdk"],
            f"{path}: nic dpdk {nic['dpdk']!r}: {nic['driver']}'s is {stacks.NICS[nic['driver']]['dpdk']!r}")
    require(type(nic["speed_mbps"]) is int and nic["speed_mbps"] > 0,
            f"{path}: nic speed_mbps {nic['speed_mbps']!r} (the link's speed, from ethtool on the nodes)")
    for role, cpus in (("server", "owner_cpus"), ("client", "load_cpus")):
        port = site.get(role)
        require(isinstance(port, dict), f"{path}: no {role}")
        require(type(port.get("pci")) is str and PCI.fullmatch(port["pci"]),
                f"{path}: {role} pci {port.get('pci')!r} is not a PCI address")
        require(type(port.get("interface")) is str and INTERFACE.fullmatch(port["interface"]),
                f"{path}: {role} interface {port.get('interface')!r}")
        require(type(port.get("address")) is str and IPV4.fullmatch(port["address"]),
                f"{path}: {role} address {port.get('address')!r}")
        require(type(port.get("mac")) is str and MAC.fullmatch(port["mac"]), f"{path}: {role} mac {port.get('mac')!r}")
        require(type(port.get("numa_node")) is int and port["numa_node"] >= 0,
                f"{path}: {role} numa_node {port.get('numa_node')!r} (the port's)")
        control = port.get("control")
        require(isinstance(control, dict) and set(control) == {"interface", "pci"}
                and type(control["interface"]) is str and INTERFACE.fullmatch(control["interface"])
                and type(control["pci"]) is str and PCI.fullmatch(control["pci"]),
                f"{path}: {role} control {control!r} (the node's ssh port: interface, pci)")
        require(control["interface"] != port["interface"] and not stack_native.same_device(control["pci"], port["pci"]),
                f"{path}: {role} port {port['interface']} ({port['pci']}) is on the control port's device "
                f"{control['interface']} ({control['pci']})")
        require(type(port.get("firmware")) is str and port["firmware"], f"{path}: {role} firmware "
                f"{port.get('firmware')!r} (ethtool -i's firmware-version, its first word)")
        check_cpus(path, role, port.get(cpus), cpus)
        require(type(port.get("observer_cpu")) is int and port["observer_cpu"] not in port[cpus],
                f"{path}: {role} observer_cpu {port.get('observer_cpu')!r} is missing or one of its {cpus}")
    require(len(site["server"]["owner_cpus"]) >= max(stacks.REQUESTABLE),
            f"{path}: {len(site['server']['owner_cpus'])} owner CPUs for up to {max(stacks.REQUESTABLE)} owners")
    client = site["client"]
    check_cpus(path, "client", client.get("irq_cpus"), "irq_cpus")
    # IRQ CPUs apart from the load's leave a load thread's TX queue (XPS) on another CPU than its RX IRQ (c199)
    require(client["irq_cpus"] == client["load_cpus"],
            f"{path}: client irq_cpus {client['irq_cpus']} are not the load CPUs {client['load_cpus']}: each client "
            "queue's IRQ and XPS go to the load CPU that uses it")
    words = client.get("ssh")
    require(isinstance(words, list) and words and all(type(w) is str and w for w in words),
            f"{path}: client ssh {words!r} (the server node's ssh words to the client node)")
    nodes = site.get("nodes")
    require(isinstance(nodes, dict) and set(nodes) == {"server", "client"}, f"{path}: nodes {nodes!r}")
    for role, node in nodes.items():
        require(isinstance(node.get("ssh"), list) and node["ssh"] and all(type(w) is str and w for w in node["ssh"]),
                f"{path}: nodes.{role}.ssh {node.get('ssh')!r}")
        require(type(node.get("store")) is str and node["store"].startswith("ssh-ng://"),
                f"{path}: nodes.{role}.store {node.get('store')!r}")
        require(type(node.get("measure")) is str and node["measure"].startswith("/"),
                f"{path}: nodes.{role}.measure {node.get('measure')!r} (the node's measure lock wrapper)")
        require(type(node.get("ssh_options", "")) is str, f"{path}: nodes.{role}.ssh_options")
        for key in ("gcroots", "nix_store"):
            require(type(node.get(key)) is str and node[key].startswith("/") and os.path.normpath(node[key]) == node[key],
                    f"{path}: nodes.{role}.{key} {node.get(key)!r} (the node's GC root directory and nix-store)")
        units = node.get("idle_units", [])
        require(isinstance(units, list) and all(type(u) is str and UNIT.fullmatch(u) for u in units),
                f"{path}: nodes.{role}.idle_units {units!r}")
    identity = nodes["server"].get("agent_identity")
    require(identity is None or (type(identity) is str and identity.startswith("/")),
            f"{path}: nodes.server.agent_identity {identity!r} (the key this host's agent forwards)")
    require("agent_identity" not in nodes["client"], f"{path}: only the server node's ssh forwards an agent")
    require(type(site.get("machine")) is str and LABEL.fullmatch(site["machine"]),
            f"{path}: machine {site.get('machine')!r} (the nodes' CPU, a flake machines.<cpu>)")
    require(site.get("irqbalance") in ("stop", "refuse"), f"{path}: irqbalance {site.get('irqbalance')!r}: "
            "\"stop\" (for the run) or \"refuse\" (a node where it runs)")
    notes = site.get("notes", [])
    require(isinstance(notes, list) and all(type(n) is str and n for n in notes), f"{path}: notes {notes!r}")
    known = {"site", "prefix", "root", "nic", "server", "client", "nodes", "machine", "irqbalance", "notes"}
    require(set(site) <= known, f"{path}: unknown keys {sorted(set(site) - known)}")
    return site


def check_timestamps(site, measure, diagnostic):
    """Refuses a run that would take a clock the site's NIC does not keep (stacks.NICS hardware_timestamps):
    Xylem's hardware timestamps (--measure-client-timestamps hardware or its diagnostic) or ntcp's
    residence diagnostic (rx timestamps of every frame)."""
    nic = site["nic"]["driver"]
    if stacks.NICS[nic]["hardware_timestamps"]:
        return
    wants = [what for what, given in (
        ("--measure-client-timestamps hardware", (measure or {}).get("client_timestamps") == HARDWARE),
        (f"--diagnostic {diagnostic}", diagnostic in (stacks.XYLEM_HARDWARE_TIMESTAMPS, stacks.NTCP_OWNER_RESIDENCE)))
             if given]
    require(not wants, f"{', '.join(wants)}: site {site['site']}'s NIC ({nic}) timestamps PTP frames only, no "
            "other frame in hardware")


def site_spec(site, case_root, ssh_client, tools, agent):
    """The guest spec's "site" (tests/guest/agent/bare.py) of one case."""
    # on the client node's observer CPU; a client command pins itself to the load CPUs
    helper = ["/usr/bin/sudo", "-n", f"{tools}/bin/taskset", "-c", str(site["client"]["observer_cpu"]),
              f"{tools}/bin/env", f"PATH={tools}/bin", f"{agent}/bin/stackbench-guest", "remote"]
    port = ("pci", "interface", "address", "mac", "numa_node", "control", "firmware")
    return dict(site=site["site"], prefix=site["prefix"], root=case_root, ssh_client=ssh_client, tools=tools,
                nic=dict(site["nic"]),
                server={key: site["server"][key] for key in (*port, "owner_cpus", "observer_cpu")},
                client={key: site["client"][key] for key in (*port, "load_cpus", "irq_cpus", "observer_cpu")}
                | dict(ssh=[f"{tools}/bin/ssh", *site["client"]["ssh"]], helper=helper))


def site_timeouts(timeouts):
    """A case's planning.timeouts() on a site: its agent and case bounds grown by SITE_CLEANUP_SECONDS's excess
    over the guest's cleanup."""
    extra = SITE_CLEANUP_SECONDS - planning.GUEST_CLEANUP_SECONDS
    return replace(timeouts, agent=timeouts.agent + extra, case=timeouts.case + extra)


def bare_spec(spec, site, case_root, ssh_client, tools, agent):
    """A matrix guest spec (matrix.guest_spec) made a site's: its out under the case root, the site's
    addresses, its cleanup bound (SITE_CLEANUP_SECONDS), its "site"."""
    return dict(spec, out=f"{case_root}/out", timeouts=dict(spec["timeouts"], cleanup=SITE_CLEANUP_SECONDS),
                network=dict(server=site["server"]["address"], client=site["client"]["address"], prefix=site["prefix"]),
                site=site_spec(site, case_root, ssh_client, tools, agent))


class Expanded(str):
    """A word of a node's command line its shell expands (Nodes.argv leaves it unquoted)."""


# The case phase's environment word that hands it the agent ssh forwarded (sudo resets the environment).
AGENT_SOCKET = Expanded('SSH_AUTH_SOCK="$SSH_AUTH_SOCK"')


class Nodes:
    """Both nodes over ssh, through this host's commands; tests substitute a fake. With `forward` the
    server node's ssh forwards this host's agent (start_agent()), for the case phase's ssh to the client."""

    def __init__(self, site, commands, forward=False):
        self.site, self.commands, self.forward = site, commands, forward

    def ssh(self, role):
        words = list(self.site["nodes"][role]["ssh"])
        return [words[0], "-A", *words[1:]] if self.forward and role == "server" else words

    def argv(self, role, words):
        """ssh to the node `role` running `words` (each quoted for the remote shell, but Expanded ones)."""
        return [*self.ssh(role), " ".join(word if isinstance(word, Expanded) else shlex.quote(str(word))
                                          for word in words)]

    def raw(self, role, text):
        return [*self.ssh(role), text]

    def output(self, role, words, name, seconds=SSH_SECONDS, check=True):
        return self.commands.output(self.argv(role, words), name, seconds, check=check)

    def run(self, role, words, name, seconds, stdin=None, stdout=None, check=True):
        return self.commands.run(self.argv(role, words), name, seconds, stdin=stdin, stdout=stdout, check=check)

    def start(self, role, words, name, stdin=None):
        return self.commands.start(self.argv(role, words), name, stdin=stdin)

    def copy(self, role, paths):
        node = self.site["nodes"][role]
        env = dict(os.environ, NIX_SSHOPTS=node.get("ssh_options", ""))
        # our own builds are unsigned; the node trusts the copying user (trusted-users)
        return self.commands.start([*NIX, "copy", "--no-check-sigs", "--to", node["store"], *paths], f"nix-copy-{role}",
                                   env=env)


def start_agent(commands, site, tools, directory):
    """An ssh-agent of this host's own (the site's nodes.server.agent_identity in it) whose socket the run's ssh
    to the server node forwards: the case phase reaches the client node with the key both nodes authorize, and
    neither node's keys change. It ends with `commands`' cleanup. Returns its socket, or None for a site without
    an agent identity."""
    identity = site["nodes"]["server"].get("agent_identity")
    if identity is None:
        return None
    socket = Path(directory) / "agent.sock"
    commands.start([f"{tools}/bin/ssh-agent", "-D", "-a", str(socket)], "ssh-agent")
    end = time.monotonic() + AGENT_SECONDS
    while not socket.exists():
        require(time.monotonic() < end, f"ssh-agent made no socket {socket} in {AGENT_SECONDS} s")
        time.sleep(0.1)
    os.environ["SSH_AUTH_SOCK"] = str(socket)
    commands.output([f"{tools}/bin/ssh-add", identity], "ssh-add")
    return str(socket)


def add_gc_roots(nodes, role, paths):
    """Each of `paths` a GC root on the node (nodes.<role>.gcroots: nix-store --add-root --indirect), so that its
    automatic GC keeps them for the run; the node's own nix-store (nodes.<role>.nix_store) makes them."""
    node = nodes.site["nodes"][role]
    directory = node["gcroots"]
    words = ["mkdir", "-p", directory]
    for path in paths:
        words += [Expanded("&&"), node["nix_store"], "--add-root", f"{directory}/{Path(path).name}", "--indirect",
                  "-r", path]
    _, text = nodes.output(role, words, f"gc-roots-{role}", COPY_SECONDS)
    return dict(directory=directory, roots=len(paths))


def units_idle(nodes, role, site):
    """Waits until every unit of nodes.<role>.idle_units ran at most IDLE_SHARE of a CPU over IDLE_SAMPLE_SECONDS
    (its cgroup's cpu.stat usage_usec), at most IDLE_WAIT_SECONDS; never stops one. Returns what each did."""
    units = site["nodes"][role].get("idle_units", [])
    found = {}
    for unit in units:
        stat = f"/sys/fs/cgroup/system.slice/{unit}/cpu.stat"
        started, waited = time.monotonic(), []
        while True:
            _, text = nodes.output(role, ["sh", "-c", f"grep usage_usec {stat}; sleep {IDLE_SAMPLE_SECONDS}; "
                                          f"grep usage_usec {stat}"], f"idle-{role}-{unit}",
                                   IDLE_SAMPLE_SECONDS + SSH_SECONDS)
            usage = [int(line.split()[1]) for line in text.splitlines() if line.startswith("usage_usec")]
            require(len(usage) == 2, f"{role} node: {stat} shows no usage_usec: {text[-500:]}")
            share = (usage[1] - usage[0]) / (IDLE_SAMPLE_SECONDS * 1e6)
            waited.append(round(share, 4))
            if share <= IDLE_SHARE:
                break
            require(time.monotonic() - started < IDLE_WAIT_SECONDS,
                    f"{role} node: {unit} stayed busy ({waited}) for {IDLE_WAIT_SECONDS} s; it is not stopped here")
            log(f"{role} node: {unit} busy ({share:.3f} CPU), waiting")
            time.sleep(30)
        found[unit] = dict(cpu_shares=waited, waited_seconds=round(time.monotonic() - started, 1), idle=True)
    return found


def ssh_client(nodes):
    """This host's address as the server node sees its ssh connection (SSH_CONNECTION's first word)."""
    _, text = nodes.commands.output(nodes.raw("server", "echo $SSH_CONNECTION"), "ssh-connection")
    words = text.split()
    require(len(words) == 4 and IPV4.fullmatch(words[0]), f"the server node's SSH_CONNECTION is {words}")
    return words[0]


class Hold:
    """A node's measure lock, held through its measure wrapper (remote.py hold) until released."""

    def __init__(self, nodes, role, tools, agent):
        self.nodes, self.role = nodes, role
        self.words = [nodes.site["nodes"][role]["measure"], f"{tools}/bin/env", f"PATH={tools}/bin",
                      f"{agent}/bin/stackbench-guest", "remote", "hold"]
        self.proc = self.log = None
        self.record = dict(node=role, argv=self.words)

    def __enter__(self):
        started = time.monotonic()
        self.proc, self.log = self.nodes.start(self.role, self.words, f"hold-{self.role}", stdin=subprocess.PIPE)
        end = started + HOLD_SECONDS
        while "held" not in Path(self.log).read_text(errors="replace").split():
            require(self.proc.poll() is None, f"{self.role} node: the measure hold exited ({self.proc.returncode}): "
                    f"{Path(self.log).read_text(errors='replace')[-2000:]}")
            require(time.monotonic() < end, f"{self.role} node: its measure lock not held in {HOLD_SECONDS} s")
            time.sleep(0.5)
        self.record["waited_seconds"] = round(time.monotonic() - started, 3)
        return self

    def __exit__(self, *_):
        if self.proc is not None:
            self.proc.stdin.close()
            self.nodes.commands.wait(self.proc, SSH_SECONDS)
            self.record["released"] = True


def irqbalance(nodes, site, role):
    """Whether irqbalance runs on the node; with site irqbalance "stop" it is stopped (returns True, to
    be started again), else a node where it runs is refused."""
    code, text = nodes.output(role, ["systemctl", "is-active", "irqbalance"], f"irqbalance-{role}", check=False)
    if text.strip() != "active":
        return False
    require(site["irqbalance"] == "stop", f"{role} node: irqbalance runs and would move the cases' IRQ pins "
            "(site irqbalance \"stop\" stops it for the run)")
    nodes.output(role, ["sudo", "-n", "systemctl", "stop", "irqbalance"], f"irqbalance-stop-{role}")
    return True


def nodes_forward(site):
    """Whether the run's ssh to the server node forwards this host's agent (start_agent())."""
    return site["nodes"]["server"].get("agent_identity") is not None


def bare_record(plan_case, case, site, timeouts, spec):
    return dict(name=case.name, benchmark=case.benchmark, variant=case.variant.name, owners=case.owners,
                kind=case.kind, passed=False, run=True, roots=plan_case["roots"], build=plan_case["build"],
                diagnostic=plan_case["diagnostic"], stack=case.stack, native_owners=case.native_owners,
                site=site["site"], site_roles=dict(server=site["nodes"]["server"]["ssh"][-1],
                                                    client=site["nodes"]["client"]["ssh"][-1]),
                firmware=dict(server=site["server"]["firmware"], client=site["client"]["firmware"]),
                site_notes=list(site.get("notes", [])), guest=dict(kernel=None, boot_id=None), server_port=None,
                client_port=None,
                server_kernel_inet_sockets=None, timeouts=timeouts.to_json() | dict(cleanup=SITE_CLEANUP_SECONDS),
                ssh_agent=dict(forwarded=nodes_forward(site), identity=site["nodes"]["server"].get("agent_identity"),
                               scope="the server node's ssh of the case phase alone (ssh -A), for its ssh to the "
                                     "client node; this host's own ssh-agent, ended with the run")) \
        | (dict(measure=True, measurement_complete=False) if case.measure else {}) \
        | ({"load": spec["case"]["load"]} if "load" in spec["case"] else {}) \
        | (dict(ntcp_rev=spec["case"]["ntcp_rev"], discarded_definition=stack_native.DISCARDED_DEFINITION)
           if case.stack == "ntcp" else {})


def merge_guest(record, guest, measure):
    """The case phase's record into case.json, as matrix.merge_guest does without VFs, with both ports' queue maps
    (bare_node.py: per queue pair its IRQ CPUs and XPS, as set up and after each phase)."""
    record["guest"] = dict(kernel=(guest.get("guest") or {}).get("kernel"), boot_id=None)
    ports = guest.get("ports") or {}
    record["server_port"], record["client_port"] = ports.get("server"), ports.get("client")
    record["queue_map"] = guest.get("queue_map")
    delta = (guest.get("client_vf") or {}).get("delta")
    if delta and record["client_port"] is not None:
        record["client_port"] = dict(record["client_port"], **delta)
    record["server_kernel_inet_sockets"] = guest.get("server_kernel_inet_sockets")
    record["problems"] = guest.get("problems", [])
    for key, value in (guest.get("fields") or {}).items():
        if key in RESERVED_FIELDS or key == "site" or (measure and key in ("measure", "measurement_complete")) \
                or key in record:
            record["problems"].append(f"the plugin's case.json field {key!r} belongs to the framework")
            guest["passed"] = False
        else:
            record[key] = value
    if guest.get("error"):
        record["guest_error"] = guest["error"]
    record["guest_cleanup"] = guest.get("cleanup")
    record["guest_passed"] = guest.get("passed") is True


def merge_measure(record, directory, site):
    """A measured case's "host" in measure.json: the site and each window's foreign threads on both
    nodes (observe.py), complete only if the case phase passed."""
    path = directory / "measure.json"
    if not path.is_file():
        record["measurement_complete"] = False
        if record.get("guest_passed") is True:
            record["problems"].append("the measured case wrote no measure.json")
            record["guest_passed"] = False
        return
    value = json.loads(path.read_text())
    points = (value.get("results") or {}).get("points") or []
    value["host"] = dict(kind="bare", site=site["site"], complete=record.get("guest_passed") is True,
                         windows=[dict(window=point.get("window"), foreign=(point.get("observe") or {}).get("foreign"))
                                  for point in points])
    if not value["host"]["complete"]:
        value["host"]["incomplete_reason"] = "guest case was not confirmed successful; measurement windows may be missing"
    save(path, value)
    record["measurement_complete"] = value["host"]["complete"]


def fetch(nodes, out_dir, directory, tools, agent, seconds):
    """The case phase's results (its out directory on the server node) into cases/<name>/."""
    staging = directory / ".guest"
    staging.mkdir()
    archive = directory / "host" / "results.tar"
    with archive.open("xb") as sink:
        nodes.run("server", ["sudo", "-n", f"{tools}/bin/env", f"PATH={tools}/bin", f"{agent}/bin/stackbench-guest",
                             "remote", "get", out_dir], "fetch", seconds, stdout=sink)
    with tarfile.open(archive) as tar:
        for member in tar.getmembers():
            target = os.path.normpath(staging / member.name)
            require((member.isfile() or member.isdir()) and (target == str(staging) or target.startswith(f"{staging}/")),
                    f"results member {member.name} is not a file or directory under the results")
        tar.extractall(staging)
    archive.unlink()


def run_case(nodes, case, plan_case, spec, timeouts, site, tools, agent, out):
    directory = out / "cases" / case.name
    (directory / "host").mkdir(parents=True, exist_ok=True)
    commands = Commands(directory / "host", time.monotonic() + timeouts.case)
    case_nodes = Nodes(site, commands, nodes.forward)
    record = bare_record(plan_case, case, site, timeouts, spec)
    root = spec["site"]["root"]
    helper = ["sudo", "-n", f"{tools}/bin/env", f"PATH={tools}/bin", f"{agent}/bin/stackbench-guest", "remote"]
    try:
        save(directory / "host" / "spec.json", spec)
        with (directory / "host" / "spec.json").open("rb") as source:
            case_nodes.run("server", [*helper, "put", f"{root}/spec.json"], "put-spec", SSH_SECONDS, stdin=source)
        phase = dict(argv=["sudo", "-n", f"{tools}/bin/env", f"PATH={tools}/bin", "HOME=/root",
                           *([AGENT_SOCKET] if nodes.forward else []),
                           f"{agent}/bin/stackbench-guest", "case", "--spec", f"{root}/spec.json"])
        try:
            code, text = case_nodes.run("server", phase["argv"], "case-phase", timeouts.agent, check=False)
            phase.update(returncode=code, output=text[-4000:])
        finally:
            save(directory / "host" / "guest-phase.json", phase)
            try:
                fetch(case_nodes, spec["out"], directory, tools, agent, planning.FETCH_SECONDS)
                distribute(directory / ".guest", directory, out, case.measure)
            except Exception as error:
                record["fetch_error"] = str(error)
        guest = json.loads((directory / "guest/case.json").read_text())
        merge_guest(record, guest, case.measure)
        if case.measure:
            merge_measure(record, directory, site)
        require(phase["returncode"] == 0 or not record["guest_passed"], "the case phase failed after passing")
        record["passed"] = record["guest_passed"] and (not case.measure or record["measurement_complete"])
    except Cancelled as error:
        record.update(passed=False, error=str(error))
        raise
    except Exception as error:
        record.update(passed=False, error=str(error) or type(error).__name__, traceback=traceback.format_exc())
    finally:
        with defer_cancellation():
            try:
                commands.cleanup()
                cleanup = dict(passed=(record.get("guest_cleanup") or {}).get("passed") is True)
            except Exception as error:
                cleanup = dict(passed=False, error=str(error))
            record["cleanup"] = cleanup
            record["passed"] = record["passed"] is True and cleanup["passed"]
            save(directory / "case.json", record)
    stop = None if record["cleanup"]["passed"] else f"node restoration after {case.name} is unconfirmed"
    return record, stop


def summarize(plugin, plan, records, cleanup, stopped, site, total):
    kernels = {r["guest"]["kernel"] for r in records if r["guest"]["kernel"]}
    cases = [dict(name=r["name"], variant=r["variant"], owners=r["owners"], kind=r["kind"], diagnostic=r["diagnostic"],
                  passed=r["passed"], run=r["run"]) for r in records]
    passed = (len(records) == total and all(r["passed"] for r in records) and cleanup["passed"] and not stopped
              and len(kernels) == 1)
    return dict(benchmark=plugin.name, site=site["site"], site_notes=list(site.get("notes", [])),
                firmware=dict(server=site["server"]["firmware"], client=site["client"]["firmware"]),
                kernel=sorted(kernels)[0] if len(kernels) == 1 else (sorted(kernels) or None),
                build_type=plan["build_type"], diagnostic=plan["diagnostic"], sources=plan["sources"], passed=passed,
                cases=cases, refused=plan["refused"], cleanup=cleanup, stopped=stopped) \
        | (dict(measure=plan["measure"]) if plan.get("measure") else {})


def measure_settings(args):
    """The run's measure settings without a VM's CPU map (--measure-cpus, --emulator-cpu are refused)."""
    given = [flag for flag, value in (("--measure-cpus", args.measure_cpus), ("--emulator-cpu", args.emulator_cpu))
             if value is not None]
    require(not given, f"{', '.join(given)}: a bare-metal site has no VM to pin")
    found = measuring.settings(args.measure, args.measure_window, None, None, stacks.GUEST_CPUS, args.measure_repeats,
                               args.measure_open_loop_rps, args.measure_repeats_at, args.measure_concurrency,
                               args.measure_open_loop_connections, args.measure_points,
                               args.measure_client_timestamps, args.profile_point)
    require(found is None or "profile_point" not in found, "--profile-point: not on a bare-metal site")
    return found


def prepare(args, root):
    """The whole run on a site; returns run.py's exit status."""
    require(not args.pf, "--site runs on a bare-metal site's experiment ports: --pf is refused")
    site = load_site(args.site)
    plugin = plugins.load(args.benchmark)
    require(plugin.name in BENCHMARKS, f"--site runs {', '.join(BENCHMARKS)} only, not {plugin.name}")
    measure = measure_settings(args)
    check_timestamps(site, measure, args.diagnostic)
    build_type = planning.build_type(args.build_type, args.flamegraphs)
    require(not args.flamegraphs, "--flamegraphs: not on a bare-metal site")
    workers = planning.parse_workers(args.workers)
    variants = planning.select(plugin, args.all, args.backend)
    bad = sorted({v.stack for v in variants} - set(stacks.BARE_STACKS))
    require(not bad, f"--site runs the stacks {', '.join(stacks.BARE_STACKS)} only, not {', '.join(bad)}")
    if not args.plan:
        require(args.out, "--out names the results directory")
    out = None if args.plan else prepare_out(args.out.resolve())
    scratch = tempfile.TemporaryDirectory(prefix="stackbench-bare-plan-") if args.plan else None
    commands = Commands(out / "logs/prepare" if out else Path(scratch.name), time.monotonic() + 4 * args.build_timeout)
    sweep = dict(repeats=measure["repeats"], open_loop_rps=measure["open_loop_rps"],
                 repeats_at=measure.get("repeats_at"), concurrencies=measure.get("concurrencies"),
                 open_loop_connections=measure.get("open_loop_connections"), points=measure.get("points"),
                 timestamps=measure.get("client_timestamps")) if measure else {}
    cases = planning.make_cases(plugin, variants, workers, False, measure is not None, **sweep,
                                diagnostic=args.diagnostic, everything=args.all)
    for case in cases:
        stacks.site_roles(case.stack, case.native_owners, site)
    if any(case.stack == "ix" for case in cases):
        stack_native.check_ix_source(root / "stacks/ix")
    nix = Nix(commands, str(root), args.build_cores, args.build_timeout)
    kernel, _ = select_kernel(nix.eval("tests.kernels"), args.kernel or nix.eval("tests.defaultKernel"))
    all_timeouts = [site_timeouts(planning.timeouts(case, plugin.budget(case), args.boot_timeout)) for case in cases]
    requests, per_case = planning.root_requests(plugin, cases, kernel)
    # No VM boots here: no guest system, no QEMU or image tools; a case's roots are the agent and the
    # plugin's and variant's, beside the site's tools.
    for keys in per_case.values():
        keys.remove("guest.system")
    requests = {key: value for key, value in requests.items() if key != "guest.system" and not key.startswith("host.")}
    requests["bare.tools"] = (BARE_TOOLS, ())
    entries = planning.evaluate(nix, requests, build_type, site["machine"])
    refused = planning.refused(plugin, variants, workers)
    no_case = [planning.no_case_text(variant, owners) for variant, owners in planning.no_cases(variants, workers)]
    # no guest kernel: each case records its server node's (host facts)
    plan = planning.plan_json(plugin, None, workers, cases, entries, per_case, build_type,
                              planning.sources(commands, root), measure, refused, no_case)
    if measure:
        # no VM to pin (measure_settings())
        del plan["measure"]["vcpus"], plan["measure"]["emulator"]
    plan["site"] = site["site"]
    plan["machine"] = site["machine"]
    plan["site_config"] = site
    plan["bare_tools"] = entries["bare.tools"]["drv"]
    if args.plan:
        if args.json:
            print(json.dumps(plan, indent=2))
        else:
            print(f"site {site['site']}: {len(cases)} cases: " + ", ".join(case.name for case in cases))
            for case in plan["cases"]:
                print(f"  {case['name']}: " + " ".join(case["roots"]))
            print(f"  tools: {plan['bare_tools']}")
        commands.cleanup()
        scratch.cleanup()
        return 0
    save(out / "plan.json", plan)
    flat = planning.flat_entries(entries)
    paths = nix.build(dict(roots=flat))["roots"]
    built = {case.name: built_view(entries, paths, per_case[case.name]) for case in cases}
    for case in cases:
        plugin.check_build(case, built[case.name], commands)
    tools, agent = paths["bare.tools"], paths["guest.agent"]
    closure = sorted({paths[key] for keys in per_case.values() for key in planning.case_root_keys(entries, keys)}
                     | {tools, agent})
    nodes = Nodes(site, commands)
    gc_roots = {}
    for role in ("server", "client"):
        log(f"copying {len(closure)} roots to the {role} node")
        proc, copy_log = nodes.copy(role, closure)
        code = commands.wait(proc, COPY_SECONDS)
        require(code == 0, f"nix copy to the {role} node failed ({code}): {Path(copy_log).read_text()[-2000:]}")
        gc_roots[role] = add_gc_roots(nodes, role, closure)
    run_id = new_run(args.state.resolve()).name
    total = planning.matrix_seconds(all_timeouts, args.timeout)
    records, stopped, errors, held, restarted = [], None, [], [], []
    deadline_commands = Commands(out / "logs/host", time.monotonic() + total)
    forward = start_agent(deadline_commands, site, tools, out / "logs") is not None
    host_nodes = Nodes(site, deadline_commands, forward)
    seen = ssh_client(host_nodes)
    try:
        with Hold(host_nodes, "server", tools, agent) as server_hold, Hold(host_nodes, "client", tools, agent) as client_hold:
            held += [server_hold.record, client_hold.record]
            for role in ("server", "client"):
                if irqbalance(host_nodes, site, role):
                    restarted.append(role)
            try:
                for case, timeouts in zip(cases, all_timeouts):
                    planned = next(c for c in plan["cases"] if c["name"] == case.name)
                    spec = bare_spec(guest_spec(plugin, case, built[case.name], timeouts, planned["build"],
                                                plan["sources"]),
                                     site, f"{site['root']}/{run_id}/{case.name}", seen, tools, agent)
                    if stopped:
                        record = bare_record(planned, case, site, timeouts, spec)
                        record.update(run=False, error=f"not run: {stopped}", cleanup=dict(passed=True))
                        (out / "cases" / case.name).mkdir(parents=True, exist_ok=True)
                        save(out / "cases" / case.name / "case.json", record)
                        records.append(record)
                        continue
                    log(f"case {case.name}")
                    idle = {role: units_idle(host_nodes, role, site) for role in ("server", "client")}
                    record, stopped = run_case(host_nodes, case, planned, spec, timeouts, site, tools, agent, out)
                    record["idle_units"] = idle
                    save(out / "cases" / case.name / "case.json", record)
                    records.append(record)
                    log(f"case {case.name}: {'passed' if record['passed'] else 'FAILED'}")
            finally:
                with defer_cancellation():
                    for role in restarted:
                        try:
                            host_nodes.output(role, ["sudo", "-n", "systemctl", "start", "irqbalance"],
                                              f"irqbalance-start-{role}")
                        except Exception as error:
                            errors.append(f"irqbalance on the {role} node not started again: {error}")
    except Cancelled as error:
        stopped = stopped or f"cancelled: {error}"
    except Exception as error:
        errors.append(str(error) or type(error).__name__)
        stopped = stopped or f"run failed: {error}"
    finally:
        with defer_cancellation():
            try:
                deadline_commands.cleanup()
                commands.cleanup()
            except Exception as error:
                errors.append(f"processes: {error}")
            cleanup = dict(passed=not errors and all(r["cleanup"]["passed"] for r in records), errors=errors,
                           holds=held, irqbalance_stopped=restarted, gc_roots=gc_roots)
            save(out / "summary.json", summarize(plugin, plan, records, cleanup, stopped, site, len(cases)))
    return report(out, 0)
