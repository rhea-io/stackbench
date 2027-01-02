"""bin/stackbench-launch: how one cell (an application on a stack) starts on a server.

Reads one JSON object on stdin (INPUT), writes the cell's configuration files under its "dir" only and prints
one JSON object: what the server's NIC must be ("nic"), what a stack needs of the host (such as "modules") and the
processes to start, in order ("processes": name, argv, the variables to add to the environment, the CPUs it starts
on, how to see that it is ready, the signal that stops it), the last one the application. It starts nothing and
changes nothing else on the host; it reads how many hugepages are free. An error is exit status 1 with the reason
on stderr. An argument names another root than "/" to read the host under (tests). A second one, "privileged", is the
recorder's alone (record/record.py): root starts the processes, whoever runs this.
Optional "ring_losses" runs once before load and once after drain. It prints a nonnegative receive-ring loss total
(since driver load where the kernel counts) or fails with a reason on stderr and no total. Linux and gVisor (ethtool)
and Caladan DirectPath (Verbs) print a decimal integer. ntcp, DPDK telemetry and VPP print one JSON object with
"count" (integer) and "source" (ntcp's "rx_missed", the xstat "rx_out_of_buffer" or "rx_missed_errors", or the
Verbs fallback "verbs.out_of_buffer"). Only ntcp's fallback adds "rx_missed_unmeasured", its nonempty, trimmed reason.
The first read pins the source and any Verbs path in <dir>/ring_losses.source. Later reads refuse a change.
Launching the cell clears the pin. Remove it before retrying the cell with the same command and directory.
The runner must reject unknown or changed sources and decreases, and keep the source and any reason with the difference.
Optional "anon_huge_pages" prints the kB the application has in transparent huge pages, or fails likewise. The runner
appends the PID of the application's own process and runs it once, after the drain and before the stop.

The cell is fixed at build time (default.nix: the application, the stack, their store paths). How a stack is
configured is launch/stacks' (native.render()) and how an application starts is its plugin's (<app>_server.py),
the live tests' own code. What only a runner outside them needs is here: in this module the input, the split of
the CPUs and the checks of every cell, in app_<app>.py and stack_<stack>.py each one's own part (parts.py App and
Stack).
"""
import importlib
import ipaddress
import json
from pathlib import Path
import sys

import stacks
from stacks import native, require

from parts import EAL_ENVIRONMENT, in_directory, process, reported, ring_losses

# The input's fields and their types; each is required, any other is an error.
INPUT = dict(dir=str, address=str, prefix=int, peers=list, port=int, connections=int, mtu=int, cpus=list, nic=dict,
             app=dict, stack=dict)
NIC = dict(interface=str, pci=str, driver=str)
# Every application's settings with their defaults. threads: its owners, each a worker with a listener of its own, on
# a CPU of its own.
APP_SETTINGS = dict(threads=1)


def fields(value, schema, what, optional=False):
    """<value>, refused unless it is an object of exactly the fields of <schema> ({name: type}), or with <optional>
    of some of them."""
    require(type(value) is dict, f"{what} is {json.dumps(value)}, not an object")
    unknown, missing = sorted(set(value) - set(schema)), [name for name in schema if name not in value]
    require(not unknown, f"{what} has unknown fields: {', '.join(unknown)} (it takes {', '.join(schema) or 'none'})")
    require(optional or not missing, f"{what} lacks {', '.join(missing)}")
    for name, found in value.items():
        # type(), not isinstance(): JSON's true is no integer
        require(type(found) is schema[name], f"{what}: {name} is {json.dumps(found)}, not of type "
                f"{schema[name].__name__}")
    return value


def settings(given, defaults, what):
    """<defaults> with the settings <given>, which may name only those, each of its default's type."""
    return defaults | fields(given, {name: type(value) for name, value in defaults.items()}, what, optional=True)


def ipv4(text, what):
    try:
        return ipaddress.IPv4Address(text)
    except ValueError as error:
        raise stacks.StackError(f"{what}: {error}") from None


def read(text):
    """The input <text>, checked: every field, and that they hold together."""
    try:
        value = json.loads(text)
    except ValueError as error:
        raise stacks.StackError(f"the input is not JSON: {error}") from None
    value = fields(value, INPUT, "the input")
    fields(value["nic"], NIC, "nic")
    directory = Path(value["dir"])
    require(directory.is_absolute() and directory.is_dir(), f"dir {value['dir']!r} is not an existing absolute directory")
    require(value["nic"]["interface"], "nic: interface is empty")
    require(native.PCI_ADDRESS.fullmatch(value["nic"]["pci"]), f"nic: pci {value['nic']['pci']!r} is not a PCI address "
            "(dddd:bb:dd.f, lower case)")
    require(1 <= value["prefix"] <= 32, f"prefix {value['prefix']} is not 1 to 32")
    address = ipv4(value["address"], "address")
    network = ipaddress.IPv4Network((address, value["prefix"]), strict=False)
    require(value["peers"], "peers names no client")
    for peer in value["peers"]:
        found = ipv4(peer, "peers")
        require(found != address, f"peers: {peer} is the server's own address")
        require(found in network, f"peers: {peer} is not on the server's link {network}")
    require(1 <= value["port"] <= 65535, f"port {value['port']} is not 1 to 65535")
    for name in ("connections", "mtu"):
        require(value[name] > 0, f"{name} {value[name]} is not positive")
    cpus = value["cpus"]
    require(all(type(cpu) is int and cpu >= 0 for cpu in cpus) and len(set(cpus)) == len(cpus),
            f"cpus {json.dumps(cpus)} are not distinct CPU numbers")
    return value


def split(stack, cpus, owners, housekeeping=0):
    """The server's CPUs <cpus> by role: the application's <owners> owners get the first ones on every stack, then the
    stack's daemon, then <housekeeping> for its threads that stay off both. CPUs beyond those stay unused."""
    require(owners in stacks.supported_owners(stack),
            f"{stack} serves with {', '.join(map(str, stacks.supported_owners(stack)))} threads, not {owners}")
    daemon = stacks.helper_count(stack, owners)
    needed = owners + daemon + housekeeping
    require(len(cpus) >= needed, f"{stack} needs {needed} CPUs ({owners} for the application's threads"
            + (f", {daemon} for its daemon" if daemon else "")
            + (f", {housekeeping} for its housekeeping" if housekeeping else "") + f"); cpus names {len(cpus)}")
    return dict(application=cpus[:owners], daemon=cpus[owners:owners + daemon],
                housekeeping=cpus[owners + daemon:needed])


def check_hugepages(stack, more, app, root=Path("/")):
    """Refuses a host without the free hugepages the live tests run <stack> with (stacks.HUGEPAGES), <more> of each size
    ({KiB: count}) beyond them and <app>, those the application takes itself."""
    for size, count in sorted(stacks.hugepages(stack, app).items()):
        count += more.get(size, 0)
        path = root / f"sys/kernel/mm/hugepages/hugepages-{size}kB/free_hugepages"
        free = int(path.read_text()) if path.is_file() else 0
        own = f" ({app[size]} of them for the application)" if app.get(size) else ""
        require(free >= count, f"{stack} needs {count} free hugepages of {size} kB{own}; the host has {free} ({path})")


def check_mount(app, size, root=Path("/")):
    """Refuses a host without a hugetlbfs of pages of <size> KiB where <app> takes its own from
    (stacks.HUGEPAGE_MOUNTS). With one of another size there, DPDK would take those pages instead, without a word
    (lib/eal/linux/eal_hugepage_info.c get_hugepage_dir())."""
    path, wanted = stacks.HUGEPAGE_MOUNTS[size], f"pagesize={size >> 10}M"
    mounts = [line.split() for line in (root / "proc/mounts").read_text().splitlines()]
    found = [(kind, options) for _, where, kind, options, *_ in mounts if where == path]
    require(found and all(kind == "hugetlbfs" and wanted in options.split(",") for kind, options in found),
            f"{app} takes its hugepages from {path}, a hugetlbfs with {wanted}; the host has "
            f"{' and '.join(f'{kind} ({options})' for kind, options in found) or 'nothing'} mounted there")


def cell_buffers(name, buffers):
    # The other stacks take the small applications' buffer size with their ports.
    # Caladan stays out: they keep the authors' constant window there, TCP_DEFAULT_WIN, 0x1FFFF.
    if buffers == 64 << 10 and name not in ("linux", "gvisor", "ntcp", "tas", "mtcp", "fstack", "vpp", "demikernel", "iip"):
        return None
    return buffers


def _split_stack(cell, given, stack):
    """Split given['stack'] into today's stack.settings and validated meta.json tuning settings."""
    name = cell["stack"]
    raw_stack = given["stack"]
    require(type(raw_stack) is dict, f"stack is {json.dumps(raw_stack)}, not an object")
    known_tuning = stacks.stack_settings(name)
    stack_opts = {k: v for k, v in raw_stack.items() if k not in known_tuning}
    tuning_opts = {k: v for k, v in raw_stack.items() if k in known_tuning}
    checked_stack = settings(stack_opts, stack.settings, "stack")
    nic = given.get("nic")
    driver = nic.get("driver") if isinstance(nic, dict) else None
    checked_tuning = stacks.validate_settings(name, cell["app"], cell.get("fixed", False), tuning_opts,
                                              driver=driver, what="stack")
    return checked_stack, checked_tuning


def prepare_sizing(cell, given, app=None, stack=None):
    """Validate app/stack settings and compute buffer sizing plus application and stack hugepage additions."""
    name = cell["stack"]
    if app is None:
        app = importlib.import_module(f"app_{cell['app']}").APP(**cell["workload"])
    if stack is None:
        stack = importlib.import_module(f"stack_{name}").STACK
    app.port, app.connections = given["port"], given["connections"]
    app_opts = {k: v for k, v in given["app"].items() if k != "record"}
    checked_app = settings(app_opts, APP_SETTINGS | app.settings, "app")
    checked_stack, checked_tuning = _split_stack(cell, given, stack)
    buffers = cell_buffers(name, app.buffers)
    sized = dict(given, app=checked_app, stack=checked_stack, tuning=checked_tuning, buffers=buffers,
                 fixed=cell.get("fixed", False))
    own = app.hugepages(name, sized, checked_app["threads"])
    more = stack.hugepages(sized)
    return app, stack, sized, own, more


def required_hugepages(cell, given, app=None, stack=None):
    """Total hugepages required by <cell> for <given>: {size in KiB: count}."""
    _, _, _, own, more = prepare_sizing(cell, given, app=app, stack=stack)
    pages = stacks.hugepages(cell["stack"], own)
    for size, count in more.items():
        pages[size] = pages.get(size, 0) + count
    return pages


def launch(cell, text, root=Path("/"), *, privileged_daemon=None):
    """The output for the input <text> of the cell <cell> (dict(app=, stack=, variant=, paths=), the store paths of
    the variant and of what the stack needs beside it, and data= where the application reads files of the store) on the
    host under <root>, its files written."""
    name = cell["stack"]
    app = importlib.import_module(f"app_{cell['app']}").APP(**cell["workload"])
    stack = importlib.import_module(f"stack_{name}").STACK
    given = read(text)
    app.port, app.connections = given["port"], given["connections"]
    given["app"] = settings(given["app"], APP_SETTINGS | app.settings, "app")
    given["stack"], given["tuning"] = _split_stack(cell, given, stack)
    buffers = cell_buffers(name, app.buffers)
    given["buffers"], given["data"], given["root"] = buffers, cell.get("data"), root
    given["fixed"] = cell.get("fixed", False)
    given["privileged_daemon"] = privileged_daemon
    roles = split(name, given["cpus"], given["app"]["threads"], stack.housekeeping)
    cpus, nic = roles["application"], given["nic"]
    require(not stack.app_pins or app.binds or len(cpus) == 1, f"{app.name} can't bind its threads to CPUs on {name}: it "
            f"serves with 1 thread there, on the process's own CPU, not {len(cpus)}")
    require(name not in stacks.DPDK or nic["driver"] in stacks.NICS,
            f"no DPDK stack is known to run on a NIC of {nic['driver']} (only {', '.join(stacks.NICS)})")
    most, why = (native.connection_limit(name, app.listen_backlog, given["connections"], buffers)
                 or (given["connections"], ""))
    require(given["connections"] <= most, f"{given['connections']} connections, more than {most} ({why})")
    own = app.hugepages(name, given, len(cpus))
    check_hugepages(name, stack.hugepages(given), own, root)
    for size in own:
        check_mount(app.name, size, root)
    seen, more = app.host(root)
    # peers[0]: every client is on the server's link, so a stack that insists on a gateway sends nothing through it
    server = native.Server(address=given["address"], peer=given["peers"][0], prefix=given["prefix"], pci=nic["pci"],
                           interface=nic["interface"], driver=nic["driver"], mtu=given["mtu"],
                           connections=given["connections"], buffers=buffers, settings=given["tuning"],
                           **roles, **stack.server(given))
    configured = native.render(name, server, given["dir"], cell["paths"], given["port"], app.requirements)
    argv = app.command(cell["variant"], given, len(cpus), configured.args, cpus if stack.app_pins else ())
    if stack.writes_here:
        argv = in_directory(given["dir"], argv)
    host = stack.host(given, configured) | more
    if name in ("linux", "gvisor"):
        host["ring_losses"] = ring_losses(reported, "rx_out_of_buffer:", cell["ethtool"], "-S", nic["interface"])
    app_settings = cell["workload"] | given["app"] | dict(port=app.port, connections=app.connections)
    if buffers == 64 << 10:
        # iip's send queue has a fixed 7 slots; IIP_SOCKET_BUFFERS sets its receive window alone. A setting's value is a
        # number, a text or a boolean: the runner takes no other.
        app_settings["buffers"] = f"{buffers} to receive only" if name == "iip" else buffers
    host["settings"] = {
        group: {key: dict(value=value, source="passed") for key, value in values.items()}
        for group, values in (("app", app_settings), ("stack", given["stack"] | given["tuning"]))
    }
    host["settings"]["app"] |= {key: dict(value=value, source="read") for key, value in seen.items()}
    leftovers = [*host.get("leftovers", ()), *app.leftovers]
    processes = [*stack.before(given, configured),
                 process(app.name, argv, configured.env, cpus, app.ready(stack.ready(given, configured)), app.stop)]
    if name in stacks.DPDK:
        processes = [started | dict(env=EAL_ENVIRONMENT | started["env"]) for started in processes]
    return host | (dict(leftovers=leftovers) if leftovers else {}) | dict(processes=processes)


def main(cell, root="/", daemon=None):
    try:
        print(json.dumps(launch(cell, sys.stdin.read(), Path(root), privileged_daemon=True if daemon else None),
                         indent=1))
    except (stacks.StackError, OSError) as error:
        print(f"stackbench-launch {cell['app']}.{cell['stack']}: {error}", file=sys.stderr)
        return 1
    return 0
