"""bin/stackbench-launch: how one cell (an application on a stack) starts on a server.

Reads one JSON object on stdin (INPUT), writes the cell's configuration files under its "dir" only and prints
one JSON object: what the server's NIC must be ("nic") and the processes to start, in order ("processes": name,
argv, the variables to add to the environment, the CPUs it starts on, how to see that it is ready, the signal
that stops it), the last one the application. It starts nothing and changes nothing else on the host. An error
is exit status 1 with the reason on stderr.

The cell is fixed at build time (default.nix: the application, the stack, their store paths). How a stack is
configured is tests/stacks' (native.configure()) and how an application starts is its plugin's (<app>_server.py),
the live tests' own code. This module holds what only a runner outside them needs: the input's schema and the
output's field names, the latter in main() and process() alone.
"""
import ipaddress
import json
from pathlib import Path
import re
from signal import Signals
import sys

import h2o_server
import masstree_server
import memcached_server
import stacks
from stacks import native, require

# The input's fields and their types; each is required, any other is an error.
INPUT = dict(dir=str, address=str, prefix=int, peers=list, port=int, connections=int, mtu=int, cpus=list, nic=dict,
             app=dict, stack=dict)
NIC = dict(interface=str, pci=str, driver=str)
# Each application's settings (the input's "app") with their defaults. threads: its owners, each a worker with a
# listener of its own, on a CPU of its own.
APP_SETTINGS = {"masstree": dict(threads=1), "memcached": dict(threads=1), "h2o": dict(threads=1)}
APPS = {"masstree": masstree_server, "memcached": memcached_server, "h2o": h2o_server}
# The stacks a cell may be on: their settings (the input's "stack") with their defaults, and what the server's NIC
# must be: "kernel", the kernel's alone.
STACK_SETTINGS = {"linux": {}}
STACK_NIC = {"linux": "kernel"}
# The stacks on which the application itself binds each owner's thread to its CPU.
APP_PINS = ("linux",)
# The applications that can't: on those stacks one owner serves, which the process's own affinity ("cpus") keeps on
# its CPU, and more, which the kernel would move between the owners' CPUs, are refused.
UNPINNED = ("memcached",)
# How long h2o lets a connection idle: longer than any load, where its defaults (5 s, 10 s) could close a connection
# that a slow stack stalls.
H2O_IDLE_SECONDS = 3600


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


def split(stack, cpus, owners):
    """The CPUs <cpus> of the server split between the application's <owners> owners, which get the first ones on
    every stack, and the stack's daemon: (owners' CPUs, daemon's). CPUs beyond those a cell needs stay unused."""
    require(owners in stacks.supported_owners(stack),
            f"{stack} serves with {', '.join(map(str, stacks.supported_owners(stack)))} threads, not {owners}")
    require(len(cpus) >= owners, f"{stack} needs {owners} CPUs, one per application thread; cpus names {len(cpus)}")
    return cpus[:owners], []


def process(name, argv, env, cpus, ready, stop):
    return dict(name=name, argv=argv, env=env, cpus=cpus, ready=ready, stop=Signals(stop).name)


def command(app, variant, given, owners, native_args, cores):
    """The argv of the application <app>, of the variant <variant>, for the input <given>, the files it names
    written under the input's directory: <owners> owners, the stack's native arguments, and the CPUs <cores> to bind
    the owners to (none where the stack does)."""
    if app == "masstree":
        return masstree_server.argv(variant, owners, given["port"], native_args, cores=cores)
    if app == "h2o":
        docs = h2o_server.write_documents(given["dir"])
        return h2o_server.argv(variant, given["dir"], given["address"], given["port"], docs, owners, native_args,
                               cores=cores, connections=given["connections"], idle_seconds=H2O_IDLE_SECONDS)
    require(app == "memcached", f"no command line for {app!r}")
    return memcached_server.argv(variant, owners, given["address"], given["port"], memcached_server.MEMORY_MB,
                                 native_args, connections=given["connections"])


def launch(cell, text):
    """The output for the input <text> of the cell <cell> (dict(app=, stack=, variant=, paths=), the store paths of
    the variant and of what the stack needs beside it), its configuration files written."""
    app, stack = cell["app"], cell["stack"]
    given = read(text)
    server = APPS[app]
    chosen = settings(given["app"], APP_SETTINGS[app], "app")
    settings(given["stack"], STACK_SETTINGS[stack], "stack")
    owners, _ = split(stack, given["cpus"], chosen["threads"])
    pins = stack in APP_PINS
    require(not pins or app not in UNPINNED or len(owners) == 1, f"{app} can't bind its threads to CPUs on {stack}: it "
            f"serves with 1 thread there, on the process's own CPU, not {len(owners)}")
    most, why = native.connection_limit(stack, server.LISTEN_BACKLOG)
    require(given["connections"] <= most, f"{given['connections']} connections, more than {most} ({why})")
    configured = native.configure(stack, len(owners), given["dir"], cell["paths"], given["nic"]["interface"],
                                  given["port"])
    argv = command(app, cell["variant"], given, len(owners), configured.args, owners if pins else ())
    return dict(nic=STACK_NIC[stack],
                processes=[process(server.NAME, argv, configured.env, owners, dict(evalsync=True), server.STOP)])


def main(cell):
    try:
        print(json.dumps(launch(cell, sys.stdin.read()), indent=1))
    except (stacks.StackError, OSError) as error:
        print(f"stackbench-launch {cell['app']}.{cell['stack']}: {error}", file=sys.stderr)
        return 1
    return 0
