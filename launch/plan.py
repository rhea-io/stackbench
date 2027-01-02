# Copyright (c) 2025-2026 Minhu Wang. SPDX-License-Identifier: MIT
"""bin/stackbench-plan: universal Rhea workload plan interface for a StackBench cell.

Reads one version-1 JSON plan request on stdin, delegates cell configuration to launch.py (or the
recorder wrapper for launch-record packages), and prints a generic version-1 plan JSON on stdout
with tasks, host requirements, and lifecycle hooks.
"""
from array import array
import errno
import fcntl
import glob
import importlib
import json
import os
from pathlib import Path
import re
import shutil
import socket
import struct
import subprocess
import sys
import time

_HERE = str(Path(__file__).resolve().parent)
if _HERE not in sys.path:
    sys.path.insert(0, _HERE)

import launch  # noqa: E402
import stacks  # noqa: E402
from stacks import StackError, native, platform, require  # noqa: E402

DEFAULT_STOP_TIMEOUT_S = 10
DEFAULT_READY_TIMEOUT_S = 60
DEFAULT_PREFIX = 24
DEFAULT_MTU = 1500
PROC_SYS_PREFIX = "/proc/sys/"
# Linux tuning sysctls go through setup-files / restore-files so plan.py itself saves and restores them
# even if a Run fails, rather than relying on host.sysctls (which has no restore hook in plan.py).
LINUX_TUNING_SYSCTLS = ("gro_normal_batch", "busy_poll", "busy_read")
LINUX_TUNING_SYSCTL_PATHS = frozenset(f"/proc/sys/net/core/{name}" for name in LINUX_TUNING_SYSCTLS)
SETTINGS_READY_LOG = "settings-ready.log"
SETTINGS_STDERR_LIMIT = 1000
SB_SETTING_LINE = re.compile(r"sb: setting ([a-z0-9_]+)=(\S+)\s*$")
CALADAN_PROVISIONED = re.compile(r"cfg: provisioned \d+ cores \(\d+ guaranteed, \d+ burstable, (\d+) spinning\)")
MLX5_SETTING_LINE = re.compile(r"sb: mlx5 port=(\d+) cqe_comp_en=([01]) inlen_send=(\d+) doorbell=(bf|nc|unknown)\b")
# socket-mux on linux (src/linux.c) prints this line if its epolls poll busily, and nothing if they don't.
BUSY_POLLING_LINE = "enable epoll busy polling"
MLX5_INLEN_TO_MIN_INLINE = {18: 8, 290: 0}
UINT32_MAX = (1 << 32) - 1
SIOCSHWTSTAMP = 0x89B0
SIOCGHWTSTAMP = 0x89B1
RECORD_KEYS = {"delay_ms", "duration_ms"}
META = json.loads(Path(_HERE, "stacks/meta.json").read_text())
DEFAULT_TOOLS = dict(ip="ip", ethtool="ethtool", modprobe="modprobe", insmod="insmod", rmmod="rmmod")


def _parse_address(endpoint, nic_raw):
    raw = endpoint.get("address")
    require(type(raw) is str and raw, "endpoint: address must be a non-empty string")
    address, slash, cidr = raw.partition("/")
    ep_prefix = endpoint.get("prefix")
    nic_prefix = nic_raw.get("prefix")
    if ep_prefix is not None:
        require(type(ep_prefix) is int, f"endpoint: prefix {ep_prefix!r} is not an integer")
    if nic_prefix is not None:
        require(type(nic_prefix) is int, f"endpoint.nic: prefix {nic_prefix!r} is not an integer")
    if ep_prefix is not None and nic_prefix is not None:
        require(ep_prefix == nic_prefix,
                f"endpoint: prefix {ep_prefix!r} conflicts with endpoint.nic.prefix {nic_prefix!r}")
    prefix = nic_prefix if nic_prefix is not None else ep_prefix
    if slash:
        require(cidr.isdigit(), f"endpoint: invalid CIDR prefix in {raw!r}")
        cidr_prefix = int(cidr)
        if prefix is not None:
            require(prefix == cidr_prefix,
                    f"endpoint: prefix {prefix!r} conflicts with CIDR {raw!r}")
        prefix = cidr_prefix
    elif prefix is None:
        prefix = DEFAULT_PREFIX
    return address, prefix


def _parse_peers(raw_peers):
    require(type(raw_peers) is dict, "peers must be a role-keyed object")
    peers = []
    for role, entry in raw_peers.items():
        require(type(role) is str and role, f"peers: invalid role {role!r}")
        require(type(entry) is dict, f"peers.{role}: entry must be an object")
        address = entry.get("address")
        require(type(address) is str and address, f"peers.{role}: address must be a non-empty string")
        peers.append(address.partition("/")[0])
    return peers


def _sniffed(stack, recorder):
    """Whether options.record of <stack>'s <recorder> (plan()) is one of record_modes, not a window of time."""
    info = META["record"][stack]
    return (info["ebpf"] if recorder == "ebpf" else info).get("sniffer", False)


def _check_record_mode(value):
    modes = META["record_modes"]
    require(value in modes, f"options.record is {value!r}, not one of {', '.join(modes)}")
    return value


def _check_minimal_record(value):
    if value is None or value is False:
        return value
    require(type(value) is dict, "options: record must be null, false, or an object")
    unknown = sorted(set(value) - RECORD_KEYS)
    require(not unknown, f"options.record has unknown fields: {', '.join(unknown)}")
    require("duration_ms" in value, "options.record lacks duration_ms")
    duration_ms = value["duration_ms"]
    require(type(duration_ms) is int and 1 <= duration_ms <= UINT32_MAX,
            f"options.record.duration_ms must be an integer in 1..{UINT32_MAX}")
    if "delay_ms" in value:
        delay_ms = value["delay_ms"]
        require(type(delay_ms) is int and 0 <= delay_ms <= UINT32_MAX,
                f"options.record.delay_ms must be an integer in 0..{UINT32_MAX}")
    return value


def _parse_request(cell, text, recorder=False):
    try:
        request = json.loads(text)
    except ValueError as error:
        raise StackError(f"the input is not JSON: {error}") from None
    require(type(request) is dict, "the input must be an object")
    version = request.get("version")
    require(type(version) is int and version == 1, f"unsupported plan version {version!r} (expected 1)")
    role = request.get("role")
    require(role == "server", f"unsupported role {role!r} (expected 'server')")

    workdir = request.get("workdir")
    require(type(workdir) is str and workdir, "workdir must be a non-empty string")
    cpus = request.get("cpus")
    require(type(cpus) is list, "cpus must be a list")
    endpoint = request.get("endpoint")
    require(type(endpoint) is dict, "endpoint must be an object")
    nic_raw = endpoint.get("nic")
    require(type(nic_raw) is dict, "endpoint: nic must be an object")
    address, prefix = _parse_address(endpoint, nic_raw)
    nic = {}
    for field in ("interface", "pci", "driver"):
        value = nic_raw.get(field)
        require(type(value) is str, f"endpoint.nic: {field} must be a string")
        nic[field] = value
    mac = nic_raw.get("mac")
    if mac is not None:
        require(type(mac) is str and mac, "endpoint.nic: mac must be a non-empty string")

    port = endpoint.get("port")
    if port is None:
        port = cell["workload"]["port"]
    else:
        require(type(port) is int, f"endpoint: port {port!r} is not an integer")

    options = request.get("options")
    if options is None:
        options = {}
    require(type(options) is dict, "options must be an object")

    app_obj = importlib.import_module(f"app_{cell['app']}").APP(**cell["workload"])
    stack_obj = importlib.import_module(f"stack_{cell['stack']}").STACK

    if "mtu" in options:
        require(type(options["mtu"]) is int, f"options: mtu {options['mtu']!r} is not an integer")
    mtu = endpoint.get("mtu")
    if mtu is None:
        mtu = nic_raw.get("mtu")
    if mtu is None:
        mtu = options.get("mtu", DEFAULT_MTU)
    require(type(mtu) is int, f"mtu {mtu!r} is not an integer")

    connections = options.get("connections", cell["workload"]["connections"])
    require(type(connections) is int, f"connections {connections!r} is not an integer")

    app_keys = set(launch.APP_SETTINGS) | set(app_obj.settings) | ({"record"} if recorder else set())
    stack_keys = set(stack_obj.settings)
    tuning_keys = set(stacks.stack_settings(cell["stack"]))
    sniffed = recorder and _sniffed(cell["stack"], recorder)
    check_record = _check_record_mode if sniffed else _check_minimal_record
    app_opts, stack_opts, tuning_opts = {}, {}, {}
    for key, value in options.items():
        if key in ("connections", "mtu"):
            continue
        if key in app_keys:
            app_opts[key] = check_record(value) if key == "record" else value
        elif key in stack_keys:
            stack_opts[key] = value
        elif key in tuning_keys:
            tuning_opts[key] = value
        else:
            raise StackError(f"options has unknown field {key!r}")
    if recorder and "record" not in app_opts:
        app_opts["record"] = "off" if sniffed else None

    legacy = dict(
        dir=workdir,
        address=address,
        prefix=prefix,
        peers=_parse_peers(request.get("peers")),
        port=port,
        connections=connections,
        mtu=mtu,
        cpus=cpus,
        nic=nic,
        app=app_opts,
        stack=stack_opts | tuning_opts,
    )
    return legacy, app_obj, stack_obj, mac, tuning_opts


def _helper_argv(cmd, payload):
    return [sys.executable, "-IB", str(Path(__file__).resolve()), "_helper", cmd, json.dumps(payload)]


def _oneshot(name, argv, cpus, env=None, privileged=True):
    return dict(
        name=name,
        argv=argv,
        env={} if env is None else env,
        cpus=list(cpus),
        completion="oneshot",
        ready=None,
        sync_agents=[],
        stop=None,
        privileged=privileged,
    )


def _translate_process(proc):
    ready_spec = proc["ready"]
    if "exit" in ready_spec:
        return [_oneshot(proc["name"], proc["argv"], proc["cpus"], env=proc["env"], privileged=True)]
    sync_agents = ["server"] if ready_spec.get("evalsync") else []
    trailing = []
    if "log" in ready_spec:
        # Rhea's QueryBench redirects both stdout and stderr to the same log_fd and regex-searches it for
        # kind="stdout" (PlanReady has no separate "stderr" kind), covering SPDK stderr and Caladan stdout.
        ready = dict(kind="stdout", pattern=ready_spec["log"])
    elif "exec" in ready_spec:
        exec_argv = ready_spec["exec"]
        require(native.VPP_APP_SOCKET in exec_argv,
                f"process {proc['name']!r}: cannot translate exec readiness {exec_argv!r}")
        ready = dict(kind="file", path=native.VPP_APP_SOCKET)
        # Preserve the full exec readiness check (e.g. BOTH VPP sockets: cli.sock and app_ns_sockets/default)
        # as an immediate trailing oneshot chained right after the daemon's ready check.
        trailing.append(_oneshot(
            f"{proc['name']}-ready",
            _helper_argv("wait-exec", dict(argv=exec_argv, timeout_s=DEFAULT_READY_TIMEOUT_S)),
            proc["cpus"],
            privileged=True,
        ))
    else:
        ready = None
    daemon = dict(
        name=proc["name"],
        argv=proc["argv"],
        env=proc["env"],
        cpus=proc["cpus"],
        completion="daemon",
        ready=ready,
        sync_agents=sync_agents,
        stop=dict(signal=proc["stop"], timeout_s=proc.get("stop_timeout_s", DEFAULT_STOP_TIMEOUT_S)),
        privileged=True,
    )
    return [daemon, *trailing]


def _recorder_scratch(launched):
    """If the server process is wrapped by launch/record/analyse.py, return its raw recording scratch dir."""
    argv = launched["processes"][-1]["argv"]
    if len(argv) >= 7 and Path(argv[2]).name == "analyse.py":
        return str(Path(argv[4]).parent)
    return None


def _translate_output(cell, legacy, launched, app_obj, stack_obj, mac, tools, recorder, tuning):
    merged_tools = DEFAULT_TOOLS | (tools or {})
    setup_cpus = legacy["cpus"][:1]
    workdir = Path(legacy["dir"])

    sysctls = {}
    non_sysctl_files = {}
    for path, value in launched.get("files", {}).items():
        if path.startswith(PROC_SYS_PREFIX) and path not in LINUX_TUNING_SYSCTL_PATHS:
            sysctls[path[len(PROC_SYS_PREFIX):].replace("/", ".")] = str(value)
        else:
            non_sysctl_files[path] = str(value)

    setup_tasks = []
    postprocess = []

    modules = launched.get("modules", [])
    if modules:
        setup_tasks.append(_oneshot(
            "setup-modules",
            _helper_argv("setup-modules", dict(
                modules=modules,
                tools={k: merged_tools[k] for k in ("modprobe", "insmod", "rmmod")},
            )),
            setup_cpus,
        ))
        ko_names = [Path(entry[0]).stem for entry in reversed(modules) if entry[0].endswith(".ko")]
        if ko_names:
            postprocess.append(dict(
                name="cleanup-modules",
                argv=_helper_argv("cleanup-modules", dict(modules=ko_names, tools=dict(rmmod=merged_tools["rmmod"]))),
                privileged=True,
            ))

    offloads = launched.get("offloads", [])
    flush_ipv4 = launched["nic"] == "shared"
    if flush_ipv4 or offloads:
        nic_state = str(workdir / ".stackbench-nic-state.json")
        setup_tasks.append(_oneshot(
            "setup-nic",
            _helper_argv("setup-nic", dict(
                interface=legacy["nic"]["interface"],
                flush_ipv4=flush_ipv4,
                offloads=offloads,
                state=nic_state,
                tools={k: merged_tools[k] for k in ("ip", "ethtool")},
            )),
            setup_cpus,
        ))
        postprocess.append(dict(
            name="cleanup-nic",
            argv=_helper_argv("cleanup-nic", dict(
                interface=legacy["nic"]["interface"],
                state=nic_state,
                tools={k: merged_tools[k] for k in ("ip", "ethtool")},
            )),
            privileged=True,
        ))

    if "dummy" in launched:
        dummy = launched["dummy"]
        setup_tasks.append(_oneshot(
            "setup-dummy",
            _helper_argv("setup-dummy", dict(
                dummy=dummy,
                interface=legacy["nic"]["interface"],
                mac=mac,
                cidr=f"{legacy['address']}/{legacy['prefix']}",
                tools=dict(ip=merged_tools["ip"]),
            )),
            setup_cpus,
        ))
        postprocess.append(dict(
            name="cleanup-dummy",
            argv=_helper_argv("cleanup-dummy", dict(dummy=dummy, tools=dict(ip=merged_tools["ip"]))),
            privileged=True,
        ))

    if non_sysctl_files:
        files_state = str(workdir / ".stackbench-files-state.json")
        setup_tasks.append(_oneshot(
            "setup-files",
            _helper_argv("setup-files", dict(files=non_sysctl_files, state=files_state)),
            setup_cpus,
        ))
        postprocess.append(dict(
            name="restore-files",
            argv=_helper_argv("restore-files", dict(files=non_sysctl_files, state=files_state)),
            privileged=True,
        ))

    leftovers = list(launched.get("leftovers", ()))
    scratch = _recorder_scratch(launched) if recorder else None
    if scratch and scratch not in leftovers:
        leftovers.append(scratch)
    if leftovers:
        postprocess.append(dict(
            name="cleanup-leftovers",
            argv=_helper_argv("cleanup-leftovers", dict(patterns=leftovers)),
            privileged=True,
        ))
    if recorder == "ebpf" and legacy["app"].get("record") not in (None, False):
        # The child restores early after the recording window. Keep independent rollback for SIGKILL.
        hwtstamp = dict(interface=legacy["nic"]["interface"], state=str(workdir / ".stackbench-hwtstamp-state.json"))
        launched["processes"][-1]["env"]["SB_HWTSTAMP_STATE"] = hwtstamp["state"]
        setup_tasks.append(_oneshot("save-hwtstamp", _helper_argv("save-hwtstamp", hwtstamp), setup_cpus))
        postprocess.append(dict(
            name="restore-hwtstamp", argv=_helper_argv("restore-hwtstamp", hwtstamp), privileged=True,
        ))
    # Teardown runs in reverse order of setup.
    postprocess.reverse()

    process_tasks = []
    for proc in launched["processes"]:
        process_tasks.extend(_translate_process(proc))

    pages = launch.required_hugepages(cell, legacy, app=app_obj, stack=stack_obj)
    hook_privileged = cell["stack"] != "linux"
    pre_post = [
        dict(name=key, argv=launched[key], privileged=hook_privileged)
        for key in ("ring_losses", "retransmits")
        if key in launched
    ]
    if cell["stack"] == "linux":
        pre_post.append(dict(name="retransmits", argv=_helper_argv("linux-retransmits", {}), privileged=False))
    ready_hooks = list(pre_post)
    done_hooks = list(pre_post)
    if tuning:
        if cell["stack"] == "linux":
            ready_hooks.append(dict(
                name="read-settings",
                argv=_helper_argv("read-settings", dict(
                    stack="linux", interface=legacy["nic"]["interface"], workdir=str(workdir),
                )),
                privileged=False,
            ))
        elif cell["stack"] == "vpp":
            cli = [f"{cell['paths']['backendLibs']}/bin/vppctl", "-s", str(workdir / "cli.sock")]
            ready_hooks.append(dict(
                name="read-settings",
                argv=_helper_argv("read-settings", dict(
                    stack="vpp", cli=cli, workdir=str(workdir),
                )),
                privileged=True,
            ))
        postprocess.append(dict(
            name="check-settings",
            argv=_helper_argv("check-settings", dict(
                stack=cell["stack"],
                app=cell["app"],
                workdir=str(workdir),
                requested=dict(tuning),
                status=str(workdir / native.NTCP_STATUS) if cell["stack"] == "ntcp" else None,
            )),
            privileged=True,
        ))
    result = dict(
        version=1,
        tasks=[*setup_tasks, *process_tasks],
        host=dict(
            vfio_bind=launched["nic"] == "vfio-pci",
            hugepages={"1G": pages.get(1048576, 0), "2M": pages.get(2048, 0)},
            sysctls=sysctls,
        ),
        hooks=dict(
            ApplicationReady=ready_hooks,
            WorkloadDone=done_hooks,
            postprocess=postprocess,
        ),
    )
    if tuning:
        result["settings"] = dict(tuning)
    return result


def plan(cell, text, root=Path("/"), delegate=None, recorder=False, tools=None):
    """Run cell configuration for a version-1 plan request and return the generic version-1 plan.
    <recorder>: True if <delegate> is the stack's recorder (launch/record/record.py), "ebpf" if it is linux.py."""
    legacy, app_obj, stack_obj, mac, tuning = _parse_request(cell, text, recorder=recorder)
    if delegate is None:
        launched = launch.launch(cell, json.dumps(legacy), root, privileged_daemon=True)
    elif callable(delegate):
        launched = delegate(legacy)
    else:
        started = subprocess.run([delegate], input=json.dumps(legacy), stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                 text=True)
        require(started.returncode == 0,
                started.stderr.strip() or f"{delegate} ended with {started.returncode}")
        launched = json.loads(started.stdout)
    return _translate_output(cell, legacy, launched, app_obj, stack_obj, mac, tools, recorder, tuning)


# -- Generic setup / readiness / teardown helpers invoked by plan tasks & hooks --

def _run(argv, check=True):
    return subprocess.run(argv, stdin=subprocess.DEVNULL, capture_output=True, text=True, check=check)


def _helper_setup_modules(payload):
    tools, modules = payload["tools"], payload["modules"]
    for entry in reversed(modules):
        if entry[0].endswith(".ko"):
            stem = Path(entry[0]).stem
            if Path(f"/sys/module/{stem}").is_dir():
                _run([tools["rmmod"], stem], check=False)
    for mod, *params in modules:
        cmd = tools["insmod"] if mod.endswith(".ko") else tools["modprobe"]
        _run([cmd, mod, *params])


def _cleanup_commands(commands):
    errors = []
    for argv in commands:
        try:
            _run(argv)
        except subprocess.CalledProcessError as error:
            errors.append(f"{' '.join(argv)} exited with {error.returncode}: {(error.stderr or '').strip()}")
        except OSError as error:
            errors.append(f"{' '.join(argv)}: {error}")
    require(not errors, "\n".join(errors))


def _helper_cleanup_modules(payload):
    rmmod = payload["tools"]["rmmod"]
    _cleanup_commands([rmmod, name] for name in payload["modules"] if Path(f"/sys/module/{name}").is_dir())


def _save_state(path, saved):
    with open(path, "w") as state:
        json.dump(saved, state)


def _hwtstamp(interface, config=None, *, probe=False):
    """Get or set Linux hwtstamp_config as [flags, tx_type, rx_filter]."""
    buffer = array("i", [0, 0, 0] if config is None else config)
    ifreq = struct.pack("16sP16x", interface.encode(), buffer.buffer_info()[0])
    request = SIOCGHWTSTAMP if config is None else SIOCSHWTSTAMP
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        fd = sock.fileno()
        try:
            fcntl.ioctl(fd, request, ifreq)
        except OSError as error:
            if probe and request == SIOCGHWTSTAMP and error.errno in (errno.EOPNOTSUPP, errno.ERANGE, errno.EINVAL):
                return None
            raise
    return buffer.tolist()


def _helper_save_hwtstamp(payload):
    saved = _hwtstamp(payload["interface"], probe=True)
    if saved is not None:
        _save_state(payload["state"], saved)


def _helper_restore_hwtstamp(payload):
    state_path, iface = Path(payload["state"]), payload["interface"]
    try:
        saved = json.loads(state_path.read_text())
    except FileNotFoundError:
        return
    require(type(saved) is list and len(saved) == 3 and all(type(n) is int and -2**31 <= n < 2**31 for n in saved),
            f"{state_path}: invalid hwtstamp config {saved!r}")
    if _hwtstamp(iface) != saved:
        _hwtstamp(iface, saved)
        after = _hwtstamp(iface)
        require(after == saved, f"{iface}: hwtstamp config {after} after restoring {saved}")
    state_path.unlink()


def _helper_setup_nic(payload):
    iface, tools = payload["interface"], payload["tools"]
    saved = dict(ipv4=[], offloads={})
    if payload["flush_ipv4"]:
        out = _run([tools["ip"], "-4", "-o", "addr", "show", "dev", iface]).stdout
        entries = []
        for line in out.splitlines():
            parts = line.split()
            if len(parts) < 4 or parts[2] != "inet":
                continue
            entry = dict(cidr=parts[3])
            if len(parts) >= 6 and parts[4] == "brd":
                entry["brd"] = parts[5]
            entries.append(entry)
        saved["ipv4"] = entries
    if payload["offloads"]:
        features = _run([tools["ethtool"], "-k", iface]).stdout
        for offload in payload["offloads"]:
            feature = platform.OFFLOAD_FEATURES[offload]
            match = re.search(rf"^{re.escape(feature)}:\s*(\S+)", features, re.M)
            if match and match.group(1) == "on":
                saved["offloads"][offload] = "on"
    _save_state(payload["state"], saved)
    if payload["flush_ipv4"]:
        _run([tools["ip"], "-4", "addr", "flush", "dev", iface])
        _run([tools["ip"], "link", "set", iface, "up"])
    if payload["offloads"]:
        args = [word for offload in payload["offloads"] for word in (offload, "off")]
        _run([tools["ethtool"], "-K", iface, *args])
        features = _run([tools["ethtool"], "-k", iface]).stdout
        for offload in payload["offloads"]:
            feature = platform.OFFLOAD_FEATURES[offload]
            require(re.search(rf"^{re.escape(feature)}: off(?: \[fixed\])?$", features, re.M),
                    f"{iface}: {feature} is not off")


def _helper_cleanup_nic(payload):
    state_path = Path(payload["state"])
    if not state_path.is_file():
        return
    saved = json.loads(state_path.read_text())
    iface, tools = payload["interface"], payload["tools"]
    commands = []
    for entry in saved.get("ipv4", []):
        argv = [tools["ip"], "addr", "replace", entry["cidr"]]
        if "brd" in entry:
            argv += ["brd", entry["brd"]]
        argv += ["dev", iface]
        commands.append(argv)
    for offload, value in saved.get("offloads", {}).items():
        commands.append([tools["ethtool"], "-K", iface, offload, value])
    _cleanup_commands(commands)
    state_path.unlink(missing_ok=True)


def _helper_setup_dummy(payload):
    ip = payload["tools"]["ip"]
    dummy, iface, cidr = payload["dummy"], payload["interface"], payload["cidr"]
    mac = payload.get("mac") or Path(f"/sys/class/net/{iface}/address").read_text().strip()
    _run([ip, "link", "del", dummy], check=False)
    _run([ip, "link", "add", dummy, "type", "dummy"])
    _run([ip, "link", "set", dummy, "address", mac])
    _run([ip, "addr", "add", cidr, "dev", dummy])
    _run([ip, "link", "set", dummy, "up"])


def _helper_cleanup_dummy(payload):
    dummy = payload["dummy"]
    if Path(f"/sys/class/net/{dummy}").is_dir():
        _cleanup_commands([[payload["tools"]["ip"], "link", "del", dummy]])


def _helper_setup_files(payload):
    saved = {path: Path(path).read_text().strip() for path in payload["files"]}
    _save_state(payload["state"], saved)
    for path, value in payload["files"].items():
        Path(path).write_text(f"{value}\n")


def _helper_restore_files(payload):
    state_path = Path(payload["state"])
    if not state_path.is_file():
        return
    saved = json.loads(state_path.read_text())
    errors = []
    for path_str in payload["files"]:
        path = Path(path_str)
        try:
            require(path_str in saved, "missing saved value")
            require(path.exists(), "missing restore target")
            path.write_text(f"{saved[path_str]}\n")
        except (StackError, OSError) as error:
            errors.append(f"{path}: {error}")
    require(not errors, "\n".join(errors))
    state_path.unlink(missing_ok=True)


def _helper_wait_exec(payload):
    argv, deadline = payload["argv"], time.monotonic() + float(payload["timeout_s"])
    while True:
        if subprocess.run(argv, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL).returncode == 0:
            return
        if time.monotonic() >= deadline:
            raise StackError(f"readiness check timed out after {payload['timeout_s']}s: {argv!r}")
        time.sleep(0.05)


def _helper_linux_retransmits(_payload):
    # Linux counts the whole network namespace, so a few retransmits may all come from management connections.
    path = Path("/proc/net/snmp")
    rows = [line.split() for line in path.read_text(encoding="ascii").splitlines() if line.startswith("Tcp:")]
    require(len(rows) == 2 and len(rows[0]) == len(rows[1]), f"{path}: missing or malformed Tcp rows")
    value = dict(zip(*rows)).get("RetransSegs", "")
    require(value.isdecimal(), f"{path}: missing or invalid Tcp RetransSegs")
    print(value)


def _helper_cleanup_leftovers(payload):
    errors = []
    for pattern in payload["patterns"]:
        for match in glob.glob(pattern):
            path = Path(match)
            try:
                if path.is_dir() and not path.is_symlink():
                    shutil.rmtree(path)
                else:
                    os.unlink(path)
            except FileNotFoundError:
                pass
            except OSError as error:
                errors.append(f"{path}: {error}")
    require(not errors, "\n".join(errors))


def _parse_vpp_offloads(text, label):
    """Parse active offload names for '<label>:' in VPP `show hardware-interfaces` output."""
    lines = text.splitlines()
    prefix = f"{label}:"
    for index, line in enumerate(lines):
        stripped = line.lstrip()
        if not stripped.startswith(prefix):
            continue
        label_indent = len(line) - len(stripped)
        tokens = stripped[len(prefix):].split()
        for continuation in lines[index + 1:]:
            if not continuation.strip():
                break
            if len(continuation) - len(continuation.lstrip()) <= label_indent:
                break
            tokens.extend(continuation.split())
        return set() if tokens == ["none"] else set(tokens)
    return None


def _vpp_no_multi_seg(text):
    rx = _parse_vpp_offloads(text, "rx offload active")
    tx = _parse_vpp_offloads(text, "tx offload active")
    require(rx is not None and tx is not None, f"vpp show hardware-interfaces missing active offloads: {text[:200]!r}")
    if "scatter" in rx or "multi-segs" in tx:
        return "off"
    if "mbuf-fast-free" in tx:
        return "no-multi-seg-fast-free"
    return "no-multi-seg"


def _vpp_tcp_offload(hw_text, tcp_text):
    rx = _parse_vpp_offloads(hw_text, "rx offload active")
    tx = _parse_vpp_offloads(hw_text, "tx offload active")
    tso = re.search(r"^tso: (allowed|disallowed)\b", tcp_text, re.M)
    require(rx is not None and tx is not None and tso,
            f"vpp misses active offloads or TCP's tso: {hw_text[:200]!r}, {tcp_text[:200]!r}")
    state = len(rx & {"tcp-cksum", "udp-cksum"}), "tcp-tso" in tx, tso[1] == "allowed"
    # Half of a step is none of the setting's values.
    return {(0, False, False): "off", (2, False, False): "checksum", (2, True, True): "checksum-tso"}.get(
        state, "rx-cksums={},nic-tso={},tcp-tso={}".format(*state))


def _write_readable(path, text):
    Path(path).write_text(text)
    os.chmod(path, 0o644)


def _helper_read_settings(payload):
    stack, workdir = payload["stack"], Path(payload["workdir"])
    lines = []
    if stack == "linux":
        root = Path(payload.get("root", "/"))
        iface = payload["interface"]
        files = [
            *((name, root / "proc/sys/net/core" / name) for name in LINUX_TUNING_SYSCTLS),
            ("gro_flush_timeout", root / "sys/class/net" / iface / "gro_flush_timeout"),
        ]
        for name, path in files:
            try:
                value = path.read_text().strip()
            except FileNotFoundError:
                continue
            lines.append(f"sb: setting {name}={value}\n")
    elif stack == "vpp":
        hw = _run([*payload["cli"], "show", "hardware-interfaces", "native0"]).stdout
        tcp = _run([*payload["cli"], "show", "tcp", "config"]).stdout
        lines.append(f"sb: setting no_multi_seg={_vpp_no_multi_seg(hw)}\n")
        lines.append(f"sb: setting tcp_offload={_vpp_tcp_offload(hw, tcp)}\n")
    else:
        raise StackError(f"read-settings unsupported for stack {stack!r}")
    _write_readable(workdir / SETTINGS_READY_LOG, "".join(lines))


def _record_seen(seen, name, value):
    values = seen.setdefault(name, [])
    if not any(type(existing) is type(value) and existing == value for existing in values):
        values.append(value)


def _parse_setting_value(raw, spec):
    if spec is not None and spec["type"] == "integer" and re.fullmatch(r"-?[0-9]+", raw):
        return int(raw)
    return raw


def _helper_check_settings(payload):
    stack, app = payload["stack"], payload["app"]
    workdir = Path(payload["workdir"])
    requested = payload["requested"]
    table = stacks.stack_settings(stack)
    seen = {}
    busy_polling = "off"
    for path in sorted(workdir.glob("*.log")):
        if not path.is_file():
            continue
        for line in path.read_text(errors="replace").splitlines():
            match = SB_SETTING_LINE.search(line)
            if match:
                name, raw = match.groups()
                _record_seen(seen, name, _parse_setting_value(raw, table.get(name)))
            if line.rstrip().endswith(BUSY_POLLING_LINE):
                busy_polling = "on"
            if stack == "caladan":
                caladan_match = CALADAN_PROVISIONED.search(line)
                if caladan_match:
                    _record_seen(seen, "runtime_spinning_kthreads", int(caladan_match.group(1)))
            mlx5_match = MLX5_SETTING_LINE.search(line)
            if mlx5_match:
                _, cqe_comp_en, inlen_send, doorbell = mlx5_match.groups()
                _record_seen(seen, "rxq_cqe_comp_en", int(cqe_comp_en))
                inlen = int(inlen_send)
                _record_seen(seen, "txqs_min_inline", MLX5_INLEN_TO_MIN_INLINE.get(inlen, f"inlen_send={inlen}"))
                _record_seen(seen, "sq_db_nc", {"bf": 0, "nc": 1}.get(doorbell, doorbell))
    if stack == "linux" and "enable_busy_polling" in requested:
        _record_seen(seen, "enable_busy_polling", busy_polling)
    status_path = payload.get("status")
    if status_path and Path(status_path).is_file():
        status_data = json.loads(Path(status_path).read_text())
        if isinstance(status_data, dict) and isinstance(status_data.get("settings"), dict):
            # ntcp's setter does nothing without its fast path, and ntcp has no function to read the value back.
            fast_path = (status_data.get("fast_path") or {}).get("supported") is True
            for name, value in status_data["settings"].items():
                _record_seen(seen, name, "no fast path" if name == "tx_flush_threshold" and not fast_path else value)

    report = {}
    failures = []
    for name in sorted(set(requested) | set(seen)):
        req = requested.get(name)
        values = seen.get(name, [])
        in_force = None if not values else values[0] if len(values) == 1 else values
        report[name] = dict(requested=req, in_force=in_force)
        if name not in requested:
            continue
        if not values:
            failures.append(f"{name}: requested {req!r}, missing")
        elif len(values) > 1:
            failures.append(f"{name}: requested {req!r}, contradictory values {values!r}")
        elif values[0] != req:
            failures.append(f"{name}: requested {req!r}, in_force {values[0]!r}")

    encoded = json.dumps(report, indent=1) + "\n"
    _write_readable(workdir / f"{app}_settings.json", encoded)
    sys.stdout.write(encoded)
    if failures:
        text = "\n".join(failures)
        if len(text) + 1 > SETTINGS_STDERR_LIMIT:
            text = text[:SETTINGS_STDERR_LIMIT - 4] + "..."
        sys.stderr.write(text + "\n")
        return 1
    return 0


_HELPERS = {
    "setup-modules": _helper_setup_modules,
    "cleanup-modules": _helper_cleanup_modules,
    "save-hwtstamp": _helper_save_hwtstamp,
    "restore-hwtstamp": _helper_restore_hwtstamp,
    "setup-nic": _helper_setup_nic,
    "cleanup-nic": _helper_cleanup_nic,
    "setup-dummy": _helper_setup_dummy,
    "cleanup-dummy": _helper_cleanup_dummy,
    "setup-files": _helper_setup_files,
    "restore-files": _helper_restore_files,
    "wait-exec": _helper_wait_exec,
    "linux-retransmits": _helper_linux_retransmits,
    "cleanup-leftovers": _helper_cleanup_leftovers,
    "read-settings": _helper_read_settings,
    "check-settings": _helper_check_settings,
}


def run_helper(cmd, payload_json):
    try:
        require(cmd in _HELPERS, f"unknown helper {cmd!r}")
        status = _HELPERS[cmd](json.loads(payload_json))
    except (StackError, OSError, ValueError, KeyError, TypeError, subprocess.CalledProcessError) as error:
        print(f"stackbench-plan helper {cmd}: {error}", file=sys.stderr)
        return 1
    return 0 if status is None else status


def main(cell, root="/", *, delegate=None, recorder=False, tools=None):
    try:
        print(json.dumps(plan(cell, sys.stdin.read(), Path(root), delegate=delegate, recorder=recorder, tools=tools),
                         indent=1))
    except (StackError, OSError, ValueError, KeyError, TypeError) as error:
        print(f"stackbench-plan {cell['app']}.{cell['stack']}: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    if len(sys.argv) == 4 and sys.argv[1] == "_helper":
        sys.exit(run_helper(sys.argv[2], sys.argv[3]))
    sys.exit("usage: plan.py _helper <cmd> <json>")
