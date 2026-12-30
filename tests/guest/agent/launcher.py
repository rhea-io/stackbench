"""A case whose server its launcher starts (run.py --launcher; case.py's `launched`): a quick functional check of
bin/stackbench-launch (launch), whose output an outside runner starts the same cell from.

In place of the plugin's server() and launch/stacks' configuration, daemon and status file, the case
  1. builds the launcher's input from the case (given()) and runs the program, which must exit 0 having written
     under its "dir" alone;
  2. makes the host changes its output asks for (apply()), refusing what the guest cannot be: the NIC's state and
     the hugepages are the case's own platform (case.py network(), stacks.platform.hugepages());
  3. starts its processes in order, each with its environment on its CPUs and ready within READY_SECONDS, the last
     one the case's server, which the plugin's client phase then runs against;
  4. stops them in reverse order, each with its signal: exit status 0 or death by that signal within its
     stop_timeout_s (default STOP_SECONDS);
     where the output's "retransmits" says how, the stack's retransmitted segments are counted before and once ready,
     and where its "anon_huge_pages" does, the application's memory in huge pages once, before the stop;
  5. checks that no file is left outside "dir" but the output's "leftovers".
The guest is discarded after the case, so the changes of 2 stay. case.json's "launcher" is the record of all of it:
input, output, each process's times and exit status, and what the case skipped (SKIPPED).
"""
import glob
import json
import os
from pathlib import Path
import re
from signal import SIGKILL, SIGTERM, Signals
import stat
import time

import plugin as interface
from process import Failure, require
import stacks
from stacks import native as stack_native
from stacks import platform as stack_platform

PROGRAM = "bin/stackbench-launch"
# evalsync's interpreter in the framework root tests.launchTools, for the processes' evalsync managers.
TOOLS, PYTHON = "launchTools", "bin/stackbench-evalsync-python"
CLIENT_ID = "server"
PROGRAM_SECONDS = 120
# An outside runner's budgets.
READY_SECONDS, STOP_SECONDS = 60, 10
MANAGER_SECONDS, KILL_SECONDS, COUNT_SECONDS = 20, 10, 10
POLL = 0.2
# The output's fields and a process's, with their types and required fields.
OUTPUT = dict(nic=str, processes=list, modules=list, files=dict, offloads=list, dummy=str, leftovers=list,
              retransmits=list, ring_losses=list, anon_huge_pages=list, settings=dict)
REQUIRED = ("nic", "processes")
PROCESS_REQUIRED = dict(name=str, argv=list, env=dict, cpus=list, ready=dict, stop=str)
PROCESS = PROCESS_REQUIRED | dict(stop_timeout_s=int)
READY = dict(evalsync=bool, log=str, exec=list, exit=int)
NAME = re.compile(r"[A-Za-z0-9_.-]+")
# Where the output's "files" may be: kernel settings.
SETTINGS = ("/proc/sys/", "/sys/")
# Not searched for files left behind: the kernel's own trees, the store, and what the guest's services write.
UNWATCHED = ("/proc", "/sys", "/nix", "/run/log", "/run/systemd", "/run/udev", "/var/log", "/var/lib/systemd")
SKIPPED = ("the plugin's before_daemon(), server(), ready() and stop(), with the owner statistics its server's "
           "environment asks for", "launch/stacks' native configuration, daemon and status file, with the counters and "
           "problems read from it")


def fields(value, schema, what, required):
    """<value>, refused unless it is an object of fields of <schema> ({name: type}), <required> among them."""
    require(type(value) is dict, f"{what} is {json.dumps(value)}, not an object")
    unknown, missing = sorted(set(value) - set(schema)), [name for name in required if name not in value]
    require(not unknown, f"{what} has fields the case does not know: {', '.join(unknown)}")
    require(not missing, f"{what} lacks {', '.join(missing)}")
    for name, found in value.items():
        require(type(found) is schema[name], f"{what}: {name} is {json.dumps(found)}, not of type "
                f"{schema[name].__name__}")
    return value


def strings(values, what):
    require(all(type(value) is str for value in values), f"{what} are not all strings: {json.dumps(list(values))}")


def check(output, cpus):
    """The launcher's <output>, refused unless it is as the contract says, its processes on CPUs of <cpus>."""
    fields(output, OUTPUT, "the launcher's output", REQUIRED)
    require(output["processes"], "the launcher's output starts no process")
    for entry in output.get("modules", []):
        require(type(entry) is list and entry, f"the launcher's module {json.dumps(entry)} is not a list of a name "
                "and its parameters")
        strings(entry, "a module and its parameters")
    for key in ("offloads", "leftovers", "retransmits", "ring_losses", "anon_huge_pages"):
        strings(output.get(key, []), key)
    require(all(pattern.startswith("/") for pattern in output.get("leftovers", [])),
            f"the leftovers {output.get('leftovers')} are not all absolute")
    for key in ("retransmits", "ring_losses", "anon_huge_pages"):
        require(output.get(key, True), f"the launcher's {key} is an empty command")
    for process in output["processes"]:
        name = process.get("name") if type(process) is dict else None
        what = f"process {name!r}"
        fields(process, PROCESS, what, PROCESS_REQUIRED)
        require(process.get("stop_timeout_s", STOP_SECONDS) > 0, f"{what}: stop_timeout_s must be positive")
        require(NAME.fullmatch(name), f"{what}: a name of {NAME.pattern}")
        require(process["argv"], f"{what} has no argv")
        strings(process["argv"], f"{what}: argv")
        strings(process["env"].values(), f"{what}: env")
        require(process["cpus"] and set(process["cpus"]) <= set(cpus),
                f"{what} starts on CPUs {process['cpus']}, not among those it was given: {cpus}")
        ready = fields(process["ready"], READY, f"{what}: ready", ())
        require(ready and ready.get("evalsync", True) and ready.get("exit", 0) == 0
                and ("exit" not in ready or len(ready) == 1),
                f"{what}: ready {json.dumps(ready)} is not evalsync true, log and exec, in any combination, or exit 0 "
                "alone")
        require(process["stop"] in Signals.__members__, f"{what}: stop {process['stop']!r} is no signal")
    names = [process["name"] for process in output["processes"]]
    require(len(set(names)) == len(names), f"the processes' names {names} repeat")
    require("exit" not in output["processes"][-1]["ready"], "the last process, the application, is a one-shot step")
    return output


class Launched:
    def __init__(self, runner):
        self.runner, self.system = runner, runner.system
        self.directory = runner.work / "launcher"
        # {name: (process, proc, log)} of what start() started, in its order
        self.started = {}
        # each evalsync manager: (proc, experiment, state path)
        self.managers = []
        self.output, self.before = None, None
        self.record = runner.record["launcher"] = dict(input=None, output=None, seconds=None, host={}, processes=[],
                                                       retransmits=[], anon_huge_pages=[], evalsync=[], problems=[],
                                                       skipped=list(SKIPPED))

    # -- the program ---------------------------------------------------------

    def given(self, server):
        """The launcher's input, of the server VF <server> as the case identified it: the CPUs are every one the
        server may use (stacks.roles()), the owners' first, then the stack's daemon's. Caladan's launcher can't
        build its modules in the guest: its stack setting names those built for the guest's kernel."""
        case, net = self.runner.case, self.runner.net
        roles = stacks.roles(self.runner.stack, case["native_owners"])
        cpus = list(dict.fromkeys([*roles["target"], *roles["helper"], *roles["server"]]))
        modules = self.runner.spec["paths"].get("framework", {}).get("caladanModules")
        mtu = self.system.path(f"/sys/bus/pci/devices/{server['pci']}/net/{server['interface']}/mtu").read_text()
        return dict(dir=str(self.directory), address=net["server"], prefix=net["prefix"], peers=[net["client"]],
                    port=self.runner.spec["plugin"]["ports"][0], connections=case["launcher"]["connections"],
                    mtu=int(mtu), cpus=cpus,
                    nic={key: server[key] for key in ("interface", "pci", "driver")},
                    app=dict(threads=case["owners"], **case["launcher"]["app"]),
                    stack=dict(modules=modules) if modules else {})

    def prepare(self, vfs):
        """The program run and its host changes made; returns the case's native configuration, an empty one."""
        # What a runner's host has before the launcher runs: the hugepages, mounted.
        stack_platform.hugepages(self.runner.stack, self.system, self.record["host"], self.runner.plugin_hugepages())
        self.directory.mkdir(parents=True)
        given = self.record["input"] = self.given(vfs["server"])
        paths = [self.runner.out / "guest" / f"launcher-{name}.json" for name in ("input", "output")]
        paths[0].write_text(json.dumps(given, indent=1) + "\n")
        before, started = self.files(), time.monotonic()
        with paths[0].open("rb") as stdin, paths[1].open("wb") as stdout:
            code, errors = self.system.cmd.run([f"{self.runner.spec['paths']['launcher']}/{PROGRAM}"], "launcher",
                                               PROGRAM_SECONDS, check=False, stdin=stdin, stdout=stdout)
        self.record["seconds"] = round(time.monotonic() - started, 3)
        require(code == 0, f"the launcher exited with status {code}: {errors[-4000:]}")
        strays = self.strays(before)
        require(not strays, f"the launcher wrote outside {self.directory}: {', '.join(strays)}")
        text = paths[1].read_text(errors="replace")
        try:
            self.output = self.record["output"] = json.loads(text)
        except ValueError as error:
            raise Failure(f"the launcher's output is not JSON: {error}: {text[-1000:]!r}") from None
        check(self.output, given["cpus"])
        self.apply(vfs["server"])
        return stack_native.Native(stack=self.runner.stack, owners=self.runner.case["native_owners"])

    def apply(self, server):
        """The output's host changes, in the order a runner makes them; <server> is the server VF."""
        output, host, interface_name = self.output, self.record["host"], server["interface"]
        for module, *parameters in output.get("modules", []):
            self.system.call(["insmod" if module.endswith(".ko") else "modprobe", module, *parameters],
                             "launcher-module", 60)
        for name, value in output.get("files", {}).items():
            require(name.startswith(SETTINGS) and ".." not in Path(name).parts,
                    f"the launcher's file {name} is no kernel setting (under {' or '.join(SETTINGS)})")
            path = self.system.path(name)
            try:
                before = path.read_text()
                path.write_text(f"{value}\n")
                now = path.read_text()
            except OSError as error:
                raise Failure(f"the launcher's file {name}: {error}") from None
            require(now.split() == str(value).split(), f"the launcher's file {name} is {now!r} after writing {value!r}")
            host.setdefault("files", {})[name] = dict(before=before, now=now)
        offloads = output.get("offloads", [])
        unknown = [name for name in offloads if name not in stack_platform.OFFLOAD_FEATURES]
        require(not unknown, f"the launcher's offloads {unknown} are none of "
                f"{', '.join(stack_platform.OFFLOAD_FEATURES)}")
        if offloads:
            stack_platform.offloads_off(self.system, interface_name, offloads)
        if "dummy" in output:
            name, net = output["dummy"], self.runner.net
            for tail in (["link", "add", name, "type", "dummy"], ["link", "set", name, "address", server["mac"]],
                         ["addr", "add", f"{net['server']}/{net['prefix']}", "dev", name], ["link", "set", name, "up"]):
                self.system.call(["ip", *tail], "launcher-dummy")
        # case.py network() took the kernel address of every stack but the kernel's own.
        nic = "kernel" if self.runner.stack in stacks.KERNEL_SOCKETS else "shared"
        require(output["nic"] == nic, f"the launcher wants the NIC {output['nic']!r}; the guest's VF on "
                f"{self.runner.stack} is {nic!r}")

    # -- files ---------------------------------------------------------------

    def files(self):
        """Every file of the guest but UNWATCHED's, the launcher's directory and the case's own: {path: its type
        and, of a regular file, its size and modification time}."""
        skipped = {self.directory, self.runner.out, self.runner.work / "plugin",
                   *(self.system.path(name) for name in UNWATCHED)}
        found, todo = {}, [self.system.root, self.runner.work]
        while todo:
            try:
                entries = list(os.scandir(todo.pop()))
            except FileNotFoundError:
                continue
            for entry in entries:
                if Path(entry.path) in skipped:
                    continue
                try:
                    status = entry.stat(follow_symlinks=False)
                except FileNotFoundError:
                    continue
                regular = stat.S_ISREG(status.st_mode)
                found[entry.path] = (stat.S_IFMT(status.st_mode),
                                     (status.st_size, status.st_mtime_ns) if regular else None)
                if stat.S_ISDIR(status.st_mode):
                    todo.append(entry.path)
        return found

    def strays(self, before, leftovers=()):
        """The files created, changed or removed since <before> (files()) but those the globs <leftovers> match,
        what is below them and the directories they are in."""
        allowed = [os.path.realpath(match) for pattern in leftovers
                   for match in glob.glob(str(self.system.path(pattern)))]
        after = self.files()
        return sorted(path for path in before.keys() | after.keys() if before.get(path) != after.get(path)
                      and not any(f"{path}/".startswith(f"{match}/") or match.startswith(f"{path}/")
                                  for match in allowed))

    # -- processes -----------------------------------------------------------

    def manager(self, name):
        """An evalsync manager of its own for one start of process <name>, listening; returns the environment that
        makes the process its client."""
        tools = self.runner.spec["paths"]["framework"].get(TOOLS)
        require(tools, f"no {TOOLS} root in this case's guest")
        count = len(self.managers)
        experiment = f"stackbench-launcher-{os.getpid()}-{count}"
        state = self.runner.out / "guest" / f"launcher-evalsync-{count}.json"
        proc, log = self.system.start(
            [f"{tools}/{PYTHON}", "-B", self.runner.framework_script(interface.EVALSYNC_MANAGER), "--experiment",
             experiment, "--client", CLIENT_ID, "--state", str(state), "--measuring-seconds", str(READY_SECONDS),
             "--end-seconds", str(self.runner.spec["timeouts"]["guest"])], f"evalsync-{name}")
        self.managers.append((proc, experiment, state))
        end = time.monotonic() + MANAGER_SECONDS
        while not self.synced("listening"):
            require(proc.poll() is None and time.monotonic() < end, f"the evalsync manager of {name} does not listen "
                    f"(exit status {proc.poll()}): {Path(log).read_text(errors='replace')[-2000:]}")
            self.runner.sleep(POLL)
        return dict(EVALSYNC_EXPERIMENT_ID=experiment, EVALSYNC_CLIENT_ID=CLIENT_ID)

    def synced(self, what):
        """Whether the last manager's state (evalsync_manager.py) says <what>."""
        try:
            return json.loads(self.managers[-1][2].read_text())[what]
        except FileNotFoundError:
            return False

    def is_ready(self, process, proc, log, env, seconds):
        """Whether every condition of the process's "ready" holds; the process must live until then, or for "exit"
        end with 0."""
        ready, name, code = process["ready"], process["name"], proc.poll()
        if "exit" in ready:
            require(code in (None, 0), f"{name} exited with status {code}, not 0: {self.tail(log)}")
            return code == 0
        require(code is None, f"{name} exited with status {code} before it was ready: {self.tail(log)}")
        return (("evalsync" not in ready or self.synced("measuring"))
                and ("log" not in ready or re.search(ready["log"], Path(log).read_text(errors="replace"), re.M) is not None)
                and ("exec" not in ready or self.system.run(ready["exec"], f"ready-{name}", seconds, env=env)[0] == 0))

    @staticmethod
    def tail(log):
        return Path(log).read_text(errors="replace")[-4000:]

    def count(self, key, *arguments):
        """Records what the output's command <key> prints with <arguments>, a count, where the output has it."""
        argv = self.output.get(key)
        if argv is None:
            return
        code, text = self.system.run([*argv, *arguments], key, COUNT_SECONDS, env=interface.base_environment())
        require(code == 0 and re.fullmatch(r"\d+", text.strip()),
                f"the launcher's {key} printed no count (exit status {code}): {text[-1000:]!r}")
        self.record[key].append(int(text))

    def start(self):
        """Every process that does not run (all of them, or the application a plugin stopped to start it again), in
        order, each ready before the next; returns the application's proc."""
        if self.before is None:
            self.before = self.files()
        for process in self.output["processes"]:
            name = process["name"]
            known = self.started.get(name)
            if known and ("exit" in process["ready"] or known[1].poll() is None):
                continue
            env = {**interface.base_environment(), **process["env"]}
            if "evalsync" in process["ready"]:
                env.update(self.manager(name))
            begun = time.monotonic()
            proc, log = self.system.start(self.system.pinned(process["cpus"], process["argv"]), f"launched-{name}",
                                          env=env)
            self.started[name] = (process, proc, log)
            record = dict(name=name, pid=proc.pid, cpus=process["cpus"], ready_seconds=None)
            self.record["processes"].append(record)
            if process is self.output["processes"][-1]:
                self.runner.serving(proc, log)
            end = begun + READY_SECONDS
            while not self.is_ready(process, proc, log, env, max(1, end - time.monotonic())):
                require(time.monotonic() < end, f"{name} was not ready ({json.dumps(process['ready'])}) in "
                        f"{READY_SECONDS} s: {self.tail(log)}")
                self.runner.sleep(POLL)
            record["ready_seconds"] = round(time.monotonic() - begun, 3)
        self.count("retransmits")
        self.runner.plugin.launched(self.runner.ctx, self.output["processes"][-1])
        return proc

    def stop(self, _=None):
        """Every process stopped, the last started first, and no file left behind; returns the problems."""
        problems = self.record["problems"]
        application = self.started.get(self.output["processes"][-1]["name"])
        try:
            self.count("retransmits")
            if application and application[1].poll() is None:
                self.count("anon_huge_pages", str(application[1].pid))
        except Failure as error:
            problems.append(str(error))
        for name, (process, proc, log) in reversed(self.started.items()):
            if "exit" in process["ready"]:
                continue
            record = [entry for entry in self.record["processes"] if entry["name"] == name][-1]
            if proc.poll() is not None:
                record["exit_status"] = proc.returncode
                problems.append(f"{name} exited with status {proc.returncode} before it was stopped: {self.tail(log)}")
                continue
            seconds = process.get("stop_timeout_s", STOP_SECONDS)
            signal, begun = Signals[process["stop"]], time.monotonic()
            self.system.signal(proc, signal)
            try:
                code = self.system.wait(proc, seconds)
            except Failure as error:
                running = proc.poll() is None
                problems.append(f"{name} did not exit within {seconds} s of {signal.name}" if running
                                else f"{name} on {signal.name}: {error}")
                if running:
                    self.system.signal(proc, SIGKILL)
                    proc.wait(KILL_SECONDS)
                code = proc.returncode
            else:
                if code not in (0, -signal):
                    problems.append(f"{name} exited with status {code} on {signal.name}: {self.tail(log)}")
            record.update(stop=signal.name, stop_seconds=round(time.monotonic() - begun, 3), exit_status=code)
        self.end_managers()
        problems += [f"left behind outside {self.directory}: {path}"
                     for path in self.strays(self.before, self.output.get("leftovers", []))]
        return list(problems)

    def end_managers(self):
        """The evalsync managers ended, their last states recorded, and the sockets each leaves behind removed."""
        for proc, experiment, state in self.managers:
            self.system.signal(proc, SIGTERM)
            self.system.wait(proc, KILL_SECONDS)
            self.record["evalsync"].append(json.loads(state.read_text()))
            for channel in ("STATE", "COMMAND"):
                self.system.path(f"/tmp/{experiment}-{channel}").unlink(missing_ok=True)
