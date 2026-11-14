"""Guest-side phases, run by the host through the agent's `run` operation.

caladan-modules  load Caladan's fake_idle and ksched from a module root built for
                 this kernel, check that both are live and /dev/ksched opens, then
                 unload both and check that they are gone. Writes a JSON report.
case             one matrix case from its spec (case.py).
remote           a bare-metal site's node side of a case and its transfers (remote.py).
"""
import argparse
import json
import os
from pathlib import Path
import stat
import subprocess
import sys

KSCHED_MAJOR = 280
# The guest has no PMU (-cpu host,pmu=off) and no user interrupts.
KSCHED_PARAMS = ("enable_pmu=0", "nouintr=1")
# fake_idle provides the cpuidle driver whose idle state ksched takes over.
CALADAN_MODULES = ("fake_idle", "ksched")


class PhaseError(RuntimeError):
    pass


def require(value, message):
    if not value:
        raise PhaseError(message)


def call(argv, timeout=60):
    proc = subprocess.run(argv, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=timeout)
    require(proc.returncode == 0, f"{' '.join(argv)} failed ({proc.returncode}): {proc.stderr.strip()[-2000:]}")
    return proc.stdout


def open_char_device(node, major, minor):
    mode = node.stat()
    require(stat.S_ISCHR(mode.st_mode) and mode.st_rdev == os.makedev(major, minor),
            f"{node} is not character device {major}:{minor}")
    os.close(os.open(node, os.O_RDWR))


class Caladan:
    def __init__(self, modules, release=None, run=call, sysfs=Path("/sys"), dev=Path("/dev"), mknod=os.mknod,
                 open_device=open_char_device):
        self.modules, self.release = Path(modules), release or os.uname().release
        self.call, self.sysfs, self.dev, self.mknod, self.open_device = run, sysfs, dev, mknod, open_device
        self.report = {name: dict(loaded=False, unloaded=False) for name in CALADAN_MODULES}
        self.report["device"] = dict(path=str(dev / "ksched"), created=False, usable=False, removed=False)
        self.errors = self.report["errors"] = []
        self.inserted = []

    def live(self, name):
        state = self.sysfs / "module" / name / "initstate"
        return state.exists() and state.read_text().strip() == "live"

    def present(self, name):
        return (self.sysfs / "module" / name).exists()

    def idle_driver(self):
        return (self.sysfs / "fake_idle/unload").read_text().strip()

    def release_idle_driver(self):
        (self.sysfs / "fake_idle/unload").write_text("1\n")

    def load(self):
        paths = {name: self.modules / "lib/modules" / self.release / "extra" / f"{name}.ko" for name in CALADAN_MODULES}
        for name, path in paths.items():
            require(path.is_file(), f"{path.name} for kernel {self.release} is missing from {self.modules}")
            require(not self.present(name), f"{name} is loaded before the phase")
            vermagic = self.call(["modinfo", "-F", "vermagic", str(path)]).split()
            require(vermagic[:1] == [self.release], f"{name} vermagic {' '.join(vermagic)!r} is not for {self.release}")
        for name, path in paths.items():
            self.inserted.append(name)
            self.call(["insmod", str(path), *(KSCHED_PARAMS if name == "ksched" else ())])
            require(self.live(name), f"{name} is not live after insmod")
            # ksched counts as loaded once /dev/ksched opens too.
            if name != "ksched":
                self.report[name]["loaded"] = True
        node, device = self.dev / "ksched", self.report["device"]
        if not node.exists():
            self.mknod(str(node), stat.S_IFCHR | 0o600, os.makedev(KSCHED_MAJOR, 0))
            device["created"] = True
        self.open_device(node, KSCHED_MAJOR, 0)
        device["usable"] = True
        self.report["ksched"]["loaded"] = True

    def unload(self):
        """Remove what load() inserted, ksched first; record every failure and go on."""
        for name in reversed(CALADAN_MODULES):
            if name not in self.inserted:
                continue
            try:
                if self.present(name):
                    if name == "fake_idle":
                        require(not self.present("ksched"), "ksched is still loaded")
                        # fake_idle's cpuidle driver keeps the module busy until this hook unregisters it.
                        if self.idle_driver() == "loaded":
                            self.release_idle_driver()
                        require(self.idle_driver() == "unloaded", "fake_idle did not unregister its driver")
                    self.call(["rmmod", name])
                require(not self.present(name), f"{name} is still loaded after rmmod")
                self.report[name]["unloaded"] = True
            except Exception as error:
                self.errors.append(f"unload {name}: {error}")
        device = self.report["device"]
        if device["created"]:
            try:
                (self.dev / "ksched").unlink()
                device["removed"] = True
            except OSError as error:
                self.errors.append(f"remove {device['path']}: {error}")

    def cycle(self):
        try:
            self.load()
        except Exception as error:
            self.errors.append(f"load: {error}")
        finally:
            self.unload()
        self.report["passed"] = not self.errors and all(
            self.report[n]["loaded"] and self.report[n]["unloaded"] for n in CALADAN_MODULES)
        return self.report


def kernel_log(lines=60):
    try:
        return call(["dmesg"], 10).splitlines()[-lines:]
    except Exception as error:
        return [f"dmesg: {error}"]


def caladan_modules(args):
    report = Caladan(args.modules).cycle()
    report["kernel"] = os.uname().release
    report["dmesg"] = kernel_log()
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(report, indent=2) + "\n")
    print(json.dumps({k: v for k, v in report.items() if k != "dmesg"}))
    return 0 if report["passed"] else 1


def main(argv=None):
    parser = argparse.ArgumentParser(prog="stackbench-guest", description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    phases = parser.add_subparsers(dest="phase", required=True)
    phase = phases.add_parser("caladan-modules")
    phase.add_argument("--modules", type=Path, required=True, help="module root (lib/modules/<release>/extra)")
    phase.add_argument("--out", type=Path, required=True, help="JSON report")
    phase.set_defaults(handler=caladan_modules)
    phase = phases.add_parser("case")
    phase.add_argument("--spec", type=Path, required=True, help="case spec (JSON) written by the host")
    phase.set_defaults(handler=lambda args: __import__("case").main(args.spec, caladan=Caladan))
    phase = phases.add_parser("remote", add_help=False)
    phase.add_argument("rest", nargs=argparse.REMAINDER, help="remote.py's op and its arguments")
    phase.set_defaults(handler=lambda args: __import__("remote").main(args.rest))
    args = parser.parse_args(argv)
    return args.handler(args)


if __name__ == "__main__":
    sys.exit(main())
