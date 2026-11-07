"""`run.py boot`: boot the guest of one kernel, cycle Caladan's modules, report.

Unprivileged: evaluate tests.bootPlan.<kernel>, build it, image the guest roots'
closure, write the manifest and re-execute under sudo. Privileged: boot the VM,
run the caladan-modules phase through the agent, fetch its report, power off,
clean up and write boot.json:
    {"kernel": uname -r, "os": os-release ID, "modules": {"ksched": {"loaded", "unloaded"},
     "fake_idle": {...}}, "passed", ...}
No PF or VF is touched.
"""
import json
import os
from pathlib import Path
import sys
import time
import traceback

from .image import image_argv
from .nix import Nix, pick, select_kernel
from .privilege import hand_back, reexec_argv, wait_host, write_manifest
from .process import Commands, defer_cancellation, require, save
from .vm import Vm, VmSpec, spec_from_system

MODULES = ("ksched", "fake_idle")
GUEST_OUT = "/run/stackbench/out"


def log(message):
    print(f"boot: {message}", file=sys.stderr, flush=True)


def new_run(state):
    run_dir = Path(state) / "runs" / (time.strftime("%Y%m%dT%H%M%SZ", time.gmtime()) + "-" + os.urandom(6).hex())
    run_dir.mkdir(parents=True, mode=0o700)
    return run_dir


def prepare_out(out):
    out = Path(out)
    require(not out.exists() or (out.is_dir() and not any(out.iterdir())), f"--out {out} exists and is not empty")
    out.mkdir(parents=True, exist_ok=True)
    return out


def boot_manifest(kernel, version, paths, spec, out, boot_timeout, phase_timeout):
    return dict(out=str(out), kernel=dict(name=kernel, version=version), spec=spec.to_json(),
                boot_timeout=boot_timeout, phase_timeout=phase_timeout,
                guest=paths["guest"], tools=dict(mount=paths["host"]["utilLinux"] + "/bin/mount",
                                                 umount=paths["host"]["utilLinux"] + "/bin/umount"))


def prepare(args, root):
    """The unprivileged phase; returns the exit status of the privileged one."""
    out = prepare_out(args.out.resolve())
    run_dir = new_run(args.state.resolve())
    commands = Commands(out / "logs/prepare", time.monotonic() + args.build_timeout + args.image_timeout)
    image = run_dir / "store.squashfs"
    try:
        commands.run(["sudo", "-n", "true"], "sudo-check", 30)
        nix = Nix(commands, str(root), args.build_cores, args.build_timeout)
        kernel, version = select_kernel(nix.eval("tests.kernels"), args.kernel or nix.eval("tests.defaultKernel"))
        log(f"kernel {kernel} ({version}); building the guest and host tools")
        plan = nix.eval("tests.bootPlan", pick(kernel))
        save(out / "plan.json", plan)
        paths = nix.build(plan)
        closure = nix.closure(paths["guest"].values())
        log(f"imaging the guest store ({len(closure)} paths)")
        commands.run(image_argv(paths["host"]["squashfsTools"] + "/bin/mksquashfs", closure, image,
                                args.build_cores), "store-image", args.image_timeout)
        spec = spec_from_system(paths["host"]["qemu"], paths["guest"]["system"], paths["guest"]["agent"], image)
        manifest = write_manifest(run_dir, "boot", boot_manifest(kernel, version, paths, spec, out,
                                                             args.boot_timeout, args.phase_timeout),
                                  args.timeout, os.getuid(), os.getgid())
        log(f"booting (run {run_dir.name}, results in {out})")
        code = wait_host(reexec_argv(root / "tests/run.py", manifest), args.timeout + 240, cwd=root)
    finally:
        with defer_cancellation():
            try:
                commands.cleanup()
            finally:
                image.unlink(missing_ok=True)
    report = out / "boot.json"
    if report.exists():
        result = json.loads(report.read_text())
        log(f"guest {result.get('kernel')} on {result.get('os')}: "
            + ", ".join(f"{m} {result['modules'].get(m)}" for m in MODULES)
            + ("" if result.get("passed") else f"; FAILED: {result.get('error') or result.get('cleanup')}"))
    return code


def module_results(report):
    return {name: dict(loaded=report.get(name, {}).get("loaded") is True,
                       unloaded=report.get(name, {}).get("unloaded") is True) for name in MODULES}


def run_boot(vm, manifest, out, result):
    hello = vm.start(manifest["boot_timeout"])
    result.update(kernel=hello["kernel"], os=hello["os"], boot_id=hello["boot_id"])
    require(hello["kernel"].startswith(manifest["kernel"]["version"]),
            f"guest kernel {hello['kernel']} is not {manifest['kernel']['version']}")
    guest = manifest["guest"]
    phase = vm.agent.run([guest["agent"] + "/bin/stackbench-guest", "caladan-modules",
                          "--modules", guest["caladanModules"], "--out", GUEST_OUT + "/caladan-modules.json"],
                         manifest["phase_timeout"])
    save(out / "caladan-modules.run.json", phase)
    vm.agent.fetch(GUEST_OUT, out / "guest")
    report = json.loads((out / "guest/caladan-modules.json").read_text())
    result["modules"] = module_results(report)
    require(phase["returncode"] == 0 and report.get("passed") is True,
            "caladan-modules failed: " + "; ".join(report.get("errors", [])))
    vm.shutdown(60)


def execute(manifest, uid, gid):
    """The privileged phase of a boot manifest; returns the exit status."""
    out, run_dir = Path(manifest["out"]), Path(manifest["run_dir"])
    commands = Commands(out / "logs/host", time.monotonic() + manifest["timeout"])
    result = dict(kernel=None, os=None, modules=module_results({}), passed=False)
    vm = None
    try:
        vm = Vm(VmSpec.from_json(manifest["spec"]), run_dir, out, commands, manifest["tools"])
        run_boot(vm, manifest, out, result)
        result["passed"] = True
    except BaseException as error:
        result.update(passed=False, error=str(error) or type(error).__name__, traceback=traceback.format_exc())
    finally:
        with defer_cancellation():
            cleanup = dict(passed=True)
            try:
                if vm is not None:
                    vm.close()
                else:
                    commands.cleanup()
            except Exception as error:
                cleanup = dict(passed=False, error=str(error))
            result["cleanup"] = cleanup
            result["passed"] = result["passed"] and cleanup["passed"]
            save(out / "boot.json", result)
            hand_back([out, run_dir], uid, gid)
    return 0 if result["passed"] else 1
