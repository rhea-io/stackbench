"""`run.py --benchmark B (--all | --backend V ...) --workers 1,2`: a benchmark's matrix.

Unprivileged (prepare): plan the cases, evaluate every root, then (unless
--plan) admit the host (--pf), build, run the plugin's build-identity checks,
image each case's closure, write the manifest and re-execute under sudo.
Privileged (execute), with the PF's hardware lock held: per case a lease of
two fresh VFs, a fresh VM with both, the guest's case phase, its results
fetched into cases/<name>/, VM and lease cleanup, case.json. Ordinary failures
do not stop the matrix; unconfirmed restoration or cancellation do, and the
remaining cases are recorded as not run. summary.json comes last.
Every case is of the run's one build type (plan.py build_type); a manifest whose
cases name different types is refused before anything runs, and case.json
("build": the variant's layers) and summary.json ("build_type") carry it.
So with the run's diagnostic (--diagnostic, plan.py one_diagnostic(); None: a
baseline run): the plan, the manifest, every case's guest spec and case.json
and summary.json carry "diagnostic", a manifest whose cases name different
ones is refused, and the run's log lines are marked with it.
With --measure (harness/measure.py) the privileged phase first admits the run's
host CPU map (host.measure_admission); a measured case's VM is pinned and
verified (vm.Vm) and the host samples its intrusion during the guest phase.
With --profile-point (plan.py) every measured case's VM boots with a virtual PMU and
plan.PROFILE_KERNEL_PARAMS, its guest spec, manifest entry and case.json name the profile
points, and each one's files land in cases/<name>/profile/<window>/.

--out:
    plan.json, profile.json, summary.json
    logs/prepare/, logs/host/          numbered command logs of both phases
    cases/<name>/case.json             the case's record (artifact contract) and the plugin's fields
    cases/<name>/host/                 lease and QEMU command logs, lease.json, guest-phase.json,
                                       measure-host.json (a measured case's CPU map and its verification)
    cases/<name>/measure.json          a measured case's windows, the plugin's results and the host's intrusion
    cases/<name>/vm/                   qemu.json (argv), serial.log
    cases/<name>/guest/                the guest phase's record (case.json) and command logs
    cases/<name>/profile/<window>/     a profile point's perf files (profiling.WindowProfile)
    cases/<name>/...                   the plugin's files
    ...                                the plugin's top-level files (e.g. flamegraphs/)
"""
from contextlib import nullcontext
from dataclasses import asdict
import json
import os
from pathlib import Path
import re
import shutil
import sys
import tempfile
import time
import traceback

from . import host, measure as measuring, plan as planning, plugins
from .boot import new_run, prepare_out
from .image import image_argv
from .lease import Lease
from .nix import Nix, select_kernel
from .plugin import GUEST_MODULE, RESERVED_CASE, RESERVED_FIELDS, RESERVED_TOP
from .privilege import hand_back, reexec_argv, wait_host, write_manifest
from .process import Cancelled, CleanupFailure, Commands, Failure, defer_cancellation, require, save
from .vm import Vm, VmSpec, spec_from_system
import stacks
from stacks import native as stack_native

KIND = "matrix"
CASE_SCHEMA = "stackbench-tests-case-v1"
GUEST_OUT = "/run/stackbench/out"
GUEST_SPEC = "/run/stackbench/case-spec.json"


def log(message):
    print(f"matrix: {message}", file=sys.stderr, flush=True)


# ---------------------------------------------------------------------------
# Unprivileged phase
# ---------------------------------------------------------------------------

def built_view(entries, paths, keys):
    """What a plugin's build check and guest config see of a case's built roots."""
    view = dict(variant=None, passthru={}, roots={}, framework={})
    for key in keys:
        group, _, name = key.partition(".")
        if group == "variant":
            view["variant"] = paths[key]
            view["passthru"] = {n: paths[f"{key}.{n}"] for n in entries[key].get("passthru", {})}
        elif group == "plugin":
            view["roots"][name] = paths[key]
        elif group == "framework":
            view["framework"][name] = paths[key]
        elif group == "launcher":
            view["launcher"] = paths[key]
    return view


def own_load_settings(case):
    """The load settings the run gives a measured case itself (plan.OWN_LOAD_SETTINGS, as load.settings()
    names them), empty where it gives none."""
    found = dict(concurrencies=list(case.measure_concurrencies), open_loop_connections=case.open_loop_connections,
                 points=case.measure_points, client_timestamps=case.client_timestamps)
    return {key: found[key] for key in planning.OWN_LOAD_SETTINGS if found[key]}


# The ntcp-mux shim's store path (stacks/ntcp), which an ntcp variant's backendLibs is.
NTCP_MUX = re.compile(r"/nix/store/[0-9a-z]{32}-ntcp-mux-[0-9][0-9A-Za-z.]*")


def ntcp_mux(case, built, sources):
    """The ntcp-mux shim an ntcp case runs: its store path (the variant's backendLibs, which the
    variant links whole) and the stackbench commit whose stacks/ntcp it was built from (the run's
    `sources`, plan.sources(); `dirty` where the checkout differed from it). A backendLibs that is
    not the shim fails."""
    path = built["passthru"].get("backendLibs")
    require(isinstance(path, str) and NTCP_MUX.fullmatch(path),
            f"{case.name}: the variant's backendLibs {path!r} is not the ntcp-mux shim")
    stackbench = sources["stackbench"]
    return dict(path=path, commit=stackbench["commit"], dirty=stackbench["dirty"])


def guest_spec(plugin, case, built, timeouts, build, sources, profile_counters=None):
    """The guest's case spec (a profiled case's with the run's `profile_counters`, --profile-counters);
    an ntcp case's names the ntcp revision of the run's `sources`
    (plan.sources()) as its case's `ntcp_rev`, the input it was taken from as its `ntcp_input`, and the shim it runs as its `ntcp_mux` (ntcp_mux()),
    and a measured case the load settings the run gives it
    itself (own_load_settings(): its `load`), which the plugin's configuration must carry."""
    budget = asdict(plugin.budget(case))
    if not case.measure:
        del budget["measure"]
    config, pages = plugin.guest_config(case, built), plugin.hugepages(case)
    own = own_load_settings(case) if case.measure else {}
    passed = {key: config.get("measure", {}).get(key) for key in own}
    require(passed == own, f"{case.name}: {plugin.name}'s load settings carry {passed}, not the run's {own}")
    return dict(schema=CASE_SCHEMA, benchmark=plugin.name, out=GUEST_OUT,
                network=dict(server=stacks.SERVER_ADDRESS, client=stacks.CLIENT_ADDRESS, prefix=stacks.PREFIX),
                case=dict(name=case.name, variant=case.variant.name, stack=case.stack, owners=case.owners,
                          native_owners=case.native_owners, kind=case.kind, flamegraphs=case.flamegraphs,
                          build=build, diagnostic=case.diagnostic)
                | (dict(measure=True) if case.measure else {})
                | (dict(load=own) if own else {})
                | (dict(profile_point=case.profile_point) if case.profile_point else {})
                | (dict(profile_counters=profile_counters) if case.profile_point and profile_counters else {})
                | (dict(launcher=planning.LAUNCHERS[plugin.name]) if case.launcher else {})
                | (dict(ntcp_rev=sources["ntcp"]["rev"], ntcp_input=sources["ntcp"]["input"],
                         ntcp_mux=ntcp_mux(case, built, sources))
                   if case.stack == "ntcp" else {}),
                paths=dict(variant=built["variant"], roots=built["roots"], passthru=built["passthru"],
                           framework=built["framework"])
                | (dict(launcher=built["launcher"]) if case.launcher else {}),
                plugin=dict(module=f"{built['roots'][plugin.guest_roots[0]]}/{GUEST_MODULE}",
                            config=config, ports=list(plugin.ports))
                | (dict(hugepages={str(size): count for size, count in pages.items()}) if pages else {}),
                requirements=stacks.requirements(plugin.requirements),
                budget=budget, timeouts=dict(guest=timeouts.guest, cleanup=planning.GUEST_CLEANUP_SECONDS))


def prepare(args, root):
    """The unprivileged phase; returns run.py's exit status."""
    measure = measuring.settings(args.measure, args.measure_window, args.measure_cpus, args.emulator_cpu,
                                 stacks.GUEST_CPUS, args.measure_repeats, args.measure_open_loop_rps,
                                 args.measure_repeats_at, args.measure_concurrency,
                                 args.measure_open_loop_connections, args.measure_points,
                                 args.measure_client_timestamps, args.profile_point, args.profile_counters)
    build_type = planning.build_type(args.build_type, args.flamegraphs)
    plugin = plugins.load(args.benchmark)
    workers = planning.parse_workers(args.workers)
    variants = planning.select(plugin, args.all, args.backend)
    if not args.plan:
        require(args.pf, "--pf names the PF whose VFs the matrix leases (an interface or a PCI address)")
        require(args.out, "--out names the results directory")
    scratch = None
    if args.plan:
        scratch = tempfile.TemporaryDirectory(prefix="stackbench-plan-")
        out = None
        commands = Commands(Path(scratch.name), time.monotonic() + 2 * args.build_timeout)
    else:
        out = prepare_out(args.out.resolve())
        commands = Commands(out / "logs/prepare", time.monotonic() + 4 * args.build_timeout + args.image_timeout)
    images = []
    try:
        sweep = dict(repeats=measure["repeats"], open_loop_rps=measure["open_loop_rps"],
                     repeats_at=measure.get("repeats_at"), concurrencies=measure.get("concurrencies"),
                     open_loop_connections=measure.get("open_loop_connections"),
                     points=measure.get("points"), timestamps=measure.get("client_timestamps")) if measure else {}
        cases = planning.make_cases(plugin, variants, workers, args.flamegraphs, measure is not None, **sweep,
                                    diagnostic=args.diagnostic, everything=args.all,
                                    profile_points=measure.get("profile_points") if measure else None,
                                    launcher=args.launcher)
        refused = planning.refused(plugin, variants, workers)
        no_case = [planning.no_case_text(variant, owners) for variant, owners in planning.no_cases(variants, workers)]
        if any(case.stack == "ix" for case in cases):
            stack_native.check_ix_source(root / "stacks/ix")
        nix = Nix(commands, str(root), args.build_cores, args.build_timeout)
        kernel, version = select_kernel(nix.eval("tests.kernels"), args.kernel or nix.eval("tests.defaultKernel"))
        all_timeouts = [planning.timeouts(case, plugin.budget(case), args.boot_timeout) for case in cases]
        total = planning.matrix_seconds(all_timeouts, args.timeout)
        requests, per_case = planning.root_requests(plugin, cases, kernel)
        entries = planning.evaluate(nix, requests, build_type)
        plan = planning.plan_json(plugin, version, workers, cases, entries, per_case, build_type,
                                  planning.sources(commands, root), measure, refused, no_case)
        if args.plan:
            if args.json:
                print(json.dumps(plan, indent=2))
            else:
                measure_seconds = {case.name: plugin.budget(case).measure for case in cases if case.measure}
                print(planning.time_plan(plan, all_timeouts, total, args.build_timeout, args.image_timeout,
                                         measure_seconds))
            return 0
        save(out / "plan.json", plan)
        for case in plan["refused"]:
            log(planning.refused_text(case))
        if plan["diagnostic"]:
            log(planning.diagnostic_label(plan["diagnostic"]))
        profile = host.probe(args.pf, planning.GUEST_MEMORY_GIB)
        node = profile["pf"].get("numa_node")
        require(measure is None or (type(node) is int and node >= 0),
                f"--measure: PF {profile['pf']['bdf']} has no NUMA node (numa_node {node})")
        run_dir = new_run(args.state.resolve())
        save(run_dir / "profile.json", profile)
        save(out / "profile.json", profile)
        log(f"{plugin.name}: {len(cases)} cases on kernel {kernel} ({version}), PF {profile['pf']['bdf']} "
            f"({profile['pf']['interface']}); building")
        commands.run(["sudo", "-n", "true"], "sudo-check", 30)
        flat = planning.flat_entries(entries)
        paths = nix.build(dict(roots=flat))["roots"]
        case_keys = {case.name: planning.case_root_keys(entries, per_case[case.name]) for case in cases}
        built = {case.name: built_view(entries, paths, per_case[case.name]) for case in cases}
        for case in cases:
            plugin.check_build(case, built[case.name], commands)
        tools = {k: paths[f"host.{k}"] for k in planning.HOST_TOOLS}
        by_roots, manifest_cases = {}, []
        (run_dir / "images").mkdir()
        for case, timeouts in zip(cases, all_timeouts):
            roots = sorted({paths[k] for k in case_keys[case.name]})
            image = by_roots.get(tuple(roots))
            if image is None:
                closure = nix.closure(roots)
                image = run_dir / "images" / f"{len(by_roots):03d}.squashfs"
                log(f"imaging the guest store of {case.name} ({len(closure)} paths)")
                images.append(image)
                commands.run(image_argv(tools["squashfsTools"] + "/bin/mksquashfs", closure, image, args.build_cores),
                             "store-image", args.image_timeout)
                by_roots[tuple(roots)] = image
            pinning = dict(vcpu_cpus=tuple(measure["vcpus"]), emulator_cpu=measure["emulator"],
                           numa_node=node) if case.measure else {}
            spec = spec_from_system(tools["qemu"], paths["guest.system"], paths["guest.agent"], image,
                                    parameters=stacks.kernel_params(case.stack, plugin.hugepages(case))
                                    + (f"stackbench.observer={stacks.OBSERVER}",)
                                    + (planning.PROFILE_KERNEL_PARAMS if case.profile_point else ()),
                                    memory_gib=planning.GUEST_MEMORY_GIB, pmu=bool(case.profile_point), **pinning)
            planned = next(c for c in plan["cases"] if c["name"] == case.name)
            manifest_cases.append(dict(
                name=case.name, variant=case.variant.name, stack=case.stack, owners=case.owners,
                native_owners=case.native_owners, kind=case.kind,
                roots=planned["roots"], build=planned["build"], diagnostic=planned["diagnostic"], image=str(image),
                agent=paths["guest.agent"], spec=spec.to_json(),
                guest=guest_spec(plugin, case, built[case.name], timeouts, planned["build"], plan["sources"],
                                 measure.get("profile_counters") if measure else None),
                timeouts=timeouts.to_json()) | (dict(measure=True) if case.measure else {})
                | (dict(profile_point=case.profile_point) if case.profile_point else {}))
        body = dict(out=str(out), benchmark=plugin.name, kernel=dict(name=kernel, version=version), profile=profile,
                    build_type=build_type, diagnostic=plan["diagnostic"], plan=plan, cases=manifest_cases,
                    tools=dict(mount=tools["utilLinux"] + "/bin/mount", umount=tools["utilLinux"] + "/bin/umount",
                               ip=tools["iproute2"] + "/bin/ip", modprobe=tools["kmod"] + "/bin/modprobe",
                               rmmod=tools["kmod"] + "/bin/rmmod"))
        if measure:
            body["measure"] = measure
            body["tools"]["taskset"] = tools["utilLinux"] + "/bin/taskset"
        manifest = write_manifest(run_dir, KIND, body, total, os.getuid(), os.getgid())
        log(f"running {len(cases)} cases (run {run_dir.name}, results in {out}, at most {total} s)")
        code = wait_host(reexec_argv(root / "tests/run.py", manifest), total + 240, cwd=root)
    finally:
        with defer_cancellation():
            try:
                commands.cleanup()
            finally:
                for image in images:
                    image.unlink(missing_ok=True)
                if scratch is not None:
                    scratch.cleanup()
    return report(out, code)


def report(out, code):
    path = out / "summary.json"
    if not path.exists():
        log(f"no summary (privileged phase exit status {code})")
        return 1
    summary = json.loads(path.read_text())
    mark = f" [DIAGNOSTIC {summary['diagnostic']}]" if summary["diagnostic"] else ""
    if mark:
        log(planning.diagnostic_label(summary["diagnostic"]))
    for case in summary["cases"]:
        log(f"{'PASS' if case['passed'] else 'FAIL'} {case['name']}{mark}"
            + ("" if case.get("run", True) else " (not run)"))
    for case in summary["refused"]:
        log(planning.refused_text(case))
    log(f"guest kernel {summary.get('kernel')}; cleanup {'passed' if summary['cleanup']['passed'] else 'FAILED'}"
        + (f"; stopped: {summary['stopped']}" if summary.get("stopped") else "")
        + f"; {'PASSED' if summary['passed'] else 'FAILED'}{mark} ({out})")
    return 0 if summary["passed"] and code == 0 else 1


# ---------------------------------------------------------------------------
# Privileged phase
# ---------------------------------------------------------------------------

class Boundary:
    """The host and VM side effects of the privileged phase; tests substitute fakes."""

    def lock(self, bdf):
        return host.HardwareLock(bdf)

    def admit(self, profile):
        current = host.probe(profile["pf"]["bdf"], profile["guest_pages"])
        require(host.same_pf(profile, current), f"PF {profile['pf']['bdf']} is not the one profiled before the build")
        return current

    def admit_measure(self, profile, measure):
        return host.measure_admission(profile, measure, profile["guest_pages"])

    def lease(self, commands, profile, tools):
        return Lease(commands, profile, tools)

    def vm(self, spec, run_dir, out_dir, commands, tools):
        return Vm(spec, run_dir, out_dir, commands, tools, remove_image=False, host_dir=commands.directory)

    def sampler(self, vm, measure):
        return measuring.Sampler(vm.process.pid, [*measure["vcpus"], measure["emulator"]])


def move_tree(source, destination, reserved=()):
    """Move the files under `source` into `destination`, never replacing a file or a reserved name."""
    for entry in sorted(Path(source).iterdir()):
        require(entry.name not in reserved, f"guest results may not provide {entry.name}")
        target = Path(destination) / entry.name
        if entry.is_dir() and not entry.is_symlink():
            require(not target.exists() or target.is_dir(), f"guest results would replace {target}")
            target.mkdir(exist_ok=True)
            move_tree(entry, target)
        else:
            require(not target.exists(), f"guest results would replace {target}")
            entry.rename(target)


def distribute(staging, directory, out, measure=False):
    """guest/ -> cases/<name>/guest, case/ -> cases/<name>/, top/ -> --out."""
    staging = Path(staging)
    errors = []
    reserved_case = RESERVED_CASE + (("measure.json",) if measure else ())
    for part, destination, reserved in (("guest", directory / "guest", ()), ("case", directory, reserved_case),
                                        ("top", out, RESERVED_TOP)):
        if (staging / part).is_dir():
            destination.mkdir(exist_ok=True)
            try:
                move_tree(staging / part, destination, reserved)
            except Failure as error:
                errors.append(str(error))
    # A measured case's guest record of its windows and results (the host adds its own part).
    if measure and (staging / "measure.json").is_file():
        if (directory / "measure.json").exists():
            errors.append(f"guest results would replace {directory / 'measure.json'}")
        else:
            (staging / "measure.json").rename(directory / "measure.json")
    shutil.rmtree(staging, ignore_errors=True)
    require(not errors, "; ".join(errors))


def fetch_results(vm, directory, out, seconds, measure=False):
    vm.agent.fetch(GUEST_OUT, directory / ".guest", timeout=seconds)
    distribute(directory / ".guest", directory, out, measure)


def vf_record(host_vf, guest_vf):
    record = dict(pci=host_vf["bdf"], host_driver=host_vf.get("host_driver"), iommu_group=host_vf["iommu_group"],
                  mac=host_vf["mac"], guest_pci=None, driver=None, interface=None)
    if guest_vf:
        record.update(guest_pci=guest_vf["pci"], driver=guest_vf["driver"], interface=guest_vf["interface"])
    return record


def new_record(manifest, case):
    return dict(name=case["name"], benchmark=manifest["benchmark"], variant=case["variant"], owners=case["owners"],
                kind=case["kind"], passed=False, run=True, roots=case["roots"], build=case["build"],
                diagnostic=case["diagnostic"], stack=case["stack"],
                native_owners=case["native_owners"], guest=dict(kernel=None, boot_id=None), server_vf=None,
                client_vf=None, server_kernel_inet_sockets=None, timeouts=case["timeouts"]) \
        | (dict(measure=True, measurement_complete=False) if case.get("measure") else {}) \
        | ({"load": case["guest"]["case"]["load"]} if "load" in case["guest"]["case"] else {}) \
        | (dict(profile_point=case["profile_point"]) if case.get("profile_point") else {}) \
        | (dict(ntcp_rev=case["guest"]["case"]["ntcp_rev"], ntcp_input=case["guest"]["case"]["ntcp_input"],
                ntcp_mux=case["guest"]["case"]["ntcp_mux"],
                discarded_definition=stack_native.DISCARDED_DEFINITION)
           if case["stack"] == "ntcp" else {})


def merge_measure(record, directory, sampler, measure, alignment):
    """The host's intrusion of each guest window, as "host" in cases/<name>/measure.json."""
    path = directory / "measure.json"
    if not path.is_file():
        record["measurement_complete"] = False
        if record.get("guest_passed") is True:
            record["problems"].append("the measured case wrote no measure.json")
            record["guest_passed"] = False
        return
    value = json.loads(path.read_text())
    value["host"] = measuring.host_report(sampler, value.get("windows", []), measure["vcpus"], measure["emulator"],
                                          alignment=alignment)
    measuring.guest_beside(value["host"], value.get("results", {}).get("points", []))
    if record.get("guest_passed") is not True:
        value["host"]["complete"] = False
        value["host"]["incomplete_reason"] = "guest case was not confirmed successful; measurement windows may be missing"
    save(path, value)
    record["measurement_complete"] = value["host"]["complete"]
    if not record["measurement_complete"]:
        record.setdefault("problems", []).append("host intrusion measurement is incomplete")


def merge_guest(record, guest, vfs, measure=False):
    record["server_vf"] = vf_record(vfs[0], guest.get("vfs", {}).get("server"))
    record["client_vf"] = vf_record(vfs[1], guest.get("vfs", {}).get("client"))
    delta = (guest.get("client_vf") or {}).get("delta")
    if delta:
        record["client_vf"].update(delta)
    record["server_kernel_inet_sockets"] = guest.get("server_kernel_inet_sockets")
    if record["kind"] == "refuse":
        for key in ("refused", "served", "exit_status", "diagnostic"):
            record[key] = guest.get(key)
    record["problems"] = guest.get("problems", [])
    for key, value in (guest.get("fields") or {}).items():
        if key in RESERVED_FIELDS or (measure and key in ("measure", "measurement_complete")) or key in record:
            record["problems"].append(f"the plugin's case.json field {key!r} belongs to the framework")
            guest["passed"] = False
        else:
            record[key] = value
    if guest.get("launcher"):
        record["launcher"] = guest["launcher"]
    if guest.get("error"):
        record["guest_error"] = guest["error"]
    record["guest_cleanup"] = guest.get("cleanup")
    record["guest_passed"] = guest.get("passed") is True


def run_case(manifest, case, profile, boundary, out, run_dir):
    """One case; returns (record, stop reason or None). Raises Cancelled after cleaning up."""
    directory = out / "cases" / case["name"]
    for sub in ("host", "vm"):
        (directory / sub).mkdir(parents=True, exist_ok=True)
    case_dir = run_dir / "cases" / case["name"]
    case_dir.mkdir(parents=True)
    timeouts = case["timeouts"]
    commands = Commands(directory / "host", time.monotonic() + timeouts["case"])
    record = new_record(manifest, case)
    lease, vm, vfs, stop, cancelled = None, None, None, None, None
    try:
        lease = boundary.lease(commands, profile, manifest["tools"])
        vfs = lease.acquire()
        record["server_vf"], record["client_vf"] = vf_record(vfs[0], None), vf_record(vfs[1], None)
        spec = VmSpec.from_json(dict(case["spec"], vfio=[v["bdf"] for v in vfs]))
        vm = boundary.vm(spec, case_dir, directory / "vm", commands, manifest["tools"])
        hello = vm.start(timeouts["boot"])
        record["guest"] = dict(kernel=hello["kernel"], boot_id=hello["boot_id"])
        require(hello["kernel"].startswith(manifest["kernel"]["version"]),
                f"guest kernel {hello['kernel']} is not {manifest['kernel']['version']}")
        spec_text = json.dumps(dict(case["guest"], vfs={
            role: dict(pci=pci, mac=vf["mac"], vendor=vf["vendor"], device=vf["device"])
            for role, pci, vf in (("server", stacks.SERVER_PCI, vfs[0]), ("client", stacks.CLIENT_PCI, vfs[1]))}),
            indent=2)
        vm.agent.put(GUEST_SPEC, spec_text)
        sampler = boundary.sampler(vm, manifest["measure"]) if case.get("measure") else None
        alignment = dict(adequate=False, reason="clock handshake did not complete")
        try:
            before = vm.agent.clock() if sampler is not None else None
            with sampler or nullcontext():
                phase = vm.agent.run([case["agent"] + "/bin/stackbench-guest", "case", "--spec", GUEST_SPEC],
                                     timeouts["agent"])
            if sampler is not None:
                after = vm.agent.clock()
                alignment = measuring.clock_alignment(before, after, sampler.samples)
            save(directory / "host/guest-phase.json", phase)
        except Failure:
            # Whatever the phase did, its results are what explains it.
            try:
                fetch_results(vm, directory, out, timeouts["fetch"], case.get("measure", False))
                if sampler is not None and (directory / "measure.json").is_file():
                    merge_measure(record, directory, sampler, manifest["measure"], alignment)
            except Exception as error:
                record["fetch_error"] = str(error)
            raise
        try:
            fetch_results(vm, directory, out, timeouts["fetch"], case.get("measure", False))
        except Failure as error:
            raise Failure(f"{error}; the guest phase exited {phase['returncode']}: {phase['stderr'][-2000:]}") from None
        guest = json.loads((directory / "guest/case.json").read_text())
        merge_guest(record, guest, vfs, case.get("measure", False))
        if sampler is not None:
            merge_measure(record, directory, sampler, manifest["measure"], alignment)
        require(phase["returncode"] == 0 or not record["guest_passed"], "the guest phase failed after passing")
        vm.shutdown(timeouts["shutdown"])
        record["passed"] = record["guest_passed"] and (sampler is None or record.get("measurement_complete", False))
    except Cancelled as error:
        cancelled = error
        record.update(passed=False, error=str(error))
    except Exception as error:
        record.update(passed=False, error=str(error) or type(error).__name__, traceback=traceback.format_exc())
    finally:
        with defer_cancellation():
            commands.deadline = time.monotonic() + planning.VM_CLOSE_SECONDS + planning.RELEASE_SECONDS
            cleanup = dict(passed=False, vm=None, lease=None)
            vm_closed = True
            if vm is not None:
                try:
                    vm.close()
                    cleanup["vm"] = dict(passed=True)
                except Exception as error:
                    vm_closed = False
                    cleanup["vm"] = dict(passed=False, error=str(error))
            else:
                try:
                    commands.cleanup()
                except Exception as error:
                    vm_closed = False
                    cleanup["vm"] = dict(passed=False, error=str(error))
            if lease is not None:
                if vm_closed:
                    try:
                        cleanup["lease"] = lease.release()
                    except CleanupFailure as error:
                        cleanup["lease"] = lease.record or dict(passed=False, errors=[str(error)])
                    except Exception as error:
                        cleanup["lease"] = dict(passed=False, errors=[str(error)])
                else:
                    # Never take VFs away from a QEMU that may still run.
                    cleanup["lease"] = dict(passed=False, errors=["VFs kept: the VM may still run"],
                                            vfs=[v["bdf"] for v in vfs or []])
            cleanup["passed"] = vm_closed and (lease is None or cleanup["lease"]["passed"])
            record["cleanup"] = cleanup
            record["passed"] = record["passed"] is True and cleanup["passed"]
            if not cleanup["passed"]:
                stop = f"host restoration after {case['name']} is unconfirmed"
            save(directory / "case.json", record)
    if cancelled is not None:
        raise cancelled
    return record, stop


def not_run(manifest, case, out, reason):
    record = new_record(manifest, case)
    record.update(run=False, error=f"not run: {reason}", cleanup=dict(passed=True, vm=None, lease=None))
    directory = out / "cases" / case["name"]
    directory.mkdir(parents=True, exist_ok=True)
    save(directory / "case.json", record)
    return record


def summarize(manifest, records, cleanup, stopped):
    kernels = {r["guest"]["kernel"] for r in records if r["guest"]["kernel"]}
    cases = [dict(name=r["name"], variant=r["variant"], owners=r["owners"], kind=r["kind"], diagnostic=r["diagnostic"],
                  passed=r["passed"], run=r["run"]) for r in records]
    passed = (len(records) == len(manifest["cases"]) and all(r["passed"] for r in records) and cleanup["passed"]
              and not stopped and len(kernels) == 1)
    return dict(benchmark=manifest["benchmark"], kernel=sorted(kernels)[0] if len(kernels) == 1 else
                (sorted(kernels) or None), build_type=manifest["build_type"], diagnostic=manifest["diagnostic"],
                sources=manifest["plan"]["sources"], passed=passed, cases=cases, refused=manifest["plan"]["refused"],
                cleanup=cleanup, stopped=stopped,
                pf=manifest["profile"]["pf"]["bdf"]) | (dict(measure=manifest["measure"]) if manifest.get("measure") else {})


def execute(manifest, uid, gid, boundary=None):
    """The privileged phase of a matrix manifest; returns the exit status."""
    boundary = boundary or Boundary()
    # Cases of different build types are never measured side by side.
    require(planning.one_build_type([case.get("build") for case in manifest["cases"]], "the manifest's cases")
            == manifest["build_type"], f"the manifest's cases are not of its build type {manifest['build_type']}")
    # Nor are cases of different diagnostics, or diagnostic and baseline ones.
    require(planning.one_diagnostic([case["diagnostic"] for case in manifest["cases"]], "the manifest's cases")
            == manifest["diagnostic"], f"the manifest's cases are not of its diagnostic {manifest['diagnostic']}")
    out, run_dir = Path(manifest["out"]), Path(manifest["run_dir"])
    (out / "logs/host").mkdir(parents=True, exist_ok=True)
    commands = Commands(out / "logs/host", time.monotonic() + manifest["timeout"])
    records, errors, stopped = [], [], None
    remaining = {}
    for case in manifest["cases"]:
        remaining.setdefault(case["image"], set()).add(case["name"])
    lock = None
    try:
        lock = boundary.lock(manifest["profile"]["pf"]["bdf"])
        with lock:
            profile = boundary.admit(manifest["profile"])
            save(out / "logs/host/admission.json", profile)
            if manifest.get("measure"):
                save(out / "logs/host/measure-admission.json", boundary.admit_measure(profile, manifest["measure"]))
            for case in manifest["cases"]:
                if stopped:
                    records.append(not_run(manifest, case, out, stopped))
                    continue
                mark = f" [DIAGNOSTIC {case['diagnostic']}]" if case["diagnostic"] else ""
                log(f"case {case['name']}{mark}")
                try:
                    record, stop = run_case(manifest, case, profile, boundary, out, run_dir)
                except Cancelled as error:
                    stopped = f"cancelled during {case['name']}: {error}"
                    records.append(json.loads((out / "cases" / case["name"] / "case.json").read_text()))
                    continue
                finally:
                    users = remaining[case["image"]]
                    users.discard(case["name"])
                    if not users:
                        Path(case["image"]).unlink(missing_ok=True)
                records.append(record)
                log(f"case {case['name']}{mark}: {'passed' if record['passed'] else 'FAILED'}")
                stopped = stop
    except Cancelled as error:
        stopped = stopped or f"cancelled: {error}"
    except Exception as error:
        errors.append(str(error) or type(error).__name__)
        stopped = stopped or f"matrix failed: {error}"
    finally:
        with defer_cancellation():
            for case in manifest["cases"][len(records):]:
                records.append(not_run(manifest, case, out, stopped or "matrix ended"))
            try:
                commands.cleanup()
            except Exception as error:
                errors.append(f"processes: {error}")
            for image in remaining:
                Path(image).unlink(missing_ok=True)
            cleanup = dict(passed=not errors and all(r["cleanup"]["passed"] for r in records), errors=errors,
                           lock_released=lock is None or lock.fd is None)
            summary = summarize(manifest, records, cleanup, stopped)
            save(out / "summary.json", summary)
            hand_back([out, run_dir], uid, gid)
    return 0 if summary["passed"] else 1
