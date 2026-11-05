#!/usr/bin/env python3
"""Live TensorFlow Serving runtime matrix on real mlx5 SR-IOV VFs.

    runtime_matrix.py (--all | --backend V [--backend V ...]) [--workers 1,2]
                      [--flamegraphs] --out DIR [--plan]
                      [--profile KNOT_PROFILE] [--timeout S] [--build-timeout S]

Variants: stock (the stock binary on kernel sockets with gRPC's own engine)
and the socket-mux backends linux, gvisor, ix, mtcp, tas, caladan, seastar,
vpp, iip, fstack and demikernel. Cases: "stock", and "<backend>-<owners>" for
each requested owner count. F-Stack and Demikernel serve with one owner;
their "<backend>-2" case starts the server with two owners, which must exit
non-zero without serving. Every case runs in its own fresh VM, which leases
the two VFs of Knot's mlx5 provisioning: the server on the first VF, grpcurl
and tfs-ranking-load in the second VF's namespace (runtime_guest.py). With
--flamegraphs, each variant's one-owner case (stock: its only one) also
records a cpu-clock flamegraph of the server and, for TAS, VPP and Caladan,
their dataplane, during a closed-loop load.

--out DIR (absent or empty) gets, all JSON: summary.json, cases/<name>/
(case.json, predict/<n>.request.json and .response.json, load/one.json and
ten.json, stats.json) and flamegraphs/<variant>.svg, .folded and .meta.json.
The exit status is 0 only if every selected case passed. A failed case does
not stop the matrix; uncertain restoration does, and no later VM is leased.

Profile: without --profile, Knot's validated host profile is discovered by
schema under <git-common-dir>/herder/runs/*/mlx5-profile.json; TF Serving's
is derived from it (same PF, seed assets, hardware lock and repository root)
and kept, with every raw artifact (VM logs, guest results), in the
Git-ignored <main checkout>/.cache/tensorflow-serving-mlx5/. The hardware
part runs as 'sudo -n', after a read-only preflight naming every missing
prerequisite. --plan only prints the plan and its time bounds: no build,
privilege or hardware.

Reused unchanged from benchmarks/knot/tests: mlx5_common (bounded commands,
process ownership, evidence), mlx5_vm (asset admission, VF lease and
restoration, VM boot, closure import, collection, artifact scope, the sudo
wrapper), mlx5_backends (native configuration and CPU roles, through
tfs_live.server_config) and mlx5_guest (guest provisioning and restoration).
Modelled on benchmarks/haproxy/tests/runtime_matrix.py.
"""
import argparse
import fcntl
import hashlib
import io
import json
import os
from pathlib import Path
import shutil
import signal
import stat
import subprocess
import sys
import tarfile
import time
import traceback
import uuid

HERE = Path(__file__).resolve().parent
KNOT = HERE.parents[1] / "knot/tests"
ROOT = HERE.parents[2]
if str(KNOT) not in sys.path:
    sys.path.append(str(KNOT))

# mlx5_vm imports Knot's build_matrix by name: TF Serving has none of its own.
import mlx5_vm  # noqa: E402
from mlx5_backends import MODULE_HASHES  # noqa: E402
from mlx5_common import (CANCELLATION_SIGNALS, Commands, Failure, defer_cancellation,  # noqa: E402
                         require, save, save_evidence, sha)
import tfs_live  # noqa: E402

PF = mlx5_vm.PF
SCHEMA = "stackbench-tensorflow-serving-mlx5-v1"
KNOT_SCHEMA = "stackbench-knot-mlx5-v1"
POLICY_FLAGS = (("require_real_hardware", True), ("allow_skipped_backends", False),
                ("allow_host_management_changes", False), ("allow_external_harness_execution", False))
STATE = Path(".cache/tensorflow-serving-mlx5")  # in the main checkout, Git-ignored
NIX = ["nix", "--extra-experimental-features", "nix-command flakes"]
ATTRIBUTE = "benchmarks.tensorflow-serving"
# Files run on the VM, staged into one guest directory.
STAGED = {name: HERE / name for name in ("runtime_guest.py", "tfs_live.py")}
STAGED.update({name: KNOT / name for name in ("mlx5_guest.py", "mlx5_backends.py", "mlx5_common.py")})
SOURCES = [*STAGED.values(), HERE / "runtime_matrix.py", KNOT / "mlx5_vm.py", KNOT / "build_matrix.py"]

# Time bounds, in seconds. A VM case leases the VFs, boots, stages, imports
# its closure (the server binaries are about 750 MB each), runs the guest
# and collects; its commands end <reserve> before its deadline (mlx5_vm.Case),
# then restoration has its own <finish> envelope.
TIMES = dict(lease=30, boot=120, stage=120, closure=900, guest_grace=30, collect=60, reserve=60, finish=120)
# The guest's part (runtime_guest.py): provisioning and the daemon (300 s),
# readiness (READY_SECONDS), validation requests and loads; the flamegraph
# adds the load, perf record, perf script and the flamegraph tools.
GUEST = dict(refuse=600, serve=2100, flamegraph=2100)
BUILD_SECONDS = 3600


def guest_seconds(case):
    if case["kind"] == "refuse":
        return GUEST["refuse"]
    return GUEST["serve"] + (GUEST["flamegraph"] if case["flamegraph"] else 0)


def case_seconds(case):
    return (TIMES["lease"] + TIMES["boot"] + TIMES["stage"] + TIMES["closure"] + guest_seconds(case)
            + TIMES["guest_grace"] + TIMES["collect"] + TIMES["reserve"])


def vm_case_worst(case):
    return case_seconds(case) + TIMES["finish"]


# ---------------------------------------------------------------------------
# Profile
# ---------------------------------------------------------------------------

def git_common_dir(root=ROOT):
    text = subprocess.check_output(["git", "rev-parse", "--path-format=absolute", "--git-common-dir"],
                                   cwd=root, text=True, timeout=10).strip()
    return Path(text).resolve()


def derive(source, main):
    """TF Serving's profile from Knot's validated profile at <source>."""
    try:
        data = Path(source).read_bytes()
        knot = json.loads(data)
    except (OSError, ValueError) as error:
        raise Failure(f"missing prerequisite: unreadable Knot mlx5 profile {source}: {error}")
    try:
        require(isinstance(knot, dict), "not a JSON object")
        # Knot's own admission policy for its profile, unchanged.
        mlx5_vm.policy(knot, mlx5_vm.BACKENDS, [1, 2])
        for key in ("repository_host_root", "seed_asset_manifest", "hardware_lock", "artifacts"):
            require(knot.get(key), "missing " + key)
        require(set(knot["seed_asset_manifest"]) == {"path", "sha256"}, "invalid seed_asset_manifest")
    except Failure as error:
        raise Failure(f"invalid Knot mlx5 profile {source}: {error}")
    require(Path(knot["repository_host_root"]).resolve() == Path(main).resolve(),
            f"Knot mlx5 profile {source} is for the checkout {knot['repository_host_root']}, not {main}")
    return dict(schema=SCHEMA, source_profile=dict(path=str(source), sha256=hashlib.sha256(data).hexdigest()),
                repository_host_root=knot["repository_host_root"],
                seed_asset_manifest=dict(knot["seed_asset_manifest"]), pf=dict(knot["pf"]),
                hardware_lock=knot["hardware_lock"], variants=list(tfs_live.VARIANTS), workers=[1, 2],
                workers_by_backend={b: list(n) for b, n in tfs_live.WORKERS_BY_BACKEND.items()},
                artifacts=str(Path(main) / STATE / "artifacts"), **dict(POLICY_FLAGS))


def discover(common, main):
    """Knot's host profile under <common>/herder/runs, found by schema.
    Returns (path, derived profile, candidates)."""
    candidates = []
    for path in sorted((Path(common) / "herder/runs").glob("*/mlx5-profile.json")):
        try:
            schema = json.loads(path.read_text()).get("schema")
        except (OSError, ValueError, AttributeError):
            continue
        if schema == KNOT_SCHEMA:
            candidates.append(path)
    require(candidates, f"missing prerequisite: no Knot mlx5 host profile (schema {KNOT_SCHEMA}) in "
            f"{common}/herder/runs/*/mlx5-profile.json; provision one with Knot's harness or pass --profile")
    derived = {path: derive(path, main) for path in candidates}
    shapes = {json.dumps({k: v for k, v in p.items() if k != "source_profile"}, sort_keys=True)
              for p in derived.values()}
    require(len(shapes) == 1, "ambiguous Knot mlx5 host profiles, they name different hardware or assets: "
            + ", ".join(map(str, candidates)) + "; pass --profile")
    return candidates[-1], derived[candidates[-1]], [str(p) for p in candidates]


def policy(profile, variants, workers, flamegraphs=False):
    """Admission of the derived profile and of a selection. Returns the cases."""
    require(isinstance(profile, dict) and profile.get("schema") == SCHEMA, "unknown profile schema")
    require(profile.get("pf") == PF, "exact dedicated mlx5 PF identity required")
    require(tuple(profile.get("variants", [])) == tfs_live.VARIANTS, "profile must list every TF Serving variant")
    require(profile.get("workers") == [1, 2], "requested worker policy must remain [1, 2]")
    require(profile.get("workers_by_backend") == tfs_live.WORKERS_BY_BACKEND,
            "workers_by_backend must be F-Stack and Demikernel one owner, the others one and two")
    for key, expected in POLICY_FLAGS:
        require(profile.get(key) is expected, "invalid admission policy: " + key)
    source = profile.get("source_profile")
    require(isinstance(source, dict) and set(source) == {"path", "sha256"} and len(str(source["sha256"])) == 64,
            "the source Knot profile and its hash must be recorded")
    for key in ("repository_host_root", "seed_asset_manifest", "hardware_lock", "artifacts"):
        require(profile.get(key), "missing profile field " + key)
    try:
        return tfs_live.plan_cases(variants, workers, flamegraphs)
    except ValueError as error:
        raise Failure(str(error))


def matrix_plan(profile, variants, workers, flamegraphs, timeout):
    cases = policy(profile, variants, workers, flamegraphs)
    matrix = sum(vm_case_worst(c) for c in cases)
    require(timeout >= matrix + 60, f"--timeout {timeout} is below the worst-case matrix of {matrix} s")
    return dict(variants=list(variants), workers=list(workers), flamegraphs=flamegraphs,
                cases=[dict(c, guest_seconds=guest_seconds(c), case_seconds=case_seconds(c),
                            worst_seconds=vm_case_worst(c)) for c in cases],
                loads=tfs_live.LOADS, flamegraph=tfs_live.FLAME if flamegraphs else None,
                cpus={c["name"]: tfs_live.cpu_budget(c["variant"], c["owners"]) for c in cases},
                seconds=dict(times=TIMES, guest=GUEST, matrix_worst=matrix, run_timeout=timeout))


def describe_plan(plan):
    lines = [f"TensorFlow Serving mlx5 runtime matrix: {len(plan['cases'])} VM cases"]
    for case in plan["cases"]:
        what = ("two owners must be refused" if case["kind"] == "refuse" else
                "serve, validate, loads one and ten" + (", flamegraph" if case["flamegraph"] else ""))
        cpus = plan["cpus"][case["name"]]
        lines.append(f"  {case['name']}: {what}; server CPUs {tfs_live.cpu_list(cpus['server'])}, clients "
                     f"{tfs_live.cpu_list(cpus['client'])}; guest <= {case['guest_seconds']} s, "
                     f"worst {case['worst_seconds']} s")
    lines.append("loads: " + ", ".join(f"{name} {load}" for name, load in plan["loads"].items()))
    if plan["flamegraph"]:
        f = plan["flamegraph"]
        lines.append(f"flamegraph: perf record -e {f['event']} -F {f['frequency']} --call-graph {f['call_graph']} "
                     f"for {f['seconds']} s from {f['delay']} s into a {f['load_seconds']} s load")
    s = plan["seconds"]
    lines.append(f"worst case: matrix {s['matrix_worst']} s of the run's {s['run_timeout']} s")
    return "\n".join(lines)


def state_directory(main, ignored):
    """Where the profile and artifacts live: Git-ignored, in the main checkout."""
    directory = Path(main) / STATE
    code = ignored(directory)
    require(code in (0, 1), "cannot establish the artifact ignore policy")
    require(code == 0, f"{directory} is not Git-ignored in the main checkout")
    return directory


def git_ignored(main):
    return lambda path: subprocess.run(["git", "check-ignore", "--quiet", str(path)], cwd=main, timeout=10).returncode


def keep_profile(directory, profile):
    path = directory / "mlx5-profile.json"
    try:
        if json.loads(path.read_text()) == profile:
            return path, False
    except (OSError, ValueError):
        pass
    directory.mkdir(parents=True, exist_ok=True)
    save(path, profile)
    return path, True


def host_value(path):
    try:
        return Path(path).read_text().strip()
    except (OSError, ValueError):
        return None


def prerequisites(profile, run=subprocess.run):
    """Read-only admission before the privileged run: every missing
    prerequisite by name. Root-only paths are left to the privileged run,
    which checks all of it again (mlx5_vm.Lease, mlx5_vm.admit_assets)."""
    missing = []
    try:
        sudo = run(["sudo", "-n", "true"], capture_output=True, text=True, timeout=10)
        refused = sudo.stderr.strip() if sudo.returncode != 0 else None
    except (OSError, subprocess.SubprocessError) as error:
        refused = str(error)
    if refused is not None:
        missing.append(f"passwordless sudo ('sudo -n true' failed: {refused})")
    recipe = Path(profile["repository_host_root"]) / ".cache/spdk-sriov-20261028/harness/recipe"
    for name in MODULE_HASHES:
        if not os.path.lexists(recipe / name):
            missing.append(f"guest module asset {recipe / name}")
    lock = Path(profile["hardware_lock"])
    try:
        with lock.open("r") as handle:
            fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
            fcntl.flock(handle, fcntl.LOCK_UN)
    except BlockingIOError:
        missing.append(f"the hardware lock {lock}, held by another mlx5 run")
    except PermissionError:
        pass
    except OSError as error:
        missing.append(f"hardware lock file {lock} ({error})")
    try:
        kvm = stat.S_ISCHR(os.stat("/dev/kvm").st_mode)
    except OSError:
        kvm = False
    if not kvm:
        missing.append("KVM (/dev/kvm)")
    pf = Path("/sys/bus/pci/devices") / PF["bdf"]
    totalvfs, numvfs = host_value(pf / "sriov_totalvfs"), host_value(pf / "sriov_numvfs")
    if totalvfs is None or numvfs is None:
        missing.append(f"the dedicated mlx5 PF {PF['bdf']}")
    else:
        if totalvfs != str(PF["fresh_vfs"]):
            missing.append(f"a PF exposing exactly {PF['fresh_vfs']} VFs")
        if numvfs != "0":
            missing.append("a PF without VFs (VFs already exist; refusing takeover)")
    pool = Path("/sys/kernel/mm/hugepages/hugepages-1048576kB")
    free, reserved = host_value(pool / "free_hugepages"), host_value(pool / "resv_hugepages")
    free = int(free) - int(reserved) if free and reserved and free.isdigit() and reserved.isdigit() else 0
    if free < 32:
        missing.append(f"32 free host 1 GiB hugepages ({free} free)")
    if not os.path.ismount("/dev/hugepages1G"):
        missing.append("a host 1 GiB hugetlbfs at /dev/hugepages1G")
    return missing


# ---------------------------------------------------------------------------
# Builds
# ---------------------------------------------------------------------------

def flake_ref(root=ROOT):
    """The flake of this checkout: its Git tree, or, while it has uncommitted
    or untracked files, the directory as it is (path:), so that the builds
    are those of the files the matrix runs."""
    dirty = subprocess.run(["git", "status", "--porcelain", "--untracked-files=all"], cwd=root, text=True,
                           capture_output=True, timeout=60).stdout.strip()
    return f"path:{root}" if dirty else str(root)


IDENTITY = """p: {
  drvPath = p.drvPath;
  output = toString p;
  backend = p.backend or null;
  backendLibs = if p ? ownerCore then toString (p.ownerCore.mux.backendLibs or "") else "";
  custom_dpdk = if p ? ownerCore then toString (p.ownerCore.mux.custom_dpdk or "") else "";
}"""


def run(command, deadline, limit):
    remaining = min(limit, deadline - time.monotonic())
    require(remaining > 0, "build deadline exceeded")
    try:
        return subprocess.check_output(command, cwd=ROOT, text=True, timeout=remaining)
    except subprocess.CalledProcessError as error:
        raise Failure(f"{' '.join(command[:4])} ... failed with exit status {error.returncode} (see the log above)")


def nix_build(flake, attribute, deadline, build_timeout):
    result = json.loads(run(NIX + ["build", "--no-link", "--print-build-logs", "--json",
                                   f"{flake}#{ATTRIBUTE}.{attribute}"], deadline, build_timeout))
    require(len(result) == 1, "unexpected nix build result")
    output = result[0]["outputs"]["out"]
    return result[0]["drvPath"], output["path"] if isinstance(output, dict) else output


def build_common(flake, deadline, build_timeout):
    """The model, the client, the guest tools and the validation requests."""
    paths = {}
    for key, attribute in (("model", "model"), ("client", "client"), ("tools", "tests.vmTools"),
                           ("validation", "tests.live-validation")):
        _, paths[key] = nix_build(flake, attribute, deadline, build_timeout)
    return paths


def build_variant(flake, variant, common, deadline, build_timeout):
    """One variant's build record, which the VM case and the guest use."""
    identity = json.loads(run(NIX + ["eval", "--json", f"{flake}#{ATTRIBUTE}.{variant}", "--apply", IDENTITY],
                              deadline, 300))
    require(variant == tfs_live.STOCK or identity["backend"] == variant, f"evaluated backend {identity['backend']}")
    drv, output = nix_build(flake, variant, deadline, build_timeout)
    require(drv == identity["drvPath"] and output == identity["output"],
            "build/evaluation derivation mismatch (source changed during build?)")
    executable = Path(output) / "bin/tensorflow_model_server"
    require(executable.is_file() and os.access(executable, os.X_OK), f"missing executable {executable}")
    native = variant not in (tfs_live.STOCK, "linux")
    return dict(variant=variant, backend=identity["backend"], attribute=f"{ATTRIBUTE}.{variant}", drvPath=drv,
                output=output, executable=str(executable), executable_sha256=sha(executable),
                backendLibs=identity["backendLibs"] or None, custom_dpdk=identity["custom_dpdk"] or None,
                model=common["model"], client=common["client"],
                protoset=common["client"] + "/share/tensorflow-serving/predict.protoset",
                validation=common["validation"] + "/validation.json", native=native)


def roots(build, tools):
    """The closure the guest imports for a variant."""
    paths = [build["output"], tools, build["model"], build["client"], str(Path(build["validation"]).parent)]
    if build["native"]:
        paths += [p for p in (build["backendLibs"], build["custom_dpdk"]) if p]
    return list(dict.fromkeys(paths))


# ---------------------------------------------------------------------------
# VM cases (privileged)
# ---------------------------------------------------------------------------

class TfsCase(mlx5_vm.Case):
    """Knot's VM case (VF lease, boot, closure import, collection and
    restoration) with TF Serving's staged files and guest workload."""

    def __init__(self, manifest, directory, assets):
        super().__init__(manifest, directory, assets)
        self.namespace = "tfs-vm-" + manifest["uuid"].replace("-", "")[:16]

    def stage(self):
        # mlx5_vm.Case.stage, with TF Serving's files and guest directory
        self.result["stage"] = "stage-current-code"
        guest = "/run/tfs-" + self.m["uuid"]
        self.m["guest_directory"] = guest
        self.m["host_vfs"] = [vf["bdf"] for vf in self.lease.vfs]
        data = {name: path.read_bytes() for name, path in STAGED.items()}
        for name, item in self.assets["modules"].items():
            mlx5_vm.descriptor(item)
            data[name] = Path(item["path"]).read_bytes()
        self.m["staged"] = {name: hashlib.sha256(content).hexdigest() for name, content in data.items()}
        data["manifest.json"] = (json.dumps(self.m) + "\n").encode()
        bundle = self.out / "guest-inputs.tar"
        with tarfile.open(bundle, "w") as archive:
            for name, content in data.items():
                item = tarfile.TarInfo(name)
                item.size, item.mode = len(content), 0o600
                archive.addfile(item, io.BytesIO(content))
        body = (f"data=sys.stdin.buffer.read({bundle.stat().st_size + 1}); require(len(data)=={bundle.stat().st_size})\n"
                f"require(hashlib.sha256(data).hexdigest()=={sha(bundle)!r},'stage archive hash mismatch')\n"
                f"root=Path({guest!r}); require(not root.exists()); root.mkdir(mode=0o700)\n"
                "with tarfile.open(fileobj=io.BytesIO(data)) as archive:\n"
                " seen=set()\n"
                " for item in archive:\n"
                "  p=Path(item.name); require(item.isfile() and not p.is_absolute() and '..' not in p.parts and item.name not in seen)\n"
                "  seen.add(item.name); dest=root/p; dest.parent.mkdir(parents=True,exist_ok=True); dest.write_bytes(archive.extractfile(item).read()); dest.chmod(0o600)\n")
        with bundle.open("rb") as source:
            self.remote(body, "stage", TIMES["stage"], stdin=source)
        save(self.out / "case-manifest.json", self.m)

    def execute(self):
        self.boot()
        self.stage()
        started = time.monotonic()
        self.closure()
        self.result["closure_seconds"] = round(time.monotonic() - started, 1)
        self.result["stage"] = "real-vf-tensorflow-serving"
        directory = self.m["guest_directory"]
        started = time.monotonic()
        code, _ = self.remote(f"os.execv({self.m['test_python']!r},[{self.m['test_python']!r},'-B',"
                              f"{directory + '/runtime_guest.py'!r},'--manifest',{directory + '/manifest.json'!r}])\n",
                              "tfs-guest", self.m["guest_seconds"] + TIMES["guest_grace"], check=False)
        self.result["guest_run_seconds"] = round(time.monotonic() - started, 1)
        self.collect()
        require(code == 0 and self.result["guest"]["passed"], "TF Serving guest case failed")
        self.result["passed"] = True


def not_leased(record, stage, error):
    record.update(passed=False, stage=stage, error=error, cleanup=dict(passed=True, nothing_leased=True))


def run_cases(cases, execute, records):
    """Runs every VM case: an ordinary failure moves on to the next one. If
    restoration is unconfirmed or the run was cancelled, no further hardware
    is leased and the remaining cases fail as not run."""
    for index, case in enumerate(cases):
        record = dict(name=case["name"], case=case, passed=False, stage="admission",
                      cleanup=dict(passed=False, unconfirmed=True))
        records.append(record)
        try:
            execute(case, record)
        except BaseException as error:
            record.update(passed=False, case_error=str(error), traceback=traceback.format_exc(),
                          cleanup=dict(passed=False, unconfirmed=True, errors=[str(error)]))
        stop = None
        if not record.get("cleanup", {}).get("passed"):
            stop = f"restoration after {case['name']} is unconfirmed"
        elif record.get("cancellation"):
            stop = f"the run was cancelled during {case['name']}"
        if stop:
            for later in cases[index + 1:]:
                skipped = dict(name=later["name"], case=later)
                not_leased(skipped, "not-run", f"not run: {stop}; no further hardware lease")
                records.append(skipped)
            break
    return records


def execute_manifest(path):
    require(os.geteuid() == 0, "internal execution requires sudo")
    require(hasattr(os, "pidfd_open") and hasattr(signal, "pidfd_send_signal"), "pidfd-capable host Python required")
    manifest = json.loads(path.read_text())
    out = path.parent
    artifact_root = Path(manifest["artifact_root"]).resolve()
    require(path.resolve() == path and out.is_relative_to(artifact_root), "manifest outside approved artifact root")
    require(time.time() < manifest["expires"], "host manifest expired")
    for name, digest in manifest["source"].items():
        require(sha(ROOT / name) == digest, "current test source changed: " + name)
    profile = manifest["profile"]
    require(artifact_root == Path(profile["artifacts"]).resolve(), "manifest must use the profile's artifact directory")
    cases = policy(profile, manifest["variants"], manifest["workers"], manifest["flamegraphs"])
    require([c["name"] for c in cases] == [c["name"] for c in manifest["plan"]["cases"]], "case plan mismatch")
    commands = Commands(out, time.monotonic() + manifest["timeout"])
    lock = None
    result = dict(passed=False, cases=[], cleanup=dict(passed=False), artifact_path=str(out),
                  build_failures=manifest["build_failures"])

    def interrupted(*_):
        raise TimeoutError("host matrix signal/deadline")

    handlers = {sig: signal.getsignal(sig) for sig in CANCELLATION_SIGNALS}
    try:
        for sig in handlers:
            signal.signal(sig, interrupted)
        signal.setitimer(signal.ITIMER_REAL, manifest["timeout"])
        lockpath = Path(profile["hardware_lock"])
        require(lockpath.is_file() and not lockpath.is_symlink(), f"missing prerequisite: hardware lock {lockpath}")
        lock = lockpath.open("r+")
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise Failure(f"missing prerequisite: the hardware lock {lockpath} is held by another mlx5 run")
        assets = mlx5_vm.admit_assets(profile, commands)
        save(out / "asset-descriptors.json", assets)

        def execute(case, record):
            variant = case["variant"]
            if variant in manifest["build_failures"]:
                return not_leased(record, "build", "build failed: " + manifest["build_failures"][variant])
            worst = vm_case_worst(case)
            remaining = commands.deadline - time.monotonic()
            if remaining <= worst:
                return not_leased(record, "not-run", f"not run: {remaining:.0f} s left in the matrix, "
                                  f"the case needs up to {worst} s")
            directory = out / case["name"]
            directory.mkdir()
            build = manifest["builds"][variant]
            native = 1 if variant == tfs_live.STOCK else 1 if variant in tfs_live.SINGLE_OWNER else case["owners"]
            current = dict(backend="linux" if variant == tfs_live.STOCK else variant, workers=native,
                           case=case, uuid=str(uuid.uuid4()), expires=time.time() + case_seconds(case),
                           case_seconds=case_seconds(case), guest_seconds=guest_seconds(case),
                           boot_seconds=TIMES["boot"], build=build, tools=manifest["tools"],
                           test_python=manifest["tools"] + "/bin/tfs-test-python", roots=manifest["roots"][variant])
            runner = TfsCase(current, directory, assets)
            record.update(runner.result)
            runner.result = record
            print(f"Running real mlx5 TF Serving {case['name']}: {directory}", flush=True)
            started = time.monotonic()
            try:
                runner.execute()
            except BaseException as error:
                runner.result.update(passed=False, error=str(error), traceback=traceback.format_exc())
                if runner.vm and runner.vm.poll() is None and current.get("guest_directory"):
                    try:
                        runner.cmd.deadline = time.monotonic() + 30
                        runner.collect()
                    except Exception as collection:
                        runner.result["collection_error"] = str(collection)
            finally:
                finished = False
                try:
                    with defer_cancellation():
                        record.update(runner.finish())
                        finished = True
                except BaseException as error:
                    record["passed"] = False
                    if finished:
                        record["cancellation"] = str(error)
                    else:
                        record.update(finalization_error=str(error), finalization_traceback=traceback.format_exc(),
                                      cleanup=dict(passed=False, unconfirmed=True, errors=[str(error)]))
                record["seconds"] = round(time.monotonic() - started, 1)
                if not save_evidence(directory / "result.json", record):
                    cleanup = record.setdefault("cleanup", {})
                    cleanup.update(passed=False, unconfirmed=True)
                    cleanup.setdefault("errors", []).append("case finalization artifact could not be saved")
                print(f"{'PASS' if record.get('passed') else 'FAIL'} real mlx5 TF Serving {case['name']} in "
                      f"{record['seconds']} s; restoration "
                      f"{'confirmed' if record.get('cleanup', {}).get('passed') else 'UNCONFIRMED'}", flush=True)

        run_cases(cases, execute, result["cases"])
        result["passed"] = (len(result["cases"]) == len(cases) and all(c.get("passed") for c in result["cases"])
                            and not manifest["build_failures"])
    except BaseException as error:
        result.update(passed=False, error=str(error), traceback=traceback.format_exc())
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
        errors = []
        try:
            with defer_cancellation():
                try:
                    commands.cleanup()
                except Exception as error:
                    errors.append(str(error))
                if lock is not None:
                    try:
                        fcntl.flock(lock, fcntl.LOCK_UN)
                        lock.close()
                    except Exception as error:
                        errors.append(str(error))
        except TimeoutError as error:
            result.update(passed=False, cancellation=str(error))
        finally:
            for sig, handler in handlers.items():
                signal.signal(sig, handler)
        result["cleanup"] = dict(passed=not errors and all(c.get("cleanup", {}).get("passed", False)
                                                          for c in result["cases"]),
                                 errors=errors, hardware_lock_released=lock is None or lock.closed)
        result["passed"] &= result["cleanup"]["passed"]
        save_evidence(out / "matrix.json", result)
    print(f"{'PASS' if result['passed'] else 'FAIL'} TF Serving mlx5 runtime matrix; artifacts: {out}", flush=True)
    return 0 if result["passed"] else 1


# ---------------------------------------------------------------------------
# Results (unprivileged)
# ---------------------------------------------------------------------------

def check_out(path):
    """--out must be absent or an empty directory."""
    path = Path(path)
    if path.exists():
        require(path.is_dir() and not path.is_symlink(), f"--out {path} is not a directory")
        require(not any(path.iterdir()), f"--out {path} is not empty")
    return path


def write_results(out, plan, records, run):
    """--out from the run's records (matrix.json's cases, in plan order) and
    the guests' results under <run>/<case>/guest/case. A case without a
    guest result gets a case.json naming the failure. Returns the summary."""
    out = Path(out)
    (out / "cases").mkdir(parents=True, exist_ok=True)
    found = {r.get("name"): r for r in records}
    rows = []
    for case in plan["cases"]:
        name = case["name"]
        record = found.get(name) or dict(passed=False, error="no record: the matrix did not run this case")
        target = out / "cases" / name
        target.mkdir()
        source = Path(run) / name / "guest/case"
        guest = {}
        if (source / "case.json").is_file():
            for item in sorted(source.rglob("*")):
                relative = item.relative_to(source)
                if not item.is_file() or relative.parts[0] == "flamegraph" or relative == Path("case.json"):
                    continue
                (target / relative).parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(item, target / relative)
            guest = json.loads((source / "case.json").read_text())
            if (source / "flamegraph").is_dir():
                (out / "flamegraphs").mkdir(exist_ok=True)
                for item in sorted((source / "flamegraph").iterdir()):
                    shutil.copyfile(item, out / "flamegraphs" / item.name)
        passed = bool(record.get("passed") and guest.get("passed"))
        errors = [e for e in (record.get("error"), record.get("case_error"), record.get("finalization_error")) if e]
        if not record.get("cleanup", {}).get("passed", False):
            errors.append(f"restoration: {record.get('cleanup')}")
        document = dict(guest, name=name, variant=case["variant"], owners=case["owners"], kind=case["kind"],
                        passed=passed, vm=dict(passed=bool(record.get("passed")), stage=record.get("stage"),
                                               errors=errors, seconds=record.get("seconds"),
                                               closure_seconds=record.get("closure_seconds"),
                                               guest_run_seconds=record.get("guest_run_seconds"),
                                               host_vfs=record.get("host_vfs"), artifacts=str(Path(run) / name)))
        if case["kind"] == "refuse":
            document.setdefault("refused", False)
            document.setdefault("served", None)
            document.setdefault("exit_status", None)
        save(target / "case.json", document)
        rows.append(dict(name=name, passed=passed))
    summary = dict(passed=bool(rows) and all(r["passed"] for r in rows), cases=rows)
    save(out / "summary.json", summary)
    return summary


# ---------------------------------------------------------------------------
# Admission (unprivileged)
# ---------------------------------------------------------------------------

def source_hashes():
    return {str(path.relative_to(ROOT)): sha(path) for path in SOURCES}


def parse_workers(text):
    try:
        return [int(x) for x in text.split(",")]
    except ValueError:
        raise Failure("--workers must be 1, 2 or 1,2")


def variant_name(value):
    if value in tfs_live.VARIANTS:
        return value
    raise argparse.ArgumentTypeError(f"'{value}' is not a TF Serving variant ({', '.join(tfs_live.VARIANTS)})")


def positive(value):
    parsed = int(value)
    if parsed <= 0:
        raise argparse.ArgumentTypeError("must be positive")
    return parsed


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    selection = parser.add_mutually_exclusive_group()
    selection.add_argument("--all", action="store_true", help="every variant")
    selection.add_argument("--backend", type=variant_name, action="append", metavar="VARIANT",
                           help="one of " + ", ".join(tfs_live.VARIANTS) + "; repeatable")
    parser.add_argument("--workers", default="1,2", help="owner counts (1, 2 or 1,2)")
    parser.add_argument("--flamegraphs", action="store_true", help="record each variant's one-owner flamegraph")
    parser.add_argument("--out", type=Path, help="results directory, absent or empty")
    parser.add_argument("--plan", action="store_true", help="print the plan, then exit (no build, privilege or hardware)")
    parser.add_argument("--profile", type=Path, help="Knot's mlx5 host profile (default: discovered by schema)")
    parser.add_argument("--timeout", type=positive, help="seconds for builds and the matrix (default: its worst case "
                        f"and {BUILD_SECONDS} s of builds)")
    parser.add_argument("--build-timeout", type=positive, default=3000, help="seconds per nix build")
    parser.add_argument("--execute-manifest", type=Path, help=argparse.SUPPRESS)
    args = parser.parse_args()
    if args.execute_manifest:
        return execute_manifest(args.execute_manifest.resolve())
    require(args.all or args.backend, "--all or --backend is required")
    require(args.out, "--out is required")
    variants = list(tfs_live.VARIANTS) if args.all else list(dict.fromkeys(args.backend))
    workers = parse_workers(args.workers)
    out = check_out(args.out.resolve())
    common = git_common_dir()
    main_root = common.parent
    if args.profile:
        source, candidates = args.profile.resolve(), [str(args.profile.resolve())]
        profile = derive(source, main_root)
    else:
        source, profile, candidates = discover(common, main_root)
    worst = sum(vm_case_worst(c) for c in policy(profile, variants, workers, args.flamegraphs))
    timeout = args.timeout or worst + BUILD_SECONDS + 300
    plan = matrix_plan(profile, variants, workers, args.flamegraphs, timeout)
    print(describe_plan(plan), flush=True)
    if args.plan:
        print(json.dumps(dict(source_profile=str(source), plan=plan)), flush=True)
        return 0
    started = time.monotonic()
    deadline = started + timeout
    out.mkdir(parents=True, exist_ok=True)
    directory = state_directory(main_root, git_ignored(main_root))
    profile_path, written = keep_profile(directory, profile)
    print(f"TF Serving mlx5 profile: {profile_path} ({'written' if written else 'unchanged'}), "
          f"derived from {source}", flush=True)
    parent = Path(profile["artifacts"]).resolve()
    ignored = git_ignored(main_root)(parent)
    require(ignored in (0, 1), "cannot establish artifact ignore policy")
    mlx5_vm.artifact_scope(parent, profile, common, ignored == 0)
    parent.mkdir(parents=True, exist_ok=True)
    run_dir = parent / (time.strftime("%Y%m%dT%H%M%SZ", time.gmtime()) + "-" + uuid.uuid4().hex[:12])
    run_dir.mkdir()
    flake = flake_ref()
    save(run_dir / "request.json", dict(profile=str(profile_path), source_profile=profile["source_profile"],
                                        candidates=candidates, variants=variants, workers=workers,
                                        flamegraphs=args.flamegraphs, out=str(out), plan=plan, worktree=str(ROOT),
                                        flake=flake))
    print(f"TF Serving mlx5 artifacts: {run_dir}", flush=True)
    status, records = 1, []
    try:
        missing = prerequisites(profile)
        require(not missing, "missing prerequisite: " + "; ".join(missing))
        build_deadline = deadline - plan["seconds"]["matrix_worst"] - 60
        print(f"Building the model, client, guest tools and validation requests ({flake})", flush=True)
        shared = build_common(flake, build_deadline, args.build_timeout)
        builds, failures = {}, {}
        for variant in variants:
            print(f"Building TF Serving {variant}", flush=True)
            try:
                builds[variant] = build_variant(flake, variant, shared, build_deadline, args.build_timeout)
            except (Failure, OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError) as error:
                failures[variant] = str(error)
                print(f"FAIL build {variant}: {error}", file=sys.stderr, flush=True)
        remaining = deadline - time.monotonic()
        require(remaining > plan["seconds"]["matrix_worst"], "no time left for the matrix after the builds")
        manifest = dict(profile=profile, artifact_root=str(parent), variants=variants, workers=workers,
                        flamegraphs=args.flamegraphs, plan=plan, builds=builds, build_failures=failures,
                        tools=shared["tools"], timeout=max(1, int(remaining)),
                        expires=time.time() + max(1, remaining), source=source_hashes(),
                        roots={v: roots(b, shared["tools"]) for v, b in builds.items()})
        path = run_dir / "run-manifest.json"
        save(path, manifest)
        status = mlx5_vm.wait_host(["sudo", "-n", "python3", "-B", str(HERE / "runtime_matrix.py"),
                                    "--execute-manifest", str(path)], manifest["timeout"] + 180)
        try:
            records = json.loads((run_dir / "matrix.json").read_text())["cases"]
        except (OSError, ValueError, KeyError) as error:
            print(f"FAIL matrix: no matrix.json ({error})", file=sys.stderr, flush=True)
    except BaseException as error:
        save(run_dir / "admission-failure.json", dict(passed=False, error=str(error), traceback=traceback.format_exc()))
        print(f"FAIL admission: {error}; artifacts: {run_dir}", file=sys.stderr, flush=True)
        records = [dict(name=c["name"], passed=False, error=f"admission failed: {error}",
                        cleanup=dict(passed=True, nothing_leased=True)) for c in plan["cases"]]
    summary = write_results(out, plan, records, run_dir)
    for row in summary["cases"]:
        print(f"{'PASS' if row['passed'] else 'FAIL'} {row['name']}", flush=True)
    passed = summary["passed"] and status == 0
    print(f"{'PASS' if passed else 'FAIL'} TF Serving mlx5 runtime matrix: {out} (raw artifacts {run_dir}), "
          f"{time.monotonic() - started:.0f} s", flush=True)
    return 0 if passed else 1


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (Failure, ValueError, OSError, subprocess.SubprocessError) as error:
        print(f"FAIL TF Serving mlx5 admission: {error}", file=sys.stderr)
        raise SystemExit(1)
