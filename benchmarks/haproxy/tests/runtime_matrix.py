#!/usr/bin/env python3
"""Live HAProxy runtime matrix on real mlx5 SR-IOV VFs, for the ten backends.

    runtime_matrix.py (--all | --backend B [--backend B ...]) [--workers 1,2]
                      [--profile KNOT_PROFILE] [--plan] [--timeout S] [--build-timeout S]

Each backend runs at each supported owner count (F-Stack and Demikernel one,
the others one and two) in its own fresh VM. Every VM leases the two VFs of
Knot's mlx5 provisioning. HAProxy runs on the first VF with the selected
variant. An independent upstream and the clients run in the second VF's
namespace (runtime_guest.py, runtime_peer.py), so every proxied connection is
a real outbound TCP connection through the selected stack and the VF.
F-Stack and Demikernel must also refuse a second owner explicitly. On
Caladan, the stack-executor's live worker-TLS probe
(frameworks.stack-executor.caladan.tests.worker-tls) runs before HAProxy, and
the signal masks of Caladan's kernel threads are read during HAProxy's run.
A failed case does not stop the matrix. Uncertain cleanup stops it at once,
and no later VM is leased. The summary is printed, and the exit status is
non-zero if any case failed.

Profile: without --profile, Knot's validated host profile is discovered by
schema under <git-common-dir>/herder/runs/*/mlx5-profile.json. HAProxy's own
profile is derived from it (same PF, seed assets, hardware lock and
repository root; the ten HAProxy backends). That profile and all artifacts
are kept in the Git-ignored <main checkout>/.cache/haproxy-mlx5/. The run
needs passwordless sudo: the hardware part runs as 'sudo -n'. Before it, a
read-only preflight names every missing prerequisite; it looks at root-only
VM assets through 'sudo -n' and changes nothing.

--plan only prints the matrix plan and its time bounds. It needs no build,
no privilege and no hardware.

Diagnostics (runtime_guest.py), which never change a result: per-session
HAProxy log lines, a watch of the TAS slow path, and bounded captures of a
stuck HAProxy or TAS daemon with the debugger staged in the tool closure
(tests.vmTools); the guest budget holds their time.

Reused unchanged from benchmarks/knot/tests: mlx5_common (bounded commands,
process ownership, evidence), mlx5_vm (asset admission, VF lease and
restoration, VM boot, closure import, collection, artifact scope, the sudo
wrapper), mlx5_backends (native configuration, CPU roles) and mlx5_guest
(guest provisioning and restoration). Copied and generalized here: the
profile schema and policy, the matrix loop, the staged files, the build and
tool attributes, and the guest workload and clients.
"""
import argparse
import fcntl
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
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

from build_matrix import BACKENDS, ROOT, backend_name, build, nix_build, positive  # noqa: E402  (HAProxy's)
import runtime_peer  # noqa: E402


def _knot_harness():
    """Imports Knot's harness from benchmarks/knot/tests, unchanged.

    mlx5_vm imports Knot's own build_matrix by name. That name is bound to
    Knot's module while mlx5_vm loads, then restored to HAProxy's."""
    if str(KNOT) not in sys.path:
        sys.path.append(str(KNOT))
    ours = sys.modules.get("build_matrix")
    spec = importlib.util.spec_from_file_location("build_matrix", KNOT / "build_matrix.py")
    knot_build = importlib.util.module_from_spec(spec)
    sys.modules["build_matrix"] = knot_build
    try:
        spec.loader.exec_module(knot_build)
        import mlx5_vm
    finally:
        sys.modules["build_matrix"] = ours
    return mlx5_vm


mlx5_vm = _knot_harness()
from mlx5_backends import MODULE_HASHES  # noqa: E402
from mlx5_common import (CANCELLATION_SIGNALS, Commands, Failure, defer_cancellation,  # noqa: E402
                         require, save, save_evidence, sha)

PF = mlx5_vm.PF
SCHEMA = "stackbench-haproxy-mlx5-v1"
KNOT_SCHEMA = "stackbench-knot-mlx5-v1"
# F-Stack and Demikernel run exactly one owner (default.nix fstackOwnerRule)
SINGLE_OWNER = ("fstack", "demikernel")
WORKERS_BY_BACKEND = {backend: [1] if backend in SINGLE_OWNER else [1, 2] for backend in BACKENDS}
UNSUPPORTED_OWNER_CHECKS = [dict(backend=backend, workers=2) for backend in SINGLE_OWNER]
# runs its guest's explicit rejection of a second owner (runtime_guest.SINGLE_OWNER)
REJECTING = tuple(check["backend"] for check in UNSUPPORTED_OWNER_CHECKS)
# whose native daemon the guest watches and captures (runtime_guest.WATCHED)
WATCHED = ("tas",)
# whose owners run on native TLS blocks of their own: the guest runs the live
# worker-TLS probe and reads the kernel threads' signal masks
# (runtime_guest.NATIVE_TLS)
NATIVE_TLS = ("caladan",)
# the stack-executor's live worker-TLS probe, bin/worker-tls-probe
WORKER_TLS = ".#frameworks.stack-executor.caladan.tests.worker-tls"
POLICY_FLAGS = (("require_real_hardware", True), ("allow_skipped_backends", False),
                ("allow_host_management_changes", False), ("allow_external_harness_execution", False))
STATE = Path(".cache/haproxy-mlx5")  # in the main checkout, Git-ignored
TOOLS = ".#benchmarks.haproxy.tests.vmTools"
# Files run on the VM, staged into one guest directory.
STAGED = {name: HERE / name for name in ("runtime_guest.py", "runtime_peer.py", "baseline.py")}
STAGED.update({name: KNOT / name for name in ("mlx5_guest.py", "mlx5_backends.py", "mlx5_common.py")})
SOURCES = [*STAGED.values(), HERE / "runtime_matrix.py", HERE / "build_matrix.py",
           KNOT / "mlx5_vm.py", KNOT / "build_matrix.py"]

# Time bounds, in seconds. A VM case leases the VFs (mlx5_vm.Lease waits up to
# 30 s for their registration) before the boot. Its commands end <reserve>
# before its deadline (mlx5_vm.Case), then restoration has its own <finish>
# envelope.
TIMES = dict(lease=30, boot=120, stage=100, guest_grace=20, collect=30, reserve=60, finish=120)
CHECK_SECONDS = 8 * 3600         # the runtime-matrix check's timeout
WRAPPER_GRACE = 180              # mlx5_vm.wait_host beyond the run timeout
MARGIN_SECONDS = 1800            # left of the check's timeout by the worst-case run
# admission, builds and the whole matrix
DEFAULT_TIMEOUT = CHECK_SECONDS - MARGIN_SECONDS - WRAPPER_GRACE
MIN_BUILD_SECONDS = 600
SLACK_SECONDS = 120


def guest_seconds(backend):
    """The guest's budget (runtime_peer.guest_budget): a single-owner
    backend also refuses a second owner, a watched daemon may be captured,
    and Caladan runs the worker-TLS probe and the kernel threads' signal
    check."""
    return runtime_peer.guest_budget(reject=backend in REJECTING, daemon=backend in WATCHED,
                                     native_tls=backend in NATIVE_TLS)["total"]


def case_seconds(backend):
    return (TIMES["lease"] + TIMES["boot"] + TIMES["stage"] + guest_seconds(backend) + TIMES["guest_grace"]
            + TIMES["collect"] + TIMES["reserve"])


def vm_case_worst(backend):
    return case_seconds(backend) + TIMES["finish"]


# ---------------------------------------------------------------------------
# Profile
# ---------------------------------------------------------------------------

def git_common_dir(root=ROOT):
    text = subprocess.check_output(["git", "rev-parse", "--path-format=absolute", "--git-common-dir"],
                                   cwd=root, text=True, timeout=10).strip()
    return Path(text).resolve()


def derive(source, main):
    """HAProxy's profile from Knot's validated profile at <source>."""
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
                hardware_lock=knot["hardware_lock"], backends=list(BACKENDS), workers=[1, 2],
                workers_by_backend={b: list(n) for b, n in WORKERS_BY_BACKEND.items()},
                unsupported_owner_checks=[dict(c) for c in UNSUPPORTED_OWNER_CHECKS],
                artifacts=str(Path(main) / STATE / "artifacts"),
                **{key: value for key, value in POLICY_FLAGS})


def discover(common, main):
    """Knot's host profile under <common>/herder/runs, found by schema.
    Returns (path, derived HAProxy profile, candidates)."""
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
    # Equivalent candidates: the newest Herder run's
    return candidates[-1], derived[candidates[-1]], [str(p) for p in candidates]


def policy(profile, selected, workers):
    """Admission of HAProxy's profile and of a selection. Returns the VM cases."""
    require(isinstance(profile, dict) and profile.get("schema") == SCHEMA, "unknown profile schema")
    require(profile.get("pf") == PF, "exact dedicated mlx5 PF identity required")
    require(tuple(profile.get("backends", [])) == BACKENDS, "profile must require all ten HAProxy backends")
    require(profile.get("workers") == [1, 2] and all(type(n) is int for n in profile["workers"]),
            "requested worker policy must remain [1, 2]")
    for key, expected in POLICY_FLAGS:
        require(profile.get(key) is expected, "invalid admission policy: " + key)
    approved = profile.get("workers_by_backend")
    require(approved == WORKERS_BY_BACKEND and all(type(n) is int for counts in approved.values() for n in counts),
            "workers_by_backend must match the ten-backend policy (F-Stack and Demikernel one owner, the others "
            "one and two)")
    require(profile.get("unsupported_owner_checks") == UNSUPPORTED_OWNER_CHECKS,
            "unsupported_owner_checks must be exactly F-Stack and Demikernel with two owners")
    source = profile.get("source_profile")
    require(isinstance(source, dict) and set(source) == {"path", "sha256"} and len(str(source["sha256"])) == 64,
            "the source Knot profile and its hash must be recorded")
    for key in ("repository_host_root", "seed_asset_manifest", "hardware_lock", "artifacts"):
        require(profile.get(key), "missing profile field " + key)
    require(selected and len(set(selected)) == len(selected) and all(b in BACKENDS for b in selected),
            "unknown/empty/duplicate backend selection")
    require(workers and len(set(workers)) == len(workers) and all(type(n) is int and n in (1, 2) for n in workers),
            "workers must be 1, 2 or 1,2")
    for backend in selected:
        require(any(n in approved[backend] for n in workers),
                f"unsupported owner count selection: {backend} requested={workers} supported={approved[backend]}")
    return [(backend, count) for backend in selected for count in workers if count in approved[backend]]


def matrix_plan(profile, selected, workers, timeout):
    cases = policy(profile, selected, workers)
    matrix = sum(vm_case_worst(backend) for backend, _ in cases)
    builds = timeout - matrix - SLACK_SECONDS
    traffic = dict(cases={name: seconds for name, _, seconds in runtime_peer.CASES},
                   restart_case=runtime_peer.RESTART_CASE[2], client_grace=runtime_peer.CLIENT_GRACE,
                   case_overhead=runtime_peer.CASE_OVERHEAD, case_tail=runtime_peer.CASE_TAIL,
                   total=runtime_peer.TRAFFIC_SECONDS)
    diagnostics = dict(capture=runtime_peer.CAPTURE_SECONDS, debugger=runtime_peer.GDB_SECONDS,
                       stall=runtime_peer.STALL_SECONDS,
                       allowance={b: runtime_peer.capture_allowance(b in WATCHED) for b in selected},
                       budget={b: runtime_peer.guest_budget(daemon=b in WATCHED)["phases"]["diagnostics"]
                               for b in selected})
    seconds = dict(times=TIMES, guest=runtime_peer.guest_budget(reject=True, native_tls=True)["phases"],
                   diagnostics=diagnostics,
                   guest_total={b: guest_seconds(b) for b in selected}, traffic=traffic,
                   case_deadline={b: case_seconds(b) for b in selected},
                   vm_case_worst={b: vm_case_worst(b) for b in selected}, matrix_worst=matrix, build_budget=builds,
                   run_timeout=timeout, run_worst=timeout + WRAPPER_GRACE, check_timeout=CHECK_SECONDS,
                   margin=CHECK_SECONDS - timeout - WRAPPER_GRACE)
    require(builds >= MIN_BUILD_SECONDS, f"--timeout {timeout} leaves {builds} s for builds after the worst-case "
            f"matrix of {matrix} s ({len(cases)} VM cases); at least {MIN_BUILD_SECONDS} s needed")
    require(timeout + WRAPPER_GRACE <= CHECK_SECONDS, f"--timeout {timeout} exceeds the check's {CHECK_SECONDS} s")
    unsupported = [dict(backend=b, workers=n) for b in selected for n in workers if n not in WORKERS_BY_BACKEND[b]]
    p = runtime_peer
    worker_tls = dict(attribute=WORKER_TLS, kthreads=p.TLS_KTHREADS, borrowers=p.TLS_BORROWERS,
                      migrations=p.TLS_MIGRATIONS, wakers=p.TLS_WAKERS, deadline=p.TLS_DEADLINE,
                      daemon=p.TLS_DAEMON_SECONDS, bound=p.tls_probe_bound())
    return dict(backends=list(selected), requested_workers=list(workers),
                workers_by_backend={b: WORKERS_BY_BACKEND[b] for b in selected},
                vm_cases=[f"{b}-{n}" for b, n in cases], vm_case_count=len(cases),
                unsupported_requested=unsupported,
                # in the order of the VM cases
                unsupported_owner_checks=[dict(c) for b in selected for c in UNSUPPORTED_OWNER_CHECKS
                                          if c["backend"] == b],
                native_tls_checks=[dict(backend=b, workers=n) for b, n in cases if b in NATIVE_TLS],
                worker_tls=worker_tls,
                traffic_cases=[c["name"] for c in runtime_peer.plan()] + [runtime_peer.RESTART_CASE[0]],
                half_close=runtime_peer.half_close_plan(), seconds=seconds)


def describe_plan(plan):
    s = plan["seconds"]
    traffic = s["traffic"]
    deadlines = traffic["cases"].values()

    def per_backend(values):
        # the common value, and the backends with another one
        common = max(set(values.values()), key=list(values.values()).count)
        others = ", ".join(f"{b} {v} s" for b, v in values.items() if v != common)
        return f"{common} s" + (f" ({others})" if others else "")

    lines = [f"HAProxy mlx5 runtime matrix: {plan['vm_case_count']} VM cases ({', '.join(plan['vm_cases'])}), "
             f"{len(plan['traffic_cases'])} traffic cases each"]
    if plan["unsupported_owner_checks"]:
        lines.append("explicit rejection checks, before HAProxy's first launch: " + ", ".join(
            f"{c['backend']} with {c['workers']} owners" for c in plan["unsupported_owner_checks"]))
    lines.append(f"per VM case: VF lease <= {TIMES['lease']} s, boot <= {TIMES['boot']} s, staging and closure "
                 f"<= {TIMES['stage']} s, guest <= {per_backend(s['guest_total'])}, deadline "
                 f"{per_backend(s['case_deadline'])}, worst with restoration {per_backend(s['vm_case_worst'])}")
    if plan["native_tls_checks"]:
        w = plan["worker_tls"]
        lines.append("native TLS checks (" + ", ".join(dict.fromkeys(c["backend"] for c in plan["native_tls_checks"]))
                     + f"): before HAProxy's first launch, the stack-executor's live worker-TLS probe "
                     f"({w['attribute'][2:]}): {w['borrowers']} workers with TLS blocks of their own, "
                     f"{w['migrations']} forced migrations each between the {w['kthreads']} kthreads of Knot's "
                     f"{w['kthreads']}-owner Caladan configuration, with an iokerneld of its own stopped before "
                     f"HAProxy's (<= {w['bound']} s); after the cases, SIGUSR1 and SIGUSR2 unblocked on every "
                     "Caladan kthread of HAProxy (/proc)")
    only = {"unsupported-owners": REJECTING, "worker-tls": NATIVE_TLS, "kthread-signals": NATIVE_TLS}
    lines.append("guest phases (s): " + ", ".join(
        f"{name} {value}" + (" (" + ", ".join(only[name]) + " only)" if name in only else "")
        for name, value in s["guest"].items() if name != "diagnostics"))
    d = s["diagnostics"]
    lines.append(f"diagnostics: captures of <= {d['capture']} s each (debugger <= {d['debugger']} s), "
                 f"{per_backend(d['budget'])} per guest, never counted in a phase; HAProxy at its first "
                 f"lifecycle timeout, a watched daemon ({', '.join(WATCHED)}) after a {d['stall']} s slow-path "
                 "stall and at the first failing case or lifecycle timeout")
    h = plan["half_close"]
    lines.append("half-close timers: VPP " + ", ".join(f"{name} {value} s" for name, value in h["vpp_tcp"].items())
                 + " (defaults " + ", ".join(f"{value} s" for value in h["vpp_tcp_defaults"].values())
                 + ") in HAProxy's copy of VPP's startup.conf, the shortest meaningful values (whole seconds; 0 "
                 "would arm a 0-tick timer); " + " and ".join(h["cases"]) + f" (every backend) trickle "
                 f"{h['slow_bytes']} bytes over {h['slow_seconds']} s after the client's half-close, outlasting both")
    r = h["readers"]
    lines.append("slow readers: " + " and ".join(r["cases"]) + f" (every backend) read {r['bytes']} bytes at "
                 f"{r['rate']} B/s behind a {r['receive_buffer']}-byte receive buffer after the client's half-close "
                 f"({r['seconds']} s), the upstream sending it at once: about {r['queued']} bytes (VPP's VCL transmit "
                 f"FIFO) still queued drain {r['drain_seconds']} s after HAProxy's close, "
                 f"{r['drain_seconds'] // h['vpp_tcp']['closewait-time']} x closewait-time")
    lines.append(f"traffic: {len(traffic['cases'])} cases with deadlines of {min(deadlines)}-{max(deadlines)} s "
                 f"(sum {sum(deadlines)} s), each with {traffic['client_grace']} s of client grace and "
                 f"{traffic['case_overhead']} s around it, plus 2 x {traffic['case_tail']} s for overruns: "
                 f"{traffic['total']} s; a case stalled to its deadline never shortens a later one")
    lines.append(f"worst case: matrix {s['matrix_worst']} s, builds {s['build_budget']} s, run "
                 f"<= {s['run_worst']} s ({s['run_worst'] / 3600:.2f} h) of the check's "
                 f"{s['check_timeout'] / 3600:.0f} h, {s['margin']} s to spare")
    return "\n".join(lines)


def state_directory(main, ignored):
    """Where HAProxy's profile and artifacts live: Git-ignored, in the main
    checkout. <ignored>(path) runs 'git check-ignore' in the main checkout."""
    directory = Path(main) / STATE
    code = ignored(directory)
    require(code in (0, 1), "cannot establish the artifact ignore policy")
    require(code == 0, f"{directory} is not Git-ignored in the main checkout")
    return directory


def git_ignored(main):
    return lambda path: subprocess.run(["git", "check-ignore", "--quiet", str(path)], cwd=main, timeout=10).returncode


def keep_profile(directory, profile):
    """Writes the derived profile, unless the same one is already there."""
    path = directory / "mlx5-profile.json"
    try:
        if json.loads(path.read_text()) == profile:
            return path, False
    except (OSError, ValueError):
        pass
    directory.mkdir(parents=True, exist_ok=True)
    save(path, profile)
    return path, True


HIDDEN = "hidden"


def examine(path, follow=True):
    """What this user can see of <path>, never raising: 'file' (a regular
    file), 'missing', HIDDEN (this user may not look at it: a directory on its
    way or the file is root-only, as the seed catalog's VM bases are), or why
    it is not usable."""
    try:
        mode = (os.stat if follow else os.lstat)(path).st_mode
    except (FileNotFoundError, NotADirectoryError):
        return "missing"
    except PermissionError:
        return HIDDEN
    except (OSError, ValueError) as error:
        return f"unreadable: {error}"
    if stat.S_ISREG(mode):
        return "file"
    return "a symbolic link" if stat.S_ISLNK(mode) else "not a regular file"


def digest(path):
    """(examine() of <path>, its SHA256 if this user may read it)."""
    state = examine(path)
    if state != "file":
        return state, None
    try:
        return state, sha(path)
    except PermissionError:
        return HIDDEN, None
    except OSError as error:
        return f"unreadable: {error}", None


def host_value(path):
    """A host sysfs value, or None if it cannot be read."""
    try:
        return Path(path).read_text().strip()
    except (OSError, ValueError):
        return None


# Run as root through 'sudo -n' by the preflight. It only looks at the paths it
# is given (stat, and SHA256 where asked) and changes nothing.
ROOT_PROBE = """import hashlib, json, os, stat, sys
def probe(path, digest):
    try:
        mode = os.stat(path).st_mode
    except FileNotFoundError:
        return dict(state='missing')
    except OSError as error:
        return dict(state='unreadable: ' + str(error))
    if not stat.S_ISREG(mode):
        return dict(state='not a regular file')
    if not digest:
        return dict(state='file')
    try:
        with open(path, 'rb') as source:
            return dict(state='file', sha256=hashlib.file_digest(source, 'sha256').hexdigest())
    except OSError as error:
        return dict(state='unreadable: ' + str(error))
print(json.dumps([probe(path, digest) for path, digest in json.load(sys.stdin)]))
"""


def as_root(run, hidden):
    """Looks at root-only paths through 'sudo -n' (ROOT_PROBE). <hidden>:
    (description, path, expected SHA256 or None). Returns what is missing."""
    request = [(str(path), expected is not None) for _, path, expected in hidden]
    try:
        result = run(["sudo", "-n", "python3", "-I", "-c", ROOT_PROBE], input=json.dumps(request),
                     capture_output=True, text=True, timeout=120)
        found = json.loads(result.stdout) if result.returncode == 0 else None
        error = result.stderr.strip()
    except (OSError, ValueError, subprocess.SubprocessError) as failure:
        found, error = None, str(failure)
    if not isinstance(found, list) or len(found) != len(hidden):
        return [f"{what} (root-only; its check through 'sudo -n python3' failed: {error[-300:]})"
                for what, _, _ in hidden]
    missing = []
    for (what, _, expected), seen in zip(hidden, found):
        state = seen.get("state") if isinstance(seen, dict) else None
        if state != "file":
            missing.append(f"{what} (as root: {state})")
        elif expected is not None and seen.get("sha256") != expected:
            missing.append(f"{what} (as root: another SHA256)")
    return missing


def prerequisites(profile, run=subprocess.run):
    """Read-only admission before the privileged run. Returns (missing,
    notes): every missing prerequisite by name, and what this user could not
    see. It never fails on a path it may not look at: root-only VM and module
    assets are looked at through 'sudo -n' once passwordless sudo is
    confirmed; a root-only seed manifest or hardware lock is left to the
    privileged run. That run checks all of it again (mlx5_vm.Lease,
    mlx5_vm.admit_assets) before changing anything."""
    missing, notes, hidden = [], [], []
    seed = Path(profile["seed_asset_manifest"]["path"])
    state, actual = digest(seed)
    if state == HIDDEN:
        hidden.append((f"seed asset manifest {seed} with the profile's SHA256", seed,
                       profile["seed_asset_manifest"]["sha256"]))
        notes.append(f"the seed asset manifest {seed} is root-only: its VM assets are left to the privileged "
                     "admission (mlx5_vm.admit_assets)")
    elif state != "file":
        missing.append(f"seed asset manifest {seed}" + ("" if state == "missing" else f" ({state})"))
    elif actual != profile["seed_asset_manifest"]["sha256"]:
        missing.append(f"seed asset manifest {seed} with the profile's SHA256")
    else:
        try:
            catalog = json.loads(seed.read_text())
            items = catalog["bases"] + [catalog["seed"], catalog["key"]] + list(catalog["tools"].values())
            items += list(catalog["firmware"]["files"].values())
            paths = [Path(item["path"]) for item in items]
        except (OSError, ValueError, KeyError, TypeError, AttributeError) as error:
            missing.append(f"a valid asset catalog in the seed asset manifest {seed} ({describe_error(error)})")
            paths = []
        for path in paths:
            state = examine(path)
            if state == HIDDEN:
                hidden.append((f"VM asset {path}", path, None))
            elif state != "file":
                missing.append(f"VM asset {path}" + ("" if state == "missing" else f" ({state})"))
    recipe = Path(profile["repository_host_root"]) / ".cache/spdk-sriov-20261028/harness/recipe"
    for name, expected in MODULE_HASHES.items():
        what = f"guest module asset {recipe / name} with its pinned SHA256"
        state, actual = digest(recipe / name)
        if state == HIDDEN:
            hidden.append((what, recipe / name, expected))
        elif state != "file" or actual != expected:
            missing.append(what)
    lock = Path(profile["hardware_lock"])
    state = examine(lock, follow=False)
    if state == HIDDEN:
        notes.append(f"the hardware lock {lock} is root-only: the privileged run takes it")
    elif state != "file":
        missing.append(f"hardware lock file {lock}" + ("" if state == "missing" else f" ({state})"))
    else:
        try:
            with lock.open("r") as handle:
                fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
                fcntl.flock(handle, fcntl.LOCK_UN)
        except BlockingIOError:
            missing.append(f"the hardware lock {lock}, held by another mlx5 run")
        except PermissionError:
            notes.append(f"the hardware lock {lock} cannot be taken by this user: the privileged run takes it")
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
    try:
        sudo = run(["sudo", "-n", "true"], capture_output=True, text=True, timeout=10)
        refused = sudo.stderr.strip() if sudo.returncode != 0 else None
    except (OSError, subprocess.SubprocessError) as error:
        refused = str(error)
    if refused is not None:
        missing.append(f"passwordless sudo ('sudo -n true' failed: {refused})")
        missing += [f"{what} (root-only; not checked without sudo)" for what, _, _ in hidden]
    elif hidden:
        missing += as_root(run, hidden)
        notes.append(f"{len(hidden)} root-only path(s) checked through 'sudo -n': "
                     + ", ".join(str(path) for _, path, _ in hidden))
    return missing, notes


def describe_error(error):
    return f"{type(error).__name__}: {error}"


def preflight(profile, run=subprocess.run):
    """prerequisites(), its notes printed; fails naming every missing
    prerequisite."""
    missing, notes = prerequisites(profile, run)
    for note in notes:
        print("preflight: " + note, flush=True)
    require(not missing, "missing prerequisite: " + "; ".join(missing))
    return notes


# ---------------------------------------------------------------------------
# VM cases (privileged)
# ---------------------------------------------------------------------------

class HaproxyCase(mlx5_vm.Case):
    """Knot's VM case (VF lease, boot, closure import, collection and
    restoration) with HAProxy's staged files and guest workload."""

    def __init__(self, manifest, directory, assets):
        super().__init__(manifest, directory, assets)
        self.namespace = "haproxy-vm-" + manifest["uuid"].replace("-", "")[:16]

    def stage(self):
        # mlx5_vm.Case.stage, with HAProxy's files and guest directory
        self.result["stage"] = "stage-current-code"
        guest = "/run/haproxy-" + self.m["uuid"]
        self.m["guest_directory"] = guest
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
            self.remote(body, "stage", 120, stdin=source)
        save(self.out / "case-manifest.json", self.m)

    def execute(self):
        require(self.m["workers"] in WORKERS_BY_BACKEND[self.m["backend"]],
                f"unsupported owner count: {self.m['backend']} workers={self.m['workers']}")
        self.boot()
        self.stage()
        self.closure()
        self.result["stage"] = "real-vf-haproxy"
        directory = self.m["guest_directory"]
        code, _ = self.remote(f"os.execv({self.m['test_python']!r},[{self.m['test_python']!r},'-B',"
                              f"{directory + '/runtime_guest.py'!r},'--manifest',{directory + '/manifest.json'!r}])\n",
                              "haproxy-guest", self.m["guest_seconds"] + TIMES["guest_grace"], check=False)
        self.collect()
        require(code == 0 and self.result["guest"]["passed"], "HAProxy guest cases or lifecycle checks failed")
        self.result["passed"] = True

    def collect(self):
        super().collect()
        write_case_results(self.out, self.result, self.m["build"], self.m.get("worker_tls"))


BUILD_IDENTITY = ("attribute", "drvPath", "output", "executable", "executable_sha256", "elf_build_id",
                  "backendLibs", "custom_dpdk", "known_deviations", "haproxy_version", "release_sha256")


def write_case_results(directory, record, build, worker_tls=None):
    """One file per traffic case, and one for the lifecycle checks, in
    <directory>/results: the case with its build, VF and driver identity and
    its data-path evidence. On Caladan also one for the live worker-TLS probe,
    with the probe's build <worker_tls>."""
    guest = record["guest"]
    identity = dict(backend=record["backend"], workers=record["workers"],
                    build={key: build.get(key) for key in BUILD_IDENTITY},
                    installed_build=guest.get("installed_build"), guest_vfs=guest.get("hardware"),
                    host_vfs=record.get("host_vfs"), guest_identity=record.get("guest_identity"),
                    cpu_roles=guest.get("cpu_roles"), native=guest.get("native"))
    results = Path(directory) / "results"
    results.mkdir(exist_ok=True)
    for case in guest.get("cases", []):
        client = Path(directory) / "guest/cases" / f"{case['name']}.json"
        save(results / f"{case['name']}.json",
             dict(identity, case=case, client=json.loads(client.read_text()) if client.is_file() else None))
    save(results / "lifecycle.json", dict(identity, lifecycle=guest.get("lifecycle"), passed=guest.get("passed"),
                                           error=guest.get("error"), diagnostics=guest.get("diagnostics"),
                                           slow_path=guest.get("slow_path"), session_log=guest.get("session_log")))
    probe = (guest.get("lifecycle") or {}).get("worker-tls")
    if probe is not None:
        save(results / "worker-tls.json", dict(identity, worker_tls_build=worker_tls, worker_tls=probe))


def owner_checks(records):
    """The explicit rejections of unsupported owner counts the guests ran."""
    return [dict(c["guest"]["lifecycle"]["unsupported-owners"], backend=c["backend"], workers=2)
            for c in records if "unsupported-owners" in (c.get("guest") or {}).get("lifecycle", {})]


def native_tls_checks(records):
    """The native TLS checks of the guests that ran on Caladan: the live
    worker-TLS probe and the kernel threads' signal masks."""
    checks = []
    for c in records:
        lifecycle = (c.get("guest") or {}).get("lifecycle")
        if c["backend"] in NATIVE_TLS and lifecycle is not None:
            found = {name: bool(lifecycle.get(name, {}).get("passed")) for name in ("worker-tls", "kthread-signals")}
            checks.append(dict(backend=c["backend"], workers=c["workers"], **found, passed=all(found.values())))
    return checks


def not_leased(record, stage, error):
    record.update(passed=False, stage=stage, error=error, cleanup=dict(passed=True, nothing_leased=True))


def run_cases(cases, execute, records):
    """Runs every VM case: an ordinary failure moves on to the next one. If
    restoration is unconfirmed or the run was cancelled, no further hardware
    is leased and the remaining cases fail as not run."""
    for index, (backend, workers) in enumerate(cases):
        # Retain evidence before construction, artifact writes or acquisition.
        record = dict(backend=backend, workers=workers, passed=False, stage="admission",
                      cleanup=dict(passed=False, unconfirmed=True))
        records.append(record)
        try:
            execute((backend, workers), record)
        except BaseException as error:
            record.update(passed=False, case_error=str(error), traceback=traceback.format_exc(),
                          cleanup=dict(passed=False, unconfirmed=True, errors=[str(error)]))
        stop = None
        if not record.get("cleanup", {}).get("passed"):
            stop = f"restoration after {backend}-{workers} is unconfirmed"
        elif record.get("cancellation"):
            stop = f"the run was cancelled during {backend}-{workers}"
        if stop:
            for later_backend, later_workers in cases[index + 1:]:
                later = dict(backend=later_backend, workers=later_workers)
                not_leased(later, "not-run", f"not run: {stop}; no further hardware lease")
                records.append(later)
            break
    return records


def summary(records):
    """One line per traffic case and lifecycle check of every VM case."""
    rows = []
    for record in records:
        backend, workers = record["backend"], record["workers"]
        guest = record.get("guest") or {}
        if not guest:
            rows.append(dict(backend=backend, workers=workers, check="vm-case", passed=False,
                             error=record.get("error") or record.get("case_error") or "no guest result"))
            continue
        for case in guest.get("cases", []):
            rows.append(dict(backend=backend, workers=workers, check=case["name"], passed=bool(case["passed"]),
                             error=case.get("error")))
        for name, phase in guest.get("lifecycle", {}).items():
            rows.append(dict(backend=backend, workers=workers, check="lifecycle:" + name,
                             passed=bool(phase["passed"]), error=phase.get("error")))
        if not record.get("passed"):
            error = record.get("error") or guest.get("error")
            cleanup = record.get("cleanup", {})
            if not cleanup.get("passed"):
                error = f"restoration: {cleanup.get('errors')}"
            if error:
                rows.append(dict(backend=backend, workers=workers, check="vm-case", passed=False, error=error))
    return rows


def print_summary(rows):
    for row in rows:
        error = "" if row["passed"] else ": " + str(row.get("error"))[:300]
        print(f"{'PASS' if row['passed'] else 'FAIL'} {row['backend']:<8} owners={row['workers']} {row['check']}{error}")
    failed = sum(not row["passed"] for row in rows)
    print(f"{len(rows) - failed} passed, {failed} failed", flush=True)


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
    cases = policy(profile, manifest["backends"], manifest["workers"])
    require(manifest["case_seconds"] == {b: case_seconds(b) for b in manifest["backends"]}
            and manifest["guest_seconds"] == {b: guest_seconds(b) for b in manifest["backends"]},
            "VM case time plan mismatch")
    commands = Commands(out, time.monotonic() + manifest["timeout"])
    lock = None
    result = dict(passed=False, cases=[], cleanup=dict(passed=False), artifact_path=str(out),
                  matrix_plan=manifest["matrix_plan"], build_failures=manifest["build_failures"])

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
            backend, workers = case
            if backend in manifest["build_failures"]:
                return not_leased(record, "build", "build failed: " + manifest["build_failures"][backend])
            worst = vm_case_worst(backend)
            remaining = commands.deadline - time.monotonic()
            if remaining <= worst:
                return not_leased(record, "not-run", f"not run: {remaining:.0f} s left in the matrix, "
                                  f"a VM case needs up to {worst} s")
            directory = out / f"{backend}-{workers}"
            directory.mkdir()
            current = dict(backend=backend, workers=workers, uuid=str(uuid.uuid4()),
                           expires=time.time() + manifest["case_seconds"][backend],
                           case_seconds=manifest["case_seconds"][backend],
                           guest_seconds=manifest["guest_seconds"][backend], boot_seconds=manifest["boot_seconds"],
                           build=manifest["builds"][backend], test_python=manifest["test_python"],
                           debugger=manifest["debugger"],
                           worker_tls=manifest["worker_tls"] if backend in NATIVE_TLS else None,
                           roots=manifest["roots"][backend])
            runner = HaproxyCase(current, directory, assets)
            record.update(runner.result)
            runner.result = record
            print(f"Running real mlx5 HAProxy {backend} owners={workers}: {directory}", flush=True)
            try:
                runner.execute()
            except BaseException as error:
                runner.result.update(passed=False, error=str(error), traceback=traceback.format_exc())
                if runner.vm and runner.vm.poll() is None and current.get("guest_directory"):
                    try:
                        runner.cmd.deadline = time.monotonic() + 20
                        runner.collect()
                    except Exception as collection:
                        runner.result["collection_error"] = str(collection)
            finally:
                # Complete restoration first. A deferred signal then marks the
                # case cancelled, and run_cases leases no further hardware.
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
                if not save_evidence(directory / "result.json", record):
                    cleanup = record.setdefault("cleanup", {})
                    cleanup.update(passed=False, unconfirmed=True)
                    cleanup.setdefault("errors", []).append("case finalization artifact could not be saved")
                status = "PASS" if record.get("passed") else "FAIL"
                print(f"{status} real mlx5 HAProxy {backend} owners={workers}; restoration "
                      f"{'confirmed' if record.get('cleanup', {}).get('passed') else 'UNCONFIRMED'}", flush=True)

        run_cases(cases, execute, result["cases"])
        result["unsupported_owner_checks"] = checks = owner_checks(result["cases"])
        required = manifest["matrix_plan"]["unsupported_owner_checks"]
        result["native_tls_checks"] = tls = native_tls_checks(result["cases"])
        result["vm_cases_passed"] = sum(bool(c.get("passed")) for c in result["cases"])
        result["passed"] = (len(result["cases"]) == len(cases) and all(c.get("passed") for c in result["cases"])
                            and [dict(backend=c["backend"], workers=c["workers"]) for c in checks] == required
                            and all(c.get("passed") for c in checks)
                            and [dict(backend=c["backend"], workers=c["workers"]) for c in tls]
                            == manifest["matrix_plan"]["native_tls_checks"]
                            and all(c["passed"] for c in tls) and not manifest["build_failures"])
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
        result["summary"] = rows = summary(result["cases"])
        save_evidence(out / "matrix.json", result)
    print_summary(rows)
    if result.get("error"):
        print(f"FAIL matrix: {result['error']}", file=sys.stderr)
    print(f"{'PASS' if result['passed'] else 'FAIL'} HAProxy mlx5 runtime matrix; artifacts: {out}", flush=True)
    return 0 if result["passed"] else 1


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


def build_worker_tls(deadline, build_timeout):
    """The stack-executor's live worker-TLS probe: its build (whose checks
    are the simulated, contract and static ones) and its executable."""
    result, output = nix_build(WORKER_TLS, deadline, build_timeout)
    return dict(attribute=WORKER_TLS, drvPath=result["drvPath"], output=output,
                probe=output + "/bin/worker-tls-probe")


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--profile", type=Path, help="Knot's mlx5 host profile (default: discovered by schema)")
    selection = parser.add_mutually_exclusive_group()
    selection.add_argument("--all", action="store_true", help="every HAProxy backend")
    selection.add_argument("--backend", type=backend_name, action="append", metavar="BACKEND",
                           help="one of " + ", ".join(BACKENDS) + "; repeatable")
    parser.add_argument("--workers", default="1,2", help="owner counts, each backend runs those it supports")
    parser.add_argument("--plan", action="store_true",
                        help="print the matrix plan and its time bounds, then exit (no build, privilege or hardware)")
    parser.add_argument("--timeout", type=positive, default=DEFAULT_TIMEOUT,
                        help="seconds for admission, builds and the whole matrix")
    parser.add_argument("--build-timeout", type=positive, default=2700, help="seconds per nix build")
    parser.add_argument("--execute-manifest", type=Path, help=argparse.SUPPRESS)
    args = parser.parse_args()
    if args.execute_manifest:
        return execute_manifest(args.execute_manifest.resolve())
    require(args.all or args.backend, "--all or --backend is required")
    started = time.monotonic()
    deadline = started + args.timeout
    selected = list(BACKENDS) if args.all else list(dict.fromkeys(args.backend))
    workers = parse_workers(args.workers)
    common = git_common_dir()
    main_root = common.parent
    if args.profile:
        source, candidates = args.profile.resolve(), [str(args.profile.resolve())]
        profile = derive(source, main_root)
    else:
        source, profile, candidates = discover(common, main_root)
    plan = matrix_plan(profile, selected, workers, args.timeout)
    print(describe_plan(plan), flush=True)
    print(json.dumps(dict(source_profile=str(source), matrix_plan=plan)), flush=True)
    if args.plan:
        return 0
    directory = state_directory(main_root, git_ignored(main_root))
    profile_path, written = keep_profile(directory, profile)
    print(f"HAProxy mlx5 profile: {profile_path} ({'written' if written else 'unchanged'}), "
          f"derived from {source}", flush=True)
    # Hardware evidence must survive disposal of this worktree.
    parent = Path(profile["artifacts"]).resolve()
    ignored = git_ignored(main_root)(parent)
    require(ignored in (0, 1), "cannot establish artifact ignore policy")
    mlx5_vm.artifact_scope(parent, profile, common, ignored == 0)
    parent.mkdir(parents=True, exist_ok=True)
    out = parent / (time.strftime("%Y%m%dT%H%M%SZ", time.gmtime()) + "-" + uuid.uuid4().hex[:12])
    out.mkdir()
    save(out / "request.json", dict(profile=str(profile_path), source_profile=profile["source_profile"],
                                    candidates=candidates, backends=selected, workers=workers,
                                    matrix_plan=plan, worktree=str(ROOT)))
    save(out / "mlx5-profile.json", profile)
    try:
        # also confirms passwordless sudo
        preflight(profile)
        # Builds get what the worst-case matrix leaves; normally the variants
        # are already in the store (build_matrix.py).
        build_deadline = deadline - plan["seconds"]["matrix_worst"] - SLACK_SECONDS
        builds, failures = {}, {}
        for backend in selected:
            print(f"Building HAProxy backend={backend}", flush=True)
            try:
                builds[backend] = build(backend, build_deadline, args.build_timeout)
            except (OSError, ValueError, KeyError, TypeError, tarfile.TarError, subprocess.SubprocessError) as error:
                failures[backend] = str(error)
                print(f"FAIL build {backend}: {error}", file=sys.stderr, flush=True)
        worker_tls = None
        if any(backend in NATIVE_TLS for backend in selected):
            print(f"Building the live worker-TLS probe {WORKER_TLS}", flush=True)
            try:
                worker_tls = build_worker_tls(build_deadline, args.build_timeout)
            except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError) as error:
                for backend in selected:
                    if backend in NATIVE_TLS:
                        failures.setdefault(backend, f"the live worker-TLS probe {WORKER_TLS}: {error}")
                print(f"FAIL build {WORKER_TLS}: {error}", file=sys.stderr, flush=True)
        _, tools = nix_build(TOOLS, build_deadline, args.build_timeout)
        remaining = deadline - time.monotonic()
        require(remaining > plan["seconds"]["matrix_worst"], "no time left for the matrix after the builds")
        manifest = dict(profile=profile, artifact_root=str(parent), backends=selected, workers=workers,
                        builds=builds, build_failures=failures, matrix_plan=plan,
                        test_python=tools + "/bin/haproxy-test-python", debugger=tools + "/bin/haproxy-test-gdb",
                        worker_tls=worker_tls, timeout=max(1, int(remaining)),
                        expires=time.time() + max(1, remaining),
                        case_seconds={b: case_seconds(b) for b in selected},
                        guest_seconds={b: guest_seconds(b) for b in selected}, boot_seconds=TIMES["boot"],
                        source=source_hashes(),
                        roots={b: list(dict.fromkeys([builds[b]["output"], tools, builds[b]["custom_dpdk"]] +
                                                     ([builds[b]["backendLibs"]] if builds[b]["backendLibs"] else [])
                                                     + ([worker_tls["output"]]
                                                        if b in NATIVE_TLS and worker_tls else [])))
                               for b in builds})
        path = out / "run-manifest.json"
        save(path, manifest)
        print(f"HAProxy mlx5 artifacts: {out}", flush=True)
        return mlx5_vm.wait_host(["sudo", "-n", "python3", "-B", str(HERE / "runtime_matrix.py"),
                                  "--execute-manifest", str(path)], manifest["timeout"] + WRAPPER_GRACE)
    except BaseException as error:
        save(out / "admission-failure.json", dict(passed=False, error=str(error), traceback=traceback.format_exc()))
        print(f"FAIL admission: {error}; artifacts: {out}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (Failure, ValueError, OSError, subprocess.SubprocessError) as error:
        print(f"FAIL HAProxy mlx5 admission: {error}", file=sys.stderr)
        raise SystemExit(1)
