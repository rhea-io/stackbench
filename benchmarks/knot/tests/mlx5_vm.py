#!/usr/bin/env python3
"""Real mlx5 SR-IOV VM admission, provisioning and Knot protocol matrix."""
import argparse
import fcntl
import hashlib
import io
import json
import os
from pathlib import Path
import shlex
import signal
import stat
import subprocess
import sys
import tarfile
import time
import traceback
import uuid

from build_matrix import BACKENDS, NIX, ROOT, build, positive
from mlx5_backends import MODULE_HASHES
from mlx5_common import (CANCELLATION_SIGNALS, Commands, Failure, defer_cancellation,
                         require, run_matrix, save, save_evidence, sha)

HERE = Path(__file__).resolve().parent
PF = dict(bdf="0000:3b:00.1", interface="data1", vendor="0x15b3", device="0x1017", driver="mlx5_core", fresh_vfs=2)
STAGED = ("mlx5_guest.py", "mlx5_backends.py", "mlx5_common.py", "mlx5_client.py", "linux.py",
          "fixtures/example.test.zone", "fixtures/other.invalid.zone")


WORKERS_BY_BACKEND = {backend: [1] if backend in ("fstack", "demikernel") else [1, 2]
                      for backend in BACKENDS}


def policy(profile, selected, workers):
    require(profile.get("schema") == "stackbench-knot-mlx5-v1", "unknown profile schema")
    require(profile.get("pf") == PF, "exact dedicated mlx5 PF identity required")
    require(tuple(profile.get("backends", [])) == BACKENDS, "profile must require all eleven backends")
    require(profile.get("workers") == [1, 2] and all(type(n) is int for n in profile["workers"]),
            "requested worker policy must remain [1, 2]")
    for key, expected in (("require_real_hardware", True), ("allow_skipped_backends", False),
                          ("allow_host_management_changes", False), ("allow_external_harness_execution", False)):
        require(profile.get(key) is expected, "invalid admission policy: " + key)
    approved = profile.get("workers_by_backend")
    require(approved == WORKERS_BY_BACKEND and all(type(n) is int for counts in approved.values() for n in counts),
            "workers_by_backend must match the exact approved eleven-backend policy")
    require(selected and len(set(selected)) == len(selected) and all(b in BACKENDS for b in selected),
            "unknown/empty/duplicate backend selection")
    require(workers and len(set(workers)) == len(workers) and all(type(n) is int and n in (1, 2) for n in workers),
            "workers must be 1, 2 or 1,2")
    for backend in selected:
        require(any(n in approved[backend] for n in workers),
                f"unsupported owner count selection: {backend} requested={workers} supported={approved[backend]}")
    return [(backend, count) for backend in selected for count in workers if count in approved[backend]]


def matrix_plan(profile, selected, workers):
    cases = policy(profile, selected, workers)
    unsupported = [dict(backend=b, workers=n) for b in selected for n in workers if n not in WORKERS_BY_BACKEND[b]]
    return dict(requested_workers=workers, workers_by_backend=profile["workers_by_backend"],
                requested_combinations=len(selected) * len(workers), supported_traffic_cases=len(cases),
                unsupported_requested_count=len(unsupported), unsupported_requested=unsupported,
                unsupported_count_checks=[dict(backend=b, workers=2) for b in selected
                                          if b in ("fstack", "demikernel")])


def supported(backend, workers):
    require(backend not in ("fstack", "demikernel") or workers == 1,
            f"unsupported owner count: {backend} workers={workers}; existing native EAL contract requires 1")


def artifact_scope(parent, profile, common, ignored):
    require(parent == Path(profile["artifacts"]).resolve(), "artifacts must use the profile's durable run directory")
    repository = ROOT if parent.is_relative_to(ROOT) else Path(profile["repository_host_root"]).resolve()
    require(parent.is_relative_to(repository), "artifact path outside the repository")
    if not ignored:
        # Git's own metadata is untracked but `check-ignore` does not report it
        # as ignored. Admit only the profile's exact Herder run artifact subtree;
        # this exception must never authorize writes to other Git metadata.
        run_root = common / "herder/runs"
        require(parent == Path(profile["artifacts"]).resolve() and parent.is_relative_to(run_root),
                "artifacts must be Git-ignored or the profile's Herder run artifacts")
        relative = parent.relative_to(run_root)
        require(len(relative.parts) >= 3 and relative.parts[1] == "artifacts", "invalid Herder artifact directory")
    return repository


def descriptor(item):
    path = Path(item["path"])
    require(path.is_absolute() and path.resolve() == path and not path.is_symlink() and path.is_file(),
            "asset must be a canonical regular file: " + str(path))
    require(stat.S_IMODE(path.stat().st_mode) == item["mode"], "asset mode mismatch: " + str(path))
    require(sha(path) == item["sha256"], "asset SHA256 mismatch: " + str(path))
    return path


def admit_assets(profile, commands):
    seed_path = Path(profile["seed_asset_manifest"]["path"])
    require(sha(seed_path) == profile["seed_asset_manifest"]["sha256"], "seed asset manifest SHA256 mismatch")
    seed = json.loads(seed_path.read_text())
    # The seed is an asset catalog, never an executable approval. In particular
    # ignore its expired UUID/scratch/roots/recipe and all historical code inputs.
    assets = {key: seed[key] for key in ("bases", "seed", "key", "tools", "firmware")}
    for item in assets["bases"] + [assets["seed"], assets["key"]] + list(assets["tools"].values()):
        descriptor(item)
    fw = assets["firmware"]
    for name, item in fw["files"].items():
        require(item["path"] == str(Path(fw["path"]) / name), "firmware descriptor path mismatch")
        descriptor(item)
    actual = {str(p.relative_to(fw["path"])) for p in Path(fw["path"]).rglob("*") if p.is_file()}
    require(actual == set(fw["files"]), "incomplete firmware inventory")
    require(assets["key"]["mode"] == 0o600, "private SSH key permissions")
    _, text = commands.output([assets["tools"]["qemu_img"]["path"], "info", "--backing-chain", "--output=json",
                               assets["bases"][0]["path"]], "backing-chain", 60)
    chain = json.loads(text)
    require([p["filename"] for p in chain] == [p["path"] for p in assets["bases"]], "backing-chain identity mismatch")
    require(chain[0]["format"] == "qcow2", "qcow2 base required")
    for item in assets["bases"]:
        code, _ = commands.output([assets["tools"]["fuser"]["path"], item["path"]], "base-users", check=False)
        require(code == 1, "base image in use or cannot verify its users")
    modules = {}
    for name, digest in MODULE_HASHES.items():
        path = Path(profile["repository_host_root"]) / ".cache/spdk-sriov-20261028/harness/recipe" / name
        require(path.is_file() and sha(path) == digest, "module asset SHA256 mismatch: " + name)
        modules[name] = dict(path=str(path), sha256=digest, mode=stat.S_IMODE(path.stat().st_mode))
    assets["modules"] = modules
    return assets


def huge_snapshot():
    return {str(path): {key: int((path / key).read_text())
                       for key in ("nr_hugepages", "free_hugepages", "resv_hugepages", "surplus_hugepages")}
            for path in Path("/sys/kernel/mm/hugepages").iterdir()}


def pf_state(commands, ip):
    _, addresses = commands.output([ip, "-j", "addr", "show", "dev", PF["interface"]], "pf-addresses")
    _, links = commands.output([ip, "-j", "link", "show", "dev", PF["interface"]], "pf-link")
    address, link = json.loads(addresses)[0], json.loads(links)[0]
    # VF attributes legitimately change while leased; PF identity/admin state and
    # all addresses must remain identical. We never change the PF itself.
    return dict(ifindex=link["ifindex"], address=link["address"], flags=link["flags"],
                operstate=link["operstate"], mtu=link["mtu"], addr_info=address.get("addr_info", []))


class Lease:
    def __init__(self, commands, assets):
        self.cmd, self.assets = commands, assets
        self.pf = (Path("/sys/bus/pci/devices") / PF["bdf"]).resolve()
        self.ip = assets["tools"]["ip"]["path"]
        self.created = False
        self.vfs = []
        self.before = None
        self.huge_before = None
        self.host_modules_before = None

    def admit(self):
        require(Path("/dev/kvm").is_char_device(), "missing hardware: /dev/kvm")
        require("vmx" in Path("/proc/cpuinfo").read_text().split(), "missing hardware: VMX")
        require(self.pf.is_dir(), "missing hardware: dedicated PF")
        for key in ("vendor", "device"):
            require((self.pf / key).read_text().strip() == PF[key], "PF " + key + " mismatch")
        require((self.pf / "driver").resolve().name == PF["driver"], "PF driver mismatch")
        require(Path("/sys/class/net", PF["interface"], "device").resolve() == self.pf, "PF interface mismatch")
        require((self.pf / "sriov_numvfs").read_text().strip() == "0", "PF has preexisting VFs; refusing takeover")
        require((self.pf / "sriov_totalvfs").read_text().strip() == "2", "PF must expose exactly two VFs")
        unsafe = Path("/sys/module/vfio/parameters/enable_unsafe_noiommu_mode")
        require(not unsafe.exists() or unsafe.read_text().strip() in ("N", "0"), "unsafe NoIOMMU prohibited")
        self.before = pf_state(self.cmd, self.ip)
        self.huge_before = huge_snapshot()
        pool = self.huge_before["/sys/kernel/mm/hugepages/hugepages-1048576kB"]
        require(pool["free_hugepages"] - pool["resv_hugepages"] >= 32, "32 free host 1GiB hugepages required")
        require(Path("/dev/hugepages1G").is_mount(), "host 1GiB hugetlbfs missing")

    def create(self):
        self.admit()
        self.host_modules_before = {p.name for p in Path("/sys/module").iterdir()}
        self.created = True
        (self.pf / "sriov_numvfs").write_text("2\n")
        end = time.monotonic() + 30
        for index in range(2):
            link = self.pf / f"virtfn{index}"
            while not link.exists() or not (link / "iommu_group").exists():
                require(time.monotonic() < end, "VF/IOMMU registration deadline")
                time.sleep(0.1)
            vf = link.resolve()
            require((vf / "physfn").resolve() == self.pf, "VF PF mismatch")
            group = (vf / "iommu_group").resolve()
            require([p.name for p in (group / "devices").iterdir()] == [vf.name], "VF needs a separate IOMMU group")
            require(group.name not in [v["iommu_group"] for v in self.vfs], "shared VF IOMMU group")
            mac = f"52:54:00:51:00:0{index + 1}"
            info = dict(index=index, bdf=vf.name, iommu_group=group.name, mac=mac)
            self.vfs.append(info)
            save(self.cmd.directory / "vf-lease.json", dict(pf=PF, vfs=self.vfs, before=self.before, hugepages=self.huge_before))
            self.cmd.run([self.ip, "link", "set", PF["interface"], "vf", str(index), "mac", mac])
        self.cmd.run(["modprobe", "vfio-pci"])
        unsafe = Path("/sys/module/vfio/parameters/enable_unsafe_noiommu_mode")
        require(not unsafe.exists() or unsafe.read_text().strip() in ("N", "0"), "unsafe VFIO mode")
        for info in self.vfs:
            vf = Path("/sys/bus/pci/devices") / info["bdf"]
            (vf / "driver_override").write_text("vfio-pci\n")
            if (vf / "driver").exists():
                (vf / "driver/unbind").write_text(info["bdf"] + "\n")
            Path("/sys/bus/pci/drivers_probe").write_text(info["bdf"] + "\n")
            require((vf / "driver").resolve().name == "vfio-pci", "host VFIO binding failed")
        require(pf_state(self.cmd, self.ip) == self.before, "PF addresses/link changed during lease")

    def cleanup(self):
        if self.created and (self.pf / "sriov_numvfs").read_text().strip() != "0":
            # Enumerate the two VFs we created even if admission failed midway.
            for index in range(2):
                vf = (self.pf / f"virtfn{index}").resolve(strict=True)
                require((vf / "physfn").resolve() == self.pf, "VF identity changed; refusing removal")
                group = (vf / "iommu_group").resolve(strict=True)
                code, _ = self.cmd.output([self.assets["tools"]["fuser"]["path"], "/dev/vfio/" + group.name],
                                          "vf-users", check=False)
                require(code == 1, "VF still in use or usage uncertain; refusing removal")
            (self.pf / "sriov_numvfs").write_text("0\n")
            require((self.pf / "sriov_numvfs").read_text().strip() == "0", "VF removal failed")
        if self.host_modules_before is not None:
            for name in ("vfio_pci", "vfio_pci_core", "vfio_iommu_type1", "vfio"):
                if name not in self.host_modules_before and Path("/sys/module", name).exists():
                    self.cmd.run(["rmmod", name], "host-module-restore")
        if self.before is not None:
            require(pf_state(self.cmd, self.ip) == self.before, "PF address/link restoration failed")
            # We consume existing pages and never alter the host pool. Compare
            # actual nr/free/reserved/surplus counts, including failed boots.
            end = time.monotonic() + 10
            while huge_snapshot() != self.huge_before and time.monotonic() < end:
                time.sleep(0.1)
            require(huge_snapshot() == self.huge_before, "host hugepage snapshot not restored")
        return dict(passed=True, vfs_removed=self.created, pf_unchanged=True,
                    hugepages_before=self.huge_before, hugepages_after=huge_snapshot())


def guest_guard(manifest, body):
    prefix = ("import os,json,subprocess,hashlib,sys,tarfile,io\nfrom pathlib import Path\n"
              "def require(value,message='guest identity rejected'):\n if not value: raise RuntimeError(message)\n"
              "require(os.geteuid()==0)\n"
              "require(subprocess.check_output(['systemd-detect-virt'],text=True,timeout=5).strip() in ('kvm','qemu'))\n"
              f"require(Path('/sys/class/dmi/id/product_uuid').read_text().strip().lower()=={manifest['uuid']!r})\n")
    if manifest.get("boot_id"):
        prefix += f"require(Path('/proc/sys/kernel/random/boot_id').read_text().strip()=={manifest['boot_id']!r})\n"
    return prefix + body


class Case:
    def __init__(self, manifest, directory, assets):
        self.m, self.out, self.assets = manifest, directory, assets
        self.cmd = Commands(directory, time.monotonic() + manifest["case_seconds"] - 60)
        self.lease = Lease(self.cmd, assets)
        self.namespace = "knot-vm-" + manifest["uuid"].replace("-", "")[:16]
        self.ns_inode = None
        self.ns_creation_started = False
        self.vm = None
        self.base_before = {d["path"]: self.snapshot(d["path"]) for d in assets["bases"]}
        self.result = dict(passed=False, backend=manifest["backend"], workers=manifest["workers"],
                           build=manifest["build"], uuid=manifest["uuid"], artifact_path=str(directory), stage="admission")

    @staticmethod
    def snapshot(path):
        value = Path(path).stat()
        return dict(device=value.st_dev, inode=value.st_ino, size=value.st_size,
                    mtime_ns=value.st_mtime_ns, mode=stat.S_IMODE(value.st_mode))

    def tool(self, name):
        return self.assets["tools"][name]["path"]

    def ssh(self, argv):
        return [self.tool("ip"), "netns", "exec", self.namespace, self.tool("ssh"), "-F", "/dev/null",
                "-i", self.assets["key"]["path"], "-p", "22240", "-o", "BatchMode=yes", "-o", "IdentitiesOnly=yes",
                "-o", "ConnectTimeout=5", "-o", "StrictHostKeyChecking=accept-new",
                "-o", "UserKnownHostsFile=" + str(self.out / "known_hosts"), "-o", "GlobalKnownHostsFile=/dev/null",
                "-o", "ProxyCommand=none", "root@127.0.0.1", shlex.join(argv)]

    def remote(self, body, name="guest-control", seconds=30, stdin=None, stdout=None, check=True):
        argv = self.ssh(["sudo", "-n", "python3", "-c", guest_guard(self.m, body)])
        if stdin is not None or stdout is not None:
            return self.cmd.run(argv, name, seconds, stdin=stdin, stdout=stdout, check=check)
        return self.cmd.output(argv, name, seconds, check=check)

    def boot(self):
        self.lease.create()
        self.result["host_vfs"] = self.lease.vfs
        base = self.assets["bases"][0]["path"]
        overlay = self.out / "overlay.qcow2"
        require(not overlay.exists(), "overlay already exists")
        self.cmd.run([self.tool("qemu_img"), "create", "-f", "qcow2", "-F", "qcow2", "-b", base, str(overlay)], "overlay")
        ns_path = Path("/run/netns") / self.namespace
        with defer_cancellation():
            require(not ns_path.exists(), "management namespace already exists")
            self.ns_creation_started = True
            self.cmd.run([self.tool("ip"), "netns", "add", self.namespace], "namespace")
            self.ns_inode = ns_path.stat().st_ino
        self.cmd.run([self.tool("ip"), "-n", self.namespace, "link", "set", "lo", "up"])
        argv = [self.tool("ip"), "netns", "exec", self.namespace, self.tool("qemu"), "-L", self.assets["firmware"]["path"],
                "-uuid", self.m["uuid"], "-name", "knot-" + self.m["uuid"], "-enable-kvm", "-machine", "q35",
                "-cpu", "host,pmu=off", "-smp", "17,sockets=1,cores=17,threads=1", "-m", "32G",
                "-mem-path", "/dev/hugepages1G", "-mem-prealloc",
                "-drive", f"file={overlay},format=qcow2,if=none,id=osdisk", "-device", "virtio-blk-pci,drive=osdisk,addr=05.0",
                "-drive", "file=" + self.assets["seed"]["path"] + ",format=raw,media=cdrom,readonly=on",
                "-netdev", "user,id=mgmt,hostfwd=tcp:127.0.0.1:22240-:22", "-device", "virtio-net-pci,netdev=mgmt,addr=02.0",
                "-display", "none", "-serial", "file:" + str(self.out / "serial.log"), "-no-reboot"]
        for vf, slot in zip(self.lease.vfs, ("03.0", "04.0")):
            argv += ["-device", f"vfio-pci,host={vf['bdf']},addr={slot},rombar=0"]
        save(self.out / "qemu-argv.json", argv)
        self.result["stage"] = "boot"
        self.vm, _ = self.cmd.start(argv, "qemu")
        end = min(self.cmd.deadline, time.monotonic() + self.m["boot_seconds"])
        while time.monotonic() < end:
            require(self.vm.poll() is None, "QEMU exited during boot")
            code, text = self.cmd.output(self.ssh(["cat", "/proc/sys/kernel/random/boot_id"]), "boot-probe", 8, check=False)
            if code == 0:
                self.m["boot_id"] = str(uuid.UUID(text.strip()))
                _, text = self.remote("print(json.dumps(dict(uuid=Path('/sys/class/dmi/id/product_uuid').read_text().strip(),"
                         "boot_id=Path('/proc/sys/kernel/random/boot_id').read_text().strip(),kernel=os.uname().release)))\n", "identity")
                self.result["guest_identity"] = json.loads(text)
                return
            time.sleep(0.5)
        raise Failure("VM boot/SSH deadline")

    def stage(self):
        self.result["stage"] = "stage-current-code"
        guest = "/run/knot-" + self.m["uuid"]
        self.m["guest_directory"] = guest
        data = {name: (HERE / name).read_bytes() for name in STAGED}
        for name, item in self.assets["modules"].items():
            descriptor(item)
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

    def closure(self):
        self.result["stage"] = "current-nix-closure"
        roots = self.m["roots"]
        _, text = self.cmd.output([self.tool("nix_store"), "--extra-experimental-features", "nix-command",
                                  "path-info", "--recursive", "--json", *roots], "closure", 120)
        entries = json.loads(text)
        if isinstance(entries, list):
            entries = {e["path"]: e for e in entries}
        ordered, seen = [], set()
        def visit(path):
            if path in seen:
                return
            seen.add(path)
            for reference in entries[path]["references"]:
                if reference != path:
                    visit(reference)
            ordered.append(path)
        for root in roots:
            visit(root)
        require(set(ordered) == set(entries), "host closure inventory differs")
        _, text = self.remote("n=subprocess.check_output(['sh','-lc','command -v nix-store'],text=True,timeout=10).strip()\n"
                              "require(n.startswith('/') and Path(n).name=='nix-store' and Path(n).is_file())\n"
                              f"paths={ordered!r}\n"
                              "missing=[]\n"
                              "for p in paths:\n"
                              " r=subprocess.run([n,'--check-validity',p],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=10)\n"
                              " require(r.returncode in (0,1)); missing += [p] if r.returncode else []\n"
                              "print(json.dumps(dict(nix=n,nix_sha256=hashlib.sha256(Path(n).read_bytes()).hexdigest(),missing=missing)))\n",
                              "guest-closure-query", 120)
        state = json.loads(text)
        nix = state["nix"]
        host_nix = str(Path(self.tool("nix_store")).with_name("nix-store"))
        imports = []
        for index, path in enumerate(state["missing"]):
            require(path in entries, "unexpected missing store path")
            nar = self.out / f"import-{index}.nar"
            with nar.open("xb") as destination:
                self.cmd.run([host_nix, "--export", path], "export", 120, stdout=destination)
            digest = sha(nar)
            # Stream directly into the current guest's Nix store, bounded by the
            # outer command deadline. No cached application or ignored code runs.
            with nar.open("rb") as source:
                code, _ = self.remote(f"require(hashlib.sha256(Path({nix!r}).read_bytes()).hexdigest()=={state['nix_sha256']!r})\n"
                                      f"p=subprocess.run([{nix!r},'--import'],stdin=sys.stdin.buffer,stdout=subprocess.PIPE,timeout=150)\n"
                                      f"require(p.returncode==0 and p.stdout.decode().splitlines()==[{path!r}])\n",
                                      "import", 170, stdin=source)
            imports.append(dict(path=path, nar_sha256=digest, bytes=nar.stat().st_size))
            nar.unlink()
        _, text = self.remote(f"paths={ordered!r}; roots={roots!r}; n={nix!r}\n"
                              "subprocess.run([n,'--check-validity',*paths],check=True,timeout=90)\n"
                              "actual=subprocess.check_output([n,'--query','--requisites',*roots],text=True,timeout=90).splitlines()\n"
                              "require(set(actual)==set(paths),'guest closure incomplete')\n"
                              f"require(hashlib.sha256(Path({self.m['build']['executable']!r}).read_bytes()).hexdigest()=={self.m['build']['executable_sha256']!r},'wrong guest binary')\n"
                              "print(json.dumps(dict(complete=True,paths=actual)))\n", "closure-validate", 120)
        save(self.out / "closure.json", dict(roots=roots, paths=ordered, imported=imports, validation=json.loads(text)))

    def collect(self):
        guest = self.m["guest_directory"]
        target = self.out / "guest-results.tar"
        body = (f"root=Path({guest!r})/'output'\n"
                "with tarfile.open(fileobj=sys.stdout.buffer,mode='w|') as archive:\n"
                " for p in sorted(root.rglob('*')):\n"
                "  if p.is_file() and not p.is_symlink(): archive.add(p,arcname=str(p.relative_to(root)),recursive=False)\n")
        with target.open("wb") as destination:
            self.remote(body, "collect", 60, stdout=destination)
        root = self.out / "guest"
        root.mkdir(exist_ok=True)
        with tarfile.open(target) as archive:
            seen = set()
            for item in archive:
                path = Path(item.name)
                require(item.isfile() and item.name not in seen and not path.is_absolute() and ".." not in path.parts
                        and item.size <= 128 * 1024 * 1024, "unsafe guest result member")
                seen.add(item.name)
                dest = root / path
                dest.parent.mkdir(parents=True, exist_ok=True)
                dest.write_bytes(archive.extractfile(item).read())
        self.result["guest"] = json.loads((root / "guest-result.json").read_text())

    def execute(self):
        supported(self.m["backend"], self.m["workers"])
        self.boot()
        self.stage()
        self.closure()
        self.result["stage"] = "real-vf-protocol"
        code, _ = self.remote(f"os.execv({self.m['test_python']!r},[{self.m['test_python']!r},'-B',"
                              f"{self.m['guest_directory'] + '/mlx5_guest.py'!r},'--manifest',"
                              f"{self.m['guest_directory'] + '/manifest.json'!r}])\n",
                              "knot-guest", self.m["case_seconds"], check=False)
        self.collect()
        require(code == 0 and self.result["guest"]["passed"], "guest protocol/lifecycle validation failed")
        self.result["passed"] = True

    def finish(self):
        errors = []
        self.cmd.deadline = time.monotonic() + 120
        ns_path = Path("/run/netns") / self.namespace
        try:
            self.cmd.cleanup()
            # A failed/timed-out `ip netns add` may have mounted the namespace.
            # Reconcile only our initially absent name, after its command and
            # all owned descendants have stopped, before considering VF release.
            if self.ns_creation_started and self.ns_inode is None and ns_path.exists():
                self.ns_inode = ns_path.stat().st_ino
        except Exception as error:
            errors.append("process cleanup: " + str(error))
        try:
            if self.ns_inode is not None:
                require(ns_path.stat().st_ino == self.ns_inode, "management namespace identity changed")
                _, pids = self.cmd.output([self.tool("ip"), "netns", "pids", self.namespace], "namespace-users")
                require(not pids.strip(), "unowned namespace process; refusing deletion")
                self.cmd.run([self.tool("ip"), "netns", "del", self.namespace], "namespace-delete")
                require(not ns_path.exists(), "management namespace remains")
        except Exception as error:
            errors.append(str(error))
        if self.ns_inode is None and ns_path.exists():
            errors.append("management namespace creation uncertain; refusing untracked deletion")
        lease = None
        try:
            # Never revoke VFs if process cleanup could not prove the VM stopped.
            require(not errors, "process/namespace cleanup uncertain; retain VFs for diagnosis")
            lease = self.lease.cleanup()
        except Exception as error:
            errors.append("VF/host restoration: " + str(error))
        try:
            for item in self.assets["bases"]:
                require(self.snapshot(item["path"]) == self.base_before[item["path"]], "base stat identity changed")
                descriptor(item)
        except Exception as error:
            errors.append("base identity: " + str(error))
        try:
            self.cmd.cleanup()
        except Exception as error:
            errors.append(str(error))
        overlay = self.out / "overlay.qcow2"
        if not errors:
            overlay.unlink(missing_ok=True)
        self.result["cleanup"] = dict(passed=not errors, errors=errors, host=lease,
                                      overlay_removed=not overlay.exists(), management_namespace_removed=not ns_path.exists(),
                                      base_unchanged=not any(e.startswith("base identity:") for e in errors))
        self.result["passed"] &= not errors
        save(self.out / "result.json", self.result)
        return self.result


def execute_manifest(path):
    require(os.geteuid() == 0, "internal execution requires sudo")
    require(hasattr(os, "pidfd_open") and hasattr(signal, "pidfd_send_signal"), "pidfd-capable host Python required")
    manifest = json.loads(path.read_text())
    out = path.parent
    artifact_root = Path(manifest["artifact_root"]).resolve()
    require(path.resolve() == path and out.is_relative_to(artifact_root), "manifest outside approved artifact root")
    require(time.time() < manifest["expires"], "host manifest expired")
    for name, digest in manifest["source"].items():
        require(sha(HERE / name) == digest, "current test source changed: " + name)
    profile = manifest["profile"]
    require(artifact_root == Path(profile["artifacts"]).resolve(), "manifest must use the profile's durable artifact directory")
    cases = policy(profile, manifest["backends"], manifest["workers"])
    commands = Commands(out, time.monotonic() + manifest["timeout"])
    lock = None
    result = dict(passed=False, cases=[], cleanup=dict(passed=False), artifact_path=str(out),
                  matrix_plan=matrix_plan(profile, manifest["backends"], manifest["workers"]))
    def interrupted(*_):
        raise TimeoutError("host matrix signal/deadline")
    handlers = {sig: signal.getsignal(sig) for sig in CANCELLATION_SIGNALS}
    try:
        for sig in handlers:
            signal.signal(sig, interrupted)
        signal.setitimer(signal.ITIMER_REAL, manifest["timeout"])
        lockpath = Path(profile["hardware_lock"])
        require(lockpath.is_file() and not lockpath.is_symlink(), "shared hardware lock missing/nonregular")
        lock = lockpath.open("r+")
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        assets = admit_assets(profile, commands)
        save(out / "asset-descriptors.json", assets)
        def execute(case, record):
            backend, workers = case
            directory = out / f"{backend}-{workers}"
            directory.mkdir()
            remaining = commands.deadline - time.monotonic()
            require(remaining > manifest["case_seconds"], "insufficient remaining matrix deadline")
            count = manifest["case_seconds"]
            current = dict(backend=backend, workers=workers, uuid=str(uuid.uuid4()),
                           expires=time.time() + count, case_seconds=count, boot_seconds=manifest["boot_seconds"],
                           churn_seconds=manifest["churn_seconds"], build=manifest["builds"][backend],
                           test_python=manifest["test_python"], roots=manifest["roots"][backend])
            runner = Case(current, directory, assets)
            record.update(runner.result)
            runner.result = record
            print(f"Running real mlx5 Knot {backend} workers={workers}: {directory}", flush=True)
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
                # Complete restoration, then make a deferred signal fail this
                # case so run_matrix cannot lease hardware for another case.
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
        run_matrix(cases, execute, result["cases"])
        result["traffic_cases_completed"] = sum(bool(c.get("passed")) for c in result["cases"])
        result["unsupported_count_checks"] = [c["guest"]["unsupported_owner_check"] for c in result["cases"]
                                              if "unsupported_owner_check" in c.get("guest", {})]
        checks = result["unsupported_count_checks"]
        required_checks = result["matrix_plan"]["unsupported_count_checks"]
        result["unsupported_count_checks_completed"] = sum(bool(c.get("passed")) for c in checks)
        checked = [dict(backend=c.get("backend"), workers=c.get("workers")) for c in checks]
        result["passed"] = (len(result["cases"]) == len(cases) and all(c["passed"] for c in result["cases"])
                            and checked == required_checks and all(c.get("passed") for c in checks))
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
        result["cleanup"] = dict(passed=not errors and all(c.get("cleanup", {}).get("passed", False) for c in result["cases"]),
                                  errors=errors, hardware_lock_released=lock is None or lock.closed)
        result["passed"] &= result["cleanup"]["passed"]
        save_evidence(out / "matrix.json", result)
    print(json.dumps(result, indent=2))
    return 0 if result["passed"] else 1


def wait_host(argv, timeout):
    proc = None
    pending = []
    signals = (signal.SIGINT, signal.SIGTERM, signal.SIGHUP)
    handlers = {sig: signal.getsignal(sig) for sig in signals}
    def forward(sig, _):
        pending.append(sig)
        if proc is not None and proc.poll() is None:
            proc.send_signal(sig)
    try:
        for sig in signals:
            signal.signal(sig, forward)
        with defer_cancellation():
            proc = subprocess.Popen(argv, cwd=ROOT)
        try:
            code = proc.wait(timeout=timeout)
            return 1 if pending else code
        except BaseException:
            with defer_cancellation():
                proc.terminate()
                proc.wait(timeout=180)
            raise
    finally:
        for sig, handler in handlers.items():
            signal.signal(sig, handler)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--profile", type=Path)
    selection = parser.add_mutually_exclusive_group()
    selection.add_argument("--all", action="store_true")
    selection.add_argument("--backend", choices=BACKENDS, action="append")
    parser.add_argument("--workers", default="1,2")
    parser.add_argument("--require-hardware", action="store_true")
    parser.add_argument("--timeout", type=positive, default=10800)
    parser.add_argument("--case-timeout", type=positive, default=1200)
    parser.add_argument("--boot-timeout", type=positive, default=120)
    parser.add_argument("--build-timeout", type=positive, default=2700)
    parser.add_argument("--churn-timeout", type=positive, default=600)
    parser.add_argument("--artifacts", type=Path, help="must match the profile's durable run artifact directory")
    parser.add_argument("--execute-manifest", type=Path, help=argparse.SUPPRESS)
    args = parser.parse_args()
    if args.execute_manifest:
        return execute_manifest(args.execute_manifest.resolve())
    require(args.profile and (args.all or args.backend), "--profile and --all or --backend are required")
    require(args.require_hardware, "--require-hardware is mandatory; hardware absence is failure")
    require(args.case_timeout > args.boot_timeout + 180, "case deadline must reserve provisioning and cleanup time")
    profile = json.loads(args.profile.read_text())
    selected = list(BACKENDS) if args.all else list(dict.fromkeys(args.backend))
    workers = [int(x) for x in args.workers.split(",")]
    plan = matrix_plan(profile, selected, workers)
    print(json.dumps(dict(matrix_plan=plan)), flush=True)
    # Hardware evidence must survive disposal of this worktree.
    parent = (args.artifacts or Path(profile["artifacts"])).resolve()
    repository = ROOT if parent.is_relative_to(ROOT) else Path(profile["repository_host_root"]).resolve()
    require(parent.is_relative_to(repository), "artifact path outside the repository")
    ignored = subprocess.run(["git", "check-ignore", "--quiet", str(parent)], cwd=repository, timeout=10).returncode
    require(ignored in (0, 1), "cannot establish artifact ignore policy")
    common = Path(subprocess.check_output(["git", "rev-parse", "--path-format=absolute", "--git-common-dir"],
                                         cwd=ROOT, text=True, timeout=10).strip()).resolve()
    artifact_scope(parent, profile, common, ignored == 0)
    parent.mkdir(parents=True, exist_ok=True)
    out = parent / (time.strftime("%Y%m%dT%H%M%SZ", time.gmtime()) + "-" + uuid.uuid4().hex[:12])
    out.mkdir()
    save(out / "request.json", dict(profile=str(args.profile), backends=selected, workers=workers,
                                    matrix_plan=plan, require_hardware=True))
    deadline = time.monotonic() + args.timeout
    try:
        subprocess.run(["sudo", "-n", "true"], check=True, timeout=10)
        builds = {backend: build(backend, deadline, args.build_timeout) for backend in selected}
        tools = json.loads(subprocess.check_output(NIX + ["build", "--no-link", "--json", ".#benchmarks.knot.tests.vmTools"],
                                                   cwd=ROOT, text=True, timeout=args.build_timeout))[0]["outputs"]["out"]
        if isinstance(tools, dict):
            tools = tools["path"]
        manifest = dict(profile=profile, artifact_root=str(parent), backends=selected, workers=workers, builds=builds,
                        test_python=tools + "/bin/knot-test-python", timeout=max(1, int(deadline - time.monotonic())),
                        expires=time.time() + max(1, deadline - time.monotonic()), case_seconds=args.case_timeout,
                        boot_seconds=args.boot_timeout, churn_seconds=args.churn_timeout,
                        source={name: sha(HERE / name) for name in set(STAGED) | {p.name for p in HERE.glob("mlx5_*.py")}},
                        roots={b: list(dict.fromkeys([builds[b]["output"], tools, builds[b]["custom_dpdk"]] +
                                ([builds[b]["backendLibs"]] if builds[b]["backendLibs"] else []))) for b in selected})
        path = out / "run-manifest.json"
        save(path, manifest)
        print(f"Knot mlx5 artifacts: {out}", flush=True)
        # The implementation being executed is checked-in-path source, never an
        # import or invocation of the ignored reference harness.
        return wait_host(["sudo", "-n", "python3", "-B", str(HERE / "mlx5_vm.py"),
                          "--execute-manifest", str(path)], manifest["timeout"] + 180)
    except BaseException as error:
        save(out / "admission-failure.json", dict(passed=False, error=str(error), traceback=traceback.format_exc()))
        print(f"FAIL admission: {error}; artifacts: {out}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (Failure, ValueError, OSError, subprocess.SubprocessError) as error:
        print(f"FAIL mlx5 admission: {error}", file=sys.stderr)
        raise SystemExit(1)
