#!/usr/bin/env python3
"""Provision and validate one fresh Knot VM; identity guard precedes mutations."""
import argparse
import json
import os
from pathlib import Path
import re
import signal
import socket
import stat
import subprocess
import tarfile
import time
import traceback

from evalsync.manager import ExperimentManager
from evalsync.proto.sync_pb2 import ServiceState
from mlx5_backends import MODULE_HASHES, PCI, configure, roles
from mlx5_common import (CANCELLATION_SIGNALS, Commands, defer_cancellation, require,
                         save, save_evidence, sha, signal_exact, verify_vm)

HERE = Path(__file__).resolve().parent


def guard(m):
    verify_vm(m, dict(uuid=Path("/sys/class/dmi/id/product_uuid").read_text().strip(),
                      boot_id=Path("/proc/sys/kernel/random/boot_id").read_text().strip(),
                      virtualization=subprocess.check_output(["systemd-detect-virt"], text=True, timeout=5).strip(),
                      uid=os.geteuid()))
    require(time.time() < m["expires"], "guest manifest expired")
    require(str(HERE) == m["guest_directory"], "wrong guest staging directory")
    for name, digest in m["staged"].items():
        require(sha(HERE / name) == digest, f"staged file changed: {name}")


def net_sockets(pid):
    inet = set()
    for table in ("tcp", "tcp6", "udp", "udp6", "raw", "raw6"):
        for line in Path(f"/proc/{pid}/net/{table}").read_text().splitlines()[1:]:
            fields = line.split()
            inet.add("socket:[" + fields[9] + "]")
    result = []
    for descriptor in Path(f"/proc/{pid}/fd").iterdir():
        try:
            target = os.readlink(descriptor)
            if target in inet:
                result.append(target)
        except FileNotFoundError:
            pass
    return sorted(result)


class Guest:
    def __init__(self, manifest):
        self.m = manifest
        guard(manifest)
        self.out = HERE / "output"
        self.out.mkdir()
        self.cmd = Commands(self.out, time.monotonic() + manifest["case_seconds"])
        self.namespaces = {}
        self.modules = []
        self.mounts = []
        self.huge = {}
        self.huge_files = {}
        self.backend, self.workers = manifest["backend"], manifest["workers"]
        self.peer = "knot-peer-" + manifest["uuid"].replace("-", "")[:12]
        self.discovery = "knot-mtcp-" + manifest["uuid"].replace("-", "")[:12]
        self.result = dict(passed=False, backend=self.backend, workers=self.workers,
                           build=manifest["build"], uuid=manifest["uuid"], boot_id=manifest["boot_id"])

    def call(self, argv, seconds=30, check=True):
        guard(self.m)
        return self.cmd.output(argv, seconds=seconds, check=check)[1]

    def namespace(self, name):
        path = Path("/run/netns") / name
        require(not path.exists(), "namespace already exists")
        self.call(["ip", "netns", "add", name])
        self.namespaces[name] = path.stat().st_ino

    def platform(self):
        require(os.uname().release == "6.8.0-142-generic", "guest kernel/module ABI mismatch")
        require(set(range(17)) <= set(os.sched_getaffinity(0)), "17 guest CPUs required")
        os.sched_setaffinity(0, {16})
        # Only data-VF modules from the pinned asset archive may be installed.
        archive = HERE / "rdma-kernel-modules.tar"
        require(sha(archive) == MODULE_HASHES[archive.name], "RDMA archive mismatch")
        with tarfile.open(archive) as bundle:
            seen = set()
            for item in bundle:
                relative = Path(item.name)
                require(item.isfile() and item.name not in seen and not relative.is_absolute()
                        and ".." not in relative.parts and item.name.startswith("lib/modules/6.8.0-142-generic/kernel/")
                        and item.name.endswith(".ko.zst") and item.size < 16 * 1024 * 1024,
                        "unsafe RDMA module member")
                seen.add(item.name)
                destination = Path("/") / relative
                data = bundle.extractfile(item).read()
                if destination.exists():
                    require(destination.is_file() and destination.read_bytes() == data, "existing module differs")
                else:
                    destination.parent.mkdir(parents=True, exist_ok=True)
                    destination.write_bytes(data)
                    destination.chmod(0o644)
        self.call(["depmod", "-a"])
        for module in ("mlx5_core", "mlx5_ib", "ib_uverbs"):
            self.call(["modprobe", module])
        self.call(["udevadm", "settle", "--timeout=10"])
        hardware = {}
        for pci, expected, mac in [(PCI, "enp0s3", "52:54:00:51:00:01"),
                                   ("0000:00:04.0", "enp0s4", "52:54:00:51:00:02")]:
            device = Path("/sys/bus/pci/devices") / pci
            require((device / "driver").resolve().name == "mlx5_core", "guest VF must stay mlx5_core-bound")
            require((device / "vendor").read_text().strip() == "0x15b3", "guest VF vendor mismatch")
            require((device / "device").read_text().strip() == "0x1018", "guest VF PCI device mismatch")
            names = list((device / "net").iterdir())
            require(len(names) == 1, "one VF netdev required")
            nic = names[0].name
            self.call(["ip", "link", "set", nic, "down"])
            if nic != expected:
                self.call(["ip", "link", "set", nic, "name", expected])
            require(Path(f"/sys/class/net/{expected}/address").read_text().strip() == mac, "VF MAC mismatch")
            self.call(["ip", "addr", "flush", "dev", expected])
            Path(f"/proc/sys/net/ipv6/conf/{expected}/disable_ipv6").write_text("1\n")
            hardware[pci] = dict(driver="mlx5_core", vendor="0x15b3", device="0x1018", interface=expected, mac=mac)
        self.result["hardware"] = hardware
        self.call(["ethtool", "-L", "enp0s3", "combined", str(self.workers)])
        if self.backend == "gvisor":
            # AF_PACKET receives wire frames; Netstack rejects aggregation.
            self.call(["ethtool", "-K", "enp0s3", "tso", "off", "gso", "off", "gro", "off", "lro", "off"])
            features = self.call(["ethtool", "-k", "enp0s3"])
            for feature in ("tcp-segmentation-offload", "generic-segmentation-offload",
                            "generic-receive-offload", "large-receive-offload"):
                require(re.search(r"^" + feature + r": off(?: \[fixed\])?$", features, re.M),
                        "gvisor server offload not disabled: " + feature)
        self.namespace(self.peer)
        self.call(["ip", "link", "set", "enp0s4", "netns", self.peer])
        peer = ["ip", "netns", "exec", self.peer]
        self.call(peer + ["ethtool", "-L", "enp0s4", "combined", "7"])
        self.call(peer + ["ethtool", "-K", "enp0s4", "tso", "off", "gso", "off", "gro", "off", "tx", "off"])
        features = self.call(peer + ["ethtool", "-k", "enp0s4"])
        for feature in ("tcp-segmentation-offload", "generic-segmentation-offload", "generic-receive-offload", "tx-checksumming"):
            require(re.search(r"^" + feature + r": off(?: \[fixed\])?$", features, re.M), "peer offload remained enabled")
        self.call(peer + ["ip", "addr", "add", "198.18.0.2/24", "dev", "enp0s4"])
        self.call(peer + ["ip", "link", "set", "enp0s4", "up"])
        self.call(peer + ["ip", "link", "set", "lo", "up"])
        self.call(["ip", "link", "set", "enp0s3", "up"])
        # Connectivity is established using Linux before native IP ownership, and
        # removed before launching any userspace stack or its native daemon.
        self.call(["ip", "addr", "add", "198.18.0.1/24", "dev", "enp0s3"])
        self.call(peer + ["ping", "-c", "2", "-W", "2", "198.18.0.1"])
        if self.backend != "linux":
            self.call(["ip", "addr", "del", "198.18.0.1/24", "dev", "enp0s3"])
        if self.backend not in ("linux", "gvisor"):
            require(list(Path("/dev/infiniband").glob("uverbs*")), "RDMA userspace verbs missing")
            for size, count, mount in [(2048, 4096, "/dev/hugepages"),
                    *([(1048576, 8 if self.backend == "tas" else 2, "/dev/hugepages1G")]
                      if self.backend in ("ix", "mtcp", "tas") else [])]:
                path = Path(f"/sys/kernel/mm/hugepages/hugepages-{size}kB/nr_hugepages")
                self.huge[str(path)] = path.read_text()
                path.write_text(str(count) + "\n")
                require(int(path.read_text()) == count, "guest hugepage allocation failed")
                root = Path(mount)
                root.mkdir(exist_ok=True)
                self.huge_files[mount] = set(p.name for p in root.iterdir())
                if not root.is_mount():
                    self.call(["mount", "-t", "hugetlbfs", "-o", f"pagesize={size}K", "none", mount])
                    self.mounts.append(mount)
        if self.backend == "mtcp":
            self.namespace(self.discovery)
            for tail in [["link", "set", "lo", "up"], ["link", "add", "data0", "type", "dummy"],
                         ["link", "set", "data0", "address", "52:54:00:51:00:01"],
                         ["addr", "add", "198.18.0.1/24", "dev", "data0"], ["link", "set", "data0", "up"]]:
                self.call(["ip", "-n", self.discovery] + tail)
            self.call(["ip", "link", "set", "enp0s3", "netns", self.discovery])
            # Moving a netdev resets its per-interface IPv6 configuration in the
            # destination namespace. Disable autoconfiguration before link-up.
            self.call(["ip", "netns", "exec", self.discovery, "sysctl", "-w",
                       "net.ipv6.conf.enp0s3.disable_ipv6=1"])
            self.call(["ip", "-n", self.discovery, "addr", "flush", "dev", "enp0s3"])
            self.call(["ip", "-n", self.discovery, "link", "set", "enp0s3", "up"])
            addresses = json.loads(self.call(["ip", "-n", self.discovery, "-j", "addr", "show", "dev", "enp0s3"]))
            require(not any(n.get("addr_info") for n in addresses), "native server VF has a kernel IP")
        if self.backend == "caladan":
            proof = json.loads((HERE / "ksched-proof.json").read_text())
            require(proof["kernel"] == os.uname().release, "Caladan kernel mismatch")
            source = Path(self.m["build"]["backendLibs"]) / "share/caladan/ksched"
            for name, digest in proof["source_sha256"].items():
                require(sha(source / name) == digest, "Caladan source identity mismatch: " + name)
            for name in ("fake_idle", "ksched"):
                module = HERE / (name + ".ko")
                require(not Path("/sys/module", name).exists(), "preloaded Caladan module")
                require(sha(module) == proof["modules"][name]["sha256"], "Caladan module identity mismatch")
                require(self.call(["modinfo", "-F", "vermagic", str(module)]).strip() == proof["modules"][name]["vermagic"],
                        "Caladan module ABI mismatch")
                self.call(["insmod", str(module), *(["enable_pmu=0", "nouintr=1"] if name == "ksched" else [])])
                self.modules.append(name)
            dev = Path("/dev/ksched")
            if not dev.exists():
                os.mknod(dev, stat.S_IFCHR | 0o600, os.makedev(280, 0))
            require(stat.S_ISCHR(dev.stat().st_mode) and dev.stat().st_rdev == os.makedev(280, 0), "KSCHED device mismatch")
            self.call(["sysctl", "-w", "vm.max_map_count=16777216", "kernel.shm_rmid_forced=1"])

    def data_evidence(self, pid):
        prefix = ["ip", "netns", "exec", self.discovery] if self.backend == "mtcp" else []
        addresses = json.loads(self.call(prefix + ["ip", "-j", "addr", "show", "dev", "enp0s3"]))
        sockets = net_sockets(pid)
        if self.backend == "linux":
            require(len(sockets) == self.workers, "Linux did not create one kernel listener per owner")
        else:
            require(not any(n.get("addr_info") for n in addresses), "native server VF has a kernel IP")
            require(not sockets, "userspace server owns Linux INET sockets")
        return dict(addresses=addresses, kernel_inet_descriptors=sockets,
                    tasks=[dict(tid=int(p.name), affinity=sorted(os.sched_getaffinity(int(p.name))))
                           for p in Path(f"/proc/{pid}/task").iterdir()])

    def counters(self):
        # mlx5 ethtool counters include PMD traffic that bypasses kernel netdev
        # accounting; the kernel peer also provides independent RX/TX evidence.
        text = self.call(["ip", "netns", "exec", self.peer, "ethtool", "-S", "enp0s4"])
        return {key: int(value) for key, value in re.findall(r"^\s+([\w]+):\s*(\d+)\s*$", text, re.M)
                if "packets" in key or "bytes" in key}

    def reject_unsupported_owners(self, argv, env):
        # Reuse the configuration and native arguments that just served real
        # traffic. Only the application group count changes; EAL stays at one.
        rejected = argv.copy()
        rejected[rejected.index("--workers") + 1] = "2"
        proc, log = self.cmd.start(rejected, "unsupported-owners", env=env)
        code = self.cmd.wait(proc, 30)
        text = log.read_text(errors="replace")
        diagnostic = "Knot worker lifecycle failed: start/join=-22 network=0"
        evidence = dict(backend=self.backend, workers=2, passed=False, returncode=code,
                        expected_diagnostic=diagnostic, argv=rejected, log=str(log),
                        executable_sha256=self.m["build"]["executable_sha256"],
                        config_sha256=sha(Path(argv[argv.index("--config") + 1])))
        self.result["unsupported_owner_check"] = evidence
        require(code > 0 and diagnostic in text.splitlines() and " ready" not in text,
                "unsupported owner count did not fail with native group-count EINVAL")
        evidence["passed"] = True

    def run(self):
        self.platform()
        build = self.m["build"]
        executable = Path(build["executable"])
        require(sha(executable) == build["executable_sha256"], "guest ELF hash mismatch")
        info = json.loads((Path(build["output"]) / "share/knot/build.json").read_text())
        for key in ("backend", "backendLibs", "custom_dpdk", "version", "release_sha256"):
            require(info[key] == build[key], "guest installed build identity mismatch: " + key)
        self.result["installed_build"] = info
        defaults = self.out / "defaults.zone"
        defaults.write_text("$ORIGIN defaults.test.\n@ IN SOA ns hostmaster 1 3600 600 86400 60\n@ IN NS ns\n"
                            "ns IN A 203.0.113.53\nwww IN A 203.0.113.90\nwww IN TXT \"skip this record\"\n"
                            "explicit 123 IN A 203.0.113.123\n")
        zone = self.out / "example.zone"
        zone.write_bytes((HERE / "fixtures/example.test.zone").read_bytes() + "".join(
            f'bulk IN TXT "{i:03d}{"x" * 200}"\n' for i in range(192)).encode())
        config = self.out / "knot.conf"
        config.write_text(f"database:\n  storage: {self.out}\ntemplate:\n  - id: defaults\n"
                          "    default-ttl: 90\n    zonefile-skip: [TXT]\nzone:\n" +
                          f"  - domain: example.test\n    file: {zone}\n"
                          f"  - domain: other.invalid\n    file: {HERE}/fixtures/other.invalid.zone\n"
                          f"  - domain: defaults.test\n    template: defaults\n    file: {defaults}\n")
        env = {k: v for k, v in os.environ.items() if not k.startswith(("EVALSYNC_", "LD_", "GVISOR_", "VCL_"))
               and k not in ("LIBOS", "CONFIG_PATH")}
        extra_env, extra, daemon_args = configure(self.backend, self.workers, self.out, build)
        cpu = roles(self.backend, self.workers)
        if daemon_args:
            daemon_cpus = sorted(set(cpu["helper"] + (cpu["target"] if self.backend == "caladan" else [])))
            daemon, log = self.cmd.start(["taskset", "-c", ",".join(map(str, daemon_cpus)), *daemon_args], "daemon", env=env)
            end = min(self.cmd.deadline, time.monotonic() + 60)
            while True:
                require(daemon.poll() is None and time.monotonic() < end, "native daemon readiness failed")
                text = log.read_text(errors="replace")
                if self.backend == "vpp":
                    ready = (self.out / "cli.sock").exists() and Path("/run/vpp/app_ns_sockets/default").exists()
                elif self.backend == "tas":
                    info = Path("/dev/shm/tas_info")
                    ready = (len(re.findall(r"^fast_thread=\d+$", text, re.M)) == self.workers
                             and info.is_file() and bool(int.from_bytes(info.read_bytes()[:8], "little") & 1))
                else:
                    ready = "running dataplane" in text
                if ready:
                    break
                time.sleep(0.1)
            if self.backend == "vpp":
                for command in ("set interface state native0 up", "set interface ip address native0 198.18.0.1/24"):
                    reply = self.call([build["backendLibs"] + "/bin/vppctl", "-s", str(self.out / "cli.sock"), *command.split()])
                    require(not re.search("unknown input|not found|error:", reply, re.I), "VPP CLI failed")
        experiment = "knot-vf-" + self.m["uuid"]
        manager = ExperimentManager(experiment, 1)
        try:
            prefix = ["ip", "netns", "exec", self.discovery] if self.backend == "mtcp" else []
            argv = [*prefix, "taskset", "-c", ",".join(map(str, cpu["target"])), str(executable),
                    "--config", str(config), "--address", "198.18.0.1", "--port", "5353",
                    "--workers", str(self.workers), "--idle-ms", "700", "--max-clients", "16"]
            if extra:
                argv += ["--", *extra]
            proc, log = self.cmd.start(argv, "server", env={**env, **extra_env,
                    "EVALSYNC_EXPERIMENT_ID": experiment, "EVALSYNC_CLIENT_ID": "knot"})
            manager.wait_for_all_measuring(timeout=60)
            require(manager.all_workers_entered_measurement() and proc.poll() is None, "evalsync readiness failed")
            marker = f"backend={self.backend} workers={self.workers} ready"
            end = time.monotonic() + 5
            while marker not in log.read_text(errors="replace"):
                require(proc.poll() is None and time.monotonic() < end, "all-owner readiness evidence missing")
                time.sleep(0.05)
            self.result["owners"] = dict(requested=self.workers, ready=self.workers, evidence=marker, cpu_roles=cpu)
            self.result["network_before"] = self.data_evidence(proc.pid)
            self.result["vf_before"] = self.counters()
            churn = 65536 * self.workers + 1024 if self.backend == "seastar" else 0
            client, _ = self.cmd.start(["ip", "netns", "exec", self.peer, "taskset", "-c", "9-15",
                    self.m["test_python"], str(HERE / "mlx5_client.py"), "--workers", str(self.workers),
                    "--output", str(self.out / "client.json"), "--churn", str(churn),
                    "--churn-seconds", str(self.m["churn_seconds"])], "client", env=env)
            require(self.cmd.wait(client, self.m["churn_seconds"] + 120 if churn else 120) == 0, "VF DNS protocol client failed")
            self.result["client"] = json.loads((self.out / "client.json").read_text())
            require(self.result["client"]["passed"], "DNS validation did not pass")
            if churn:
                require(self.result["client"]["churn_completed_valid_replies"] >= churn
                        and self.result["client"]["churn_errors"] == 0, "Seastar churn incomplete")
            # Drain the bounded output-deadline case before checking kernel fds.
            time.sleep(1)
            self.result["network_after"] = self.data_evidence(proc.pid)
            after = self.counters()
            before = self.result["vf_before"]
            delta = {k: after[k] - before[k] for k in before}
            require(all(v >= 0 for v in delta.values()), "VF counter reset")
            for direction in ("rx", "tx"):
                require(any(direction in k and "packets" in k and v > 0 for k, v in delta.items()),
                        "no data VF " + direction + " packet delta")
            self.result["vf_counter_delta"] = delta
            owner = next(o for p, o in self.cmd.owned if p is proc)
            signal_exact(owner, signal.SIGINT if self.workers == 2 else signal.SIGTERM)
            require(self.cmd.wait(proc, 20) == 0, "Knot graceful shutdown failed")
            manager.wait_for_end_of_all_workers(timeout=5)
            require(manager.connected_workers.get("knot") == ServiceState.DONE
                    and "knot" in manager.measurement_done_workers, "evalsync end/stop missing")
            self.result["evalsync"] = dict(measurement_started=True, measurement_ended=True, done=True)
            if self.backend == "linux":
                with socket.socket() as released:
                    released.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                    released.bind(("198.18.0.1", 5353))
                    released.listen()
            if self.backend in ("fstack", "demikernel"):
                self.reject_unsupported_owners(argv, {**env, **extra_env})
            self.result["passed"] = True
        finally:
            manager.cleanup()

    def cleanup_modules(self):
        evidence = self.result.setdefault("module_cleanup", [])
        for name in reversed(self.modules.copy()):
            guard(self.m)
            require(self.backend == "caladan" and name in ("ksched", "fake_idle"),
                    "unexpected owned guest module")
            module = Path("/sys/module") / name
            record = dict(name=name, removed=False)
            evidence.append(record)
            if module.exists():
                if name == "fake_idle":
                    require(not Path("/sys/module/ksched").exists(), "ksched remains before fake_idle unregister")
                    hook = Path("/sys/fake_idle/unload")
                    state = hook.read_text().strip()
                    record["unload_before"] = state
                    require(state in ("loaded", "unloaded"), "unexpected fake_idle unload state")
                    if state == "loaded":
                        guard(self.m)
                        require(hook.write_text("1\n") == 2, "fake_idle unregister write incomplete")
                    guard(self.m)
                    record["unload_after"] = hook.read_text().strip()
                    require(record["unload_after"] == "unloaded", "fake_idle unregister unconfirmed")
                guard(self.m)
                self.cmd.run(["rmmod", name])
                require(not module.exists(), "guest module removal unconfirmed: " + name)
            record["removed"] = True
            self.modules.remove(name)

    def cleanup(self):
        errors = []
        processes_stopped = False
        # Cleanup gets its own finite envelope after a failed or expired case.
        self.cmd.deadline = time.monotonic() + 45
        try:
            self.cmd.cleanup()
            processes_stopped = True
        except Exception as error:
            errors.append(str(error))
        for name, inode in reversed(list(self.namespaces.items())):
            try:
                path = Path("/run/netns") / name
                require(path.stat().st_ino == inode, "guest namespace identity changed")
                require(not self.cmd.output(["ip", "netns", "pids", name])[1].strip(), "unowned namespace residents")
                self.cmd.run(["ip", "netns", "del", name])
                require(not path.exists(), "namespace remains")
            except Exception as error:
                errors.append(str(error))
        if processes_stopped:
            try:
                self.cleanup_modules()
            except Exception as error:
                errors.append(str(error))
        for mount, before in self.huge_files.items():
            try:
                for path in Path(mount).iterdir():
                    if path.name not in before:
                        require(path.is_file() and not path.is_symlink(), "unexpected guest hugepage object")
                        path.unlink()
            except Exception as error:
                errors.append(str(error))
        for mount in reversed(self.mounts):
            try:
                self.cmd.run(["umount", mount])
            except Exception as error:
                errors.append(str(error))
        for path, before in self.huge.items():
            try:
                Path(path).write_text(before)
                require(Path(path).read_text() == before, "guest hugepages not restored")
            except Exception as error:
                errors.append(str(error))
        try:
            self.cmd.cleanup()
        except Exception as error:
            errors.append(str(error))
        self.result["cleanup"] = dict(passed=not errors, errors=errors)
        self.result["passed"] &= not errors
        save(self.out / "guest-result.json", self.result)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--manifest", required=True, type=Path)
    args = parser.parse_args()
    manifest = json.loads(args.manifest.read_text())
    guest = Guest(manifest)
    def interrupted(*_):
        raise TimeoutError("guest case interrupted/deadline")
    handlers = {sig: signal.getsignal(sig) for sig in CANCELLATION_SIGNALS}
    try:
        for sig in handlers:
            signal.signal(sig, interrupted)
        signal.setitimer(signal.ITIMER_REAL, manifest["case_seconds"])
        try:
            guest.run()
        except BaseException as error:
            guest.result.update(passed=False, error=str(error), traceback=traceback.format_exc())
        finally:
            signal.setitimer(signal.ITIMER_REAL, 0)
            finished = False
            try:
                with defer_cancellation():
                    guest.cleanup()
                    finished = True
            except BaseException as error:
                guest.result.update(passed=False, finalization_error=str(error))
                if not finished:
                    guest.result["cleanup"] = dict(passed=False, unconfirmed=True, errors=[str(error)])
            save_evidence(guest.out / "guest-result.json", guest.result)
    finally:
        for sig, handler in handlers.items():
            signal.signal(sig, handler)
    return 0 if guest.result["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
