#!/usr/bin/env python3
"""Linux-only, bounded real EAL + NVMe/TCP smoke; no hugepages or PCI access.

Run: python3 result/libexec/spdk/runtime_smoke.py [--startup-only] [--evalsync]
--evalsync additionally needs the monorepo evalsync Python package in this interpreter.
--ntcp-loopback (the ntcp variant): the target on ntcp's in-process loopback-pair link, one owner
per reactor, started and stopped; it must exit 0 with every owner finished in ntcp's status file.
"""
import argparse
import json
import os
from pathlib import Path
import shutil
import signal
import socket
import subprocess
import tempfile
import time
import uuid


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def rpc(path, method, params=None, expect_error=False):
    with socket.socket(socket.AF_UNIX) as sock:
        sock.settimeout(5)
        sock.connect(str(path))
        request = {"jsonrpc": "2.0", "id": 1, "method": method}
        if params is not None:
            request["params"] = params
        sock.sendall(json.dumps(request).encode() + b"\n")
        data = b""
        while True:
            chunk = sock.recv(65536)
            require(chunk, "RPC connection closed")
            data += chunk
            try:
                response = json.loads(data)
                break
            except json.JSONDecodeError:
                continue
        if expect_error is None:
            return response  # Concurrent requests can legitimately win or lose admission.
        require(("error" in response) == expect_error, str(response))
        return response["error" if expect_error else "result"]


def concurrent_deletes(path, nqn, count=8):
    # Pipeline real requests in one write: dispatch them before an asynchronous
    # deletion completes, rather than depending on Python thread scheduling.
    requests = [{"jsonrpc": "2.0", "id": i, "method": "nvmf_delete_subsystem",
                 "params": {"nqn": nqn}} for i in range(count)]
    with socket.socket(socket.AF_UNIX) as sock:
        sock.settimeout(5)
        sock.connect(str(path))
        sock.sendall(b"".join(json.dumps(request).encode() + b"\n" for request in requests))
        replies, data = [], ""
        decoder = json.JSONDecoder()
        while len(replies) < count:
            chunk = sock.recv(65536)
            require(chunk, "RPC connection closed during duplicate deletes")
            data += chunk.decode()
            while data.strip():
                data = data.lstrip()
                try:
                    reply, end = decoder.raw_decode(data)
                except json.JSONDecodeError:
                    break
                replies.append(reply)
                data = data[end:]
        require(sorted(reply["id"] for reply in replies) == list(range(count)),
                f"unexpected duplicate-delete response IDs: {replies}")
        return replies


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--startup-only", action="store_true")
    parser.add_argument("--evalsync", action="store_true")
    parser.add_argument("--external-eal", action="store_true",
                        help="initialize shared DPDK before the real target main/mux")
    parser.add_argument("--ntcp-loopback", action="store_true",
                        help="ntcp variant: owners on ntcp's loopback-pair link; startup and shutdown only")
    parser.add_argument("--cores", type=int, choices=range(1, 9), default=2)
    parser.add_argument("--log-dir", type=Path, help="retain logs/config/stats here")
    parser.add_argument("--bin-dir", type=Path,
                        default=Path(__file__).resolve().parents[2] / "bin")
    args = parser.parse_args()
    args.bin_dir = args.bin_dir.resolve()
    # Nothing outside the process reaches ntcp's loopback-pair address.
    args.startup_only |= args.ntcp_loopback
    # Map small logical core IDs to allowed CPUs, including physical IDs >127.
    cpus = sorted(os.sched_getaffinity(0))[:args.cores]
    require(len(cpus) == args.cores, "not enough allowed CPUs; explicitly use --cores 1 if needed")
    lcores = ",".join(f"{i}@{cpu}" for i, cpu in enumerate(cpus))
    helpers = args.bin_dir.parent / "libexec" / "spdk"
    experiment = "spdk-smoke-" + uuid.uuid4().hex
    manager = None
    if args.evalsync:
        from evalsync.manager import ExperimentManager
        from evalsync.proto.sync_pb2 import ServiceState
        manager = ExperimentManager(experiment, 1 if args.startup_only else 3)
    processes = []
    logs = []
    env = {k: v for k, v in os.environ.items() if not k.startswith("EVALSYNC_")}

    def ready(worker):
        if manager:
            manager.wait_for_workers([worker], timeout=10)
            require(manager.connected_workers.get(worker) == ServiceState.READY,
                    f"evalsync READY missing: {worker}")

    with tempfile.TemporaryDirectory(prefix="spdk-smoke-") as directory:
        tmp = Path(directory)

        def launch(name, argv, coordinated=True):
            log = (tmp / (name + ".log")).open("w+")
            logs.append(log)
            worker_env = dict(env)
            if manager and coordinated:
                worker_env.update(EVALSYNC_EXPERIMENT_ID=experiment,
                                  EVALSYNC_CLIENT_ID=name, EVALSYNC_VERBOSE="1")
            proc = subprocess.Popen([str(args.bin_dir / argv[0]), *argv[1:]],
                                    env=worker_env, stdout=log, stderr=subprocess.STDOUT)
            processes.append(proc)
            return proc, log

        try:
            if args.ntcp_loopback:
                address, port = "198.18.0.1", 4420
                status = tmp / "ntcp-status.json"
                (tmp / "ntcp.json").write_text(json.dumps({
                    "io": "loopback-pair", "address": address, "owners": args.cores,
                    "peer": "198.18.0.2", "prefix_len": 24, "mtu": 1500, "max_connections": 64,
                    "status": str(status)}))
                env["NTCP_MUX_CONFIG"] = str(tmp / "ntcp.json")
            else:
                address = "127.0.0.1"
                with socket.socket() as reservation:
                    reservation.bind((address, 0))
                    port = reservation.getsockname()[1]
            nqn = "nqn.2016-06.io.spdk:stackbench-smoke"
            def call(method, **params):
                return {"method": method, "params": params}
            config = {"subsystems": [
                {"subsystem": "iobuf", "config": [call("iobuf_set_options", small_pool_count=1024 * args.cores, large_pool_count=128 * args.cores)]},
                {"subsystem": "sock", "config": [call("sock_set_default_impl", impl_name="utcp")]},
                {"subsystem": "bdev", "config": [call("bdev_malloc_create", name="Malloc0", num_blocks=8192, block_size=512)]},
                {"subsystem": "nvmf", "config": [
                    call("nvmf_create_transport", trtype="TCP", max_queue_depth=32,
                         max_io_qpairs_per_ctrlr=args.cores, num_shared_buffers=128),
                    call("nvmf_create_subsystem", nqn=nqn, serial_number="STACKBENCHSMOKE", allow_any_host=True),
                    call("nvmf_subsystem_add_ns", nqn=nqn, namespace={"bdev_name": "Malloc0"}),
                    call("nvmf_subsystem_add_listener", nqn=nqn, listen_address={
                        "trtype": "TCP", "adrfam": "IPv4", "traddr": address, "trsvcid": str(port)})]}]}
            (tmp / "config.json").write_text(json.dumps(config))
            target_program = str(helpers / "spdk_external_eal") if args.external_eal else "nvmf_tgt_userspace"
            target, log = launch("target", [target_program, "--no-pci", "--mem-size", str(max(256, 128 + 64 * args.cores)),
                "--lcores", lcores, "--env-context=--no-huge --legacy-mem", "--iova-mode", "va", "--num-trace-entries", "0",
                "--disable-cpumask-locks", "--rpc-socket", str(tmp / "rpc.sock"), "--config", str(tmp / "config.json"),
                *(["--owners", str(args.cores)] if args.ntcp_loopback else [])])
            deadline = time.monotonic() + 20
            while True:
                log.seek(0)
                if "bench ready." in log.read():
                    break
                require(target.poll() is None, "target exited before readiness")
                require(time.monotonic() < deadline, "target readiness timeout")
                time.sleep(0.05)
            ready("target")
            require(rpc(tmp / "rpc.sock", "nvmf_get_subsystems"), "target has no NVMe subsystems")
            if args.ntcp_loopback:
                members = json.loads(status.read_text())["members"][:args.cores]
                require(all(m["state"] == "running" and port in m["listening"] for m in members),
                        f"not every ntcp owner runs and listens on {port}: {members}")
            if not args.startup_only:
                address = {"trtype": "TCP", "adrfam": "IPv4", "traddr": "127.0.0.1",
                           "trsvcid": str(port)}
                listener = {"nqn": nqn, "listen_address": address}
                # Completion must mean every owner has closed: immediately
                # rebind the same address, then exercise it with real NVMe I/O.
                rpc(tmp / "rpc.sock", "nvmf_subsystem_remove_listener", listener)
                rpc(tmp / "rpc.sock", "nvmf_subsystem_add_listener", listener)
                # A failed bind must not leave a transport listener/ref behind.
                with socket.socket() as blocker:
                    blocker.bind(("127.0.0.1", 0))
                    blocker.listen(1)
                    retry = {"nqn": nqn, "listen_address": dict(
                        address, trsvcid=str(blocker.getsockname()[1]))}
                    rpc(tmp / "rpc.sock", "nvmf_subsystem_add_listener", retry, expect_error=True)
                rpc(tmp / "rpc.sock", "nvmf_subsystem_add_listener", retry)
                with socket.create_connection(
                        ("127.0.0.1", int(retry["listen_address"]["trsvcid"])), timeout=5):
                    pass  # A stale refcount without a real listener must fail here.
                rpc(tmp / "rpc.sock", "nvmf_subsystem_remove_listener", retry)
                # Removing one association must not close a shared listener.
                shared_nqn = nqn + "-shared"
                rpc(tmp / "rpc.sock", "nvmf_create_subsystem",
                    {"nqn": shared_nqn, "serial_number": "LISTENERREF", "allow_any_host": True})
                shared = {"nqn": shared_nqn, "listen_address": address}
                rpc(tmp / "rpc.sock", "nvmf_subsystem_add_listener", shared)
                rpc(tmp / "rpc.sock", "nvmf_delete_subsystem", {"nqn": shared_nqn})
                with socket.create_connection(("127.0.0.1", port), timeout=5):
                    pass  # Deleting a shared association must retain the listener.
                # Delete WITH listeners attached: success must await every reference
                # release/owner close. No sleep or retry may hide an early response.
                rpc(tmp / "rpc.sock", "nvmf_subsystem_add_listener", retry)
                rpc(tmp / "rpc.sock", "nvmf_delete_subsystem", {"nqn": nqn})
                rpc(tmp / "rpc.sock", "nvmf_create_subsystem",
                    {"nqn": nqn, "serial_number": "STACKBENCHSMOKE", "allow_any_host": True})
                rpc(tmp / "rpc.sock", "nvmf_subsystem_add_listener", listener)
                rpc(tmp / "rpc.sock", "nvmf_subsystem_add_listener", retry)
                rpc(tmp / "rpc.sock", "nvmf_subsystem_remove_listener", retry)
                rpc(tmp / "rpc.sock", "nvmf_subsystem_add_ns",
                    {"nqn": nqn, "namespace": {"bdev_name": "Malloc0"}})
                # Overlap real RPC requests with asynchronous deletion. Wait for
                # all replies before reusing the NQN, keeping the survivor live.
                admission_rejections = 0
                for _ in range(8):
                    rpc(tmp / "rpc.sock", "nvmf_create_subsystem",
                        {"nqn": shared_nqn, "serial_number": "DELETE RACE", "allow_any_host": True})
                    rpc(tmp / "rpc.sock", "nvmf_subsystem_add_listener", shared)
                    replies = concurrent_deletes(tmp / "rpc.sock", shared_nqn)
                    require(sum(reply.get("result") is True for reply in replies) == 1,
                            f"duplicate deletion succeeded or no deletion completed: {replies}")
                    require(sum("error" in reply for reply in replies) == 7,
                            f"missing duplicate-delete errors: {replies}")
                    admission_rejections += sum(
                        reply.get("error", {}).get("message") == "Subsystem deletion already in progress"
                        for reply in replies)
                    with socket.create_connection(("127.0.0.1", port), timeout=5):
                        pass  # Duplicate deletion must not consume the survivor's ref.
                require(admission_rejections > 0,
                        "duplicate-delete requests never overlapped deletion admission")
                # The surviving subsystem is NOT recreated: real NVMe I/O below
                # must still work through its original shared listener reference.
                print("NVMe/TCP listener add/remove, failed-bind rollback, shared refcount, "
                      "delete/recreate/rebind and concurrent duplicate-delete: PASS")
                rejected, rejected_log = launch("unsupported-zcopy", ["spdk_nvmf_perf", "--no-pci",
                    "--env-context=--no-huge --legacy-mem", "--iova-mode", "va", "--lcores", lcores,
                    "-s", "128", "-q", "4", "-o", "4096", "-w", "read", "-t", "1",
                    "-S", "utcp", "--enable-zcopy", "utcp", "-r",
                    f"trtype:TCP adrfam:IPv4 traddr:127.0.0.1 trsvcid:{port} subnqn:{nqn}"],
                    coordinated=False)
                require(rejected.wait(timeout=20) != 0, "unsupported utcp zero-copy silently accepted")
                rejected_log.seek(0)
                require("Failed to set enable_zerocopy_send_client" in rejected_log.read(),
                        "zero-copy did not fail at the capability check")
                for pattern in ("write", "read"):
                    client, _ = launch(pattern, ["spdk_nvmf_perf", "--no-pci",
                        "--env-context=--no-huge --legacy-mem", "--iova-mode", "va", "--lcores", lcores,
                        "-s", "128", "-q", "4", "-o", "4096", "-w", pattern,
                        "-t", "1", "-a", "1" if pattern == "read" else "0", "-S", "utcp", "-r",
                        f"trtype:TCP adrfam:IPv4 traddr:127.0.0.1 trsvcid:{port} subnqn:{nqn}"])
                    ready(pattern)
                    if manager:
                        manager.start_worker(pattern)
                    require(client.wait(timeout=20) == 0, f"{pattern} client failed")
                    if manager:
                        manager.wait_for_end_of_worker(pattern, timeout=5)
                        require(manager.connected_workers.get(pattern) == ServiceState.DONE,
                                f"evalsync measurement/DONE missing: {pattern}")
                # Reuseport hashes connections, not client core IDs. Exercise
                # new real sessions until every owner has I/O, with a hard bound.
                for attempt in range(8 * args.cores):
                    integrity, _ = launch(f"integrity-{attempt}",
                        [str(helpers / "spdk_nvme_integrity"), lcores, str(port)], coordinated=False)
                    require(integrity.wait(timeout=20) == 0, "NVMe payload integrity failed")
                    groups = rpc(tmp / "rpc.sock", "nvmf_get_stats")["poll_groups"]
                    active = [g for g in groups if g["io_qpairs"] > 0 and g["completed_nvme_io"] > 0]
                    if len(active) >= args.cores:
                        break
                (tmp / "poll-groups.json").write_text(json.dumps(groups, indent=2))
                require(len(active) >= args.cores, f"traffic did not reach every reactor: {groups}")
                print(f"NVMe/TCP ownership: {len(active)} reactor poll groups completed I/O")
                stats = rpc(tmp / "rpc.sock", "bdev_get_iostat")
                bdev = next(b for b in stats["bdevs"] if b["name"] == "Malloc0")
                require(bdev["bytes_read"] > 0 and bdev["bytes_written"] > 0,
                        f"no completed target read/write traffic: {bdev}")
                print(f"NVMe/TCP utcp: read {bdev['bytes_read']} bytes, wrote {bdev['bytes_written']} bytes")
            target.send_signal(signal.SIGINT)
            require(target.wait(timeout=10) == 0, "target shutdown failed")
            if args.ntcp_loopback:
                members = json.loads(status.read_text())["members"][:args.cores]
                require(all(m["state"] == "finished" and m["counters"] is not None for m in members),
                        f"not every ntcp owner finished: {members}")
                print(f"ntcp loopback-pair: {args.cores} owners finished, target exit 0")
            if args.external_eal:
                log.seek(0)
                require("External EAL postinit/ownership/cleanup: PASS" in log.read(),
                        "external EAL ownership/cleanup check missing")
            sync_check = "target READY" if args.startup_only else "READY/BEGIN/measurement/DONE"
            print("SPDK runtime smoke: PASS" + (f" (evalsync {sync_check} verified)" if manager else ""))
        except BaseException:
            for log in logs:
                log.seek(0)
                print(f"--- {log.name} ---\n{log.read()}", flush=True)
            raise
        finally:
            for proc in processes:
                if proc.poll() is None:
                    proc.kill()
                proc.wait(timeout=5)
            for log in logs:
                log.close()
            if args.log_dir:
                args.log_dir.mkdir(parents=True, exist_ok=True)
                for artifact in tmp.iterdir():
                    if artifact.is_file():
                        shutil.copy2(artifact, args.log_dir / artifact.name)
            if manager:
                manager.cleanup()
                for suffix in ("STATE", "COMMAND"):
                    Path(f"/tmp/{experiment}-{suffix}").unlink(missing_ok=True)


if __name__ == "__main__":
    main()
