"""Frames, the guest agent and the host's AgentClient over a socket pair."""
import io
import os
from pathlib import Path
import socket
import sys
import tarfile
import tempfile
import threading
import time
import unittest

from selftest.support import Failure

from harness import protocol as host_protocol
from harness.vm import AgentClient, extract
import agent as guest_agent
import protocol as guest_protocol


def pair():
    left, right = socket.socketpair()
    return host_protocol.Channel(left.recv, left.sendall), guest_protocol.Channel(right.recv, right.sendall), left, right


class FrameTest(unittest.TestCase):
    def test_message_and_stream_round_trip(self):
        host, guest, *socks = pair()
        self.addCleanup(lambda: [s.close() for s in socks])
        host.send_json(dict(op="hello", id=1))
        self.assertEqual(guest.receive_json(), dict(op="hello", id=1))
        data = os.urandom(3 * host_protocol.CHUNK + 17)
        thread = threading.Thread(target=guest.send_stream, args=(io.BytesIO(data),))
        thread.start()
        sink = io.BytesIO()
        self.assertEqual(host.receive_stream(sink, len(data)), len(data))
        thread.join()
        self.assertEqual(sink.getvalue(), data)

    def test_rejects_malformed_frames(self):
        for raw, message in ((b"X\0\0\0\0", "unknown frame kind"),
                             (host_protocol.HEADER.pack(b"J", host_protocol.MAX_JSON + 1), "oversized"),
                             (host_protocol.HEADER.pack(b"J", 2) + b"[]", "not an object"),
                             (host_protocol.HEADER.pack(b"J", 3) + b"{x}", "malformed"),
                             (host_protocol.HEADER.pack(b"J", 9) + b"{}", "channel closed")):
            source = io.BytesIO(raw)
            channel = host_protocol.Channel(source.read, None)
            with self.assertRaisesRegex(host_protocol.ProtocolError, message):
                channel.receive_json()

    def test_stream_limit(self):
        source = io.BytesIO()
        host_protocol.Channel(None, source.write).send_stream(io.BytesIO(b"x" * 100))
        source.seek(0)
        with self.assertRaisesRegex(host_protocol.ProtocolError, "exceeds 99"):
            host_protocol.Channel(source.read, None).receive_stream(io.BytesIO(), 99)


class AgentTest(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        root = self.tmp / "root"
        for path, text in (("etc/os-release", 'NAME=NixOS\nID=nixos\nVERSION_ID="25.05"\n'),
                           ("proc/sys/kernel/random/boot_id", "b0b0b0b0-0000-4000-8000-000000000000\n"),
                           ("sys/class/dmi/id/product_uuid", "AAAAAAAA-0000-4000-8000-000000000000\n")):
            (root / path).parent.mkdir(parents=True, exist_ok=True)
            (root / path).write_text(text)
        left, right = socket.socketpair()
        self.addCleanup(left.close)
        self.agent = guest_agent.Agent("f" * 32, root=root, poweroff=(sys.executable, "-c", "pass"))
        self.served = []
        self.thread = threading.Thread(target=self.serve, args=(right,), daemon=True)
        self.thread.start()
        self.client = AgentClient(left, lambda: True, poll=0.05)

    def serve(self, sock):
        try:
            self.served.append(self.agent.serve(guest_protocol.Channel(sock.recv, sock.sendall)))
        except guest_protocol.ProtocolError as error:
            self.served.append(error)
        finally:
            sock.close()

    def test_hello_reports_identity_and_nonce(self):
        hello = self.client.hello(10)
        self.assertEqual(hello["nonce"], "f" * 32)
        self.assertEqual(hello["os"], "nixos")
        self.assertEqual(hello["kernel"], os.uname().release)
        self.assertEqual(hello["uuid"], "AAAAAAAA-0000-4000-8000-000000000000")

    def test_clock_protocol_returns_bounded_guest_readings(self):
        probe = self.client.clock()
        guest = probe["guest"]
        self.assertLessEqual(probe["host_before"], guest["realtime"])
        self.assertLessEqual(guest["realtime"], probe["host_after"])
        self.assertLessEqual(guest["monotonic_before"], guest["monotonic_after"])
        self.assertLessEqual(probe["host_monotonic_before"], probe["host_monotonic_after"])
        self.assertEqual(self.client.hello(10)["nonce"], "f" * 32)

    def test_run_returns_status_and_output(self):
        result = self.client.run([sys.executable, "-c", "import sys; print('out'); print('err', file=sys.stderr); sys.exit(3)"], 30)
        self.assertEqual((result["returncode"], result["timed_out"]), (3, False))
        self.assertEqual((result["stdout"], result["stderr"]), ("out\n", "err\n"))

    def test_run_timeout_kills_the_phase(self):
        started = time.monotonic()
        result = self.client.run([sys.executable, "-c", "import time; time.sleep(60)"], 0.5)
        self.assertTrue(result["timed_out"])
        self.assertLess(time.monotonic() - started, 30)

    def test_errors_are_replies_and_the_agent_goes_on(self):
        with self.assertRaisesRegex(Failure, "unknown operation 'format'"):
            self.client.request("format", 10)
        with self.assertRaisesRegex(Failure, "argv must be"):
            self.client.request("run", 10, argv="ls")
        with self.assertRaisesRegex(Failure, "no such guest path"):
            self.client.fetch("relative/path", self.tmp / "x")
        self.assertEqual(self.client.hello(10)["nonce"], "f" * 32)

    def test_fetch_copies_a_directory(self):
        source = self.tmp / "guest-out"
        (source / "sub").mkdir(parents=True)
        (source / "report.json").write_text("{}")
        (source / "sub/big.bin").write_bytes(os.urandom(2 * host_protocol.CHUNK + 5))
        self.client.fetch(source, self.tmp / "host-out")
        self.assertEqual((self.tmp / "host-out/report.json").read_text(), "{}")
        self.assertEqual((self.tmp / "host-out/sub/big.bin").read_bytes(), (source / "sub/big.bin").read_bytes())
        self.assertFalse((self.tmp / "host-out.tar").exists())

    def test_put_writes_a_new_file(self):
        target = self.tmp / "run/stackbench/case-spec.json"
        self.assertEqual(self.client.put(target, '{"case": 1}'), dict(size=11))
        self.assertEqual(target.read_text(), '{"case": 1}')
        self.assertEqual(target.stat().st_mode & 0o777, 0o600)
        with self.assertRaisesRegex(Failure, "FileExistsError"):
            self.client.put(target, "{}")
        with self.assertRaisesRegex(Failure, "absolute path"):
            self.client.put("relative.json", "{}")
        self.assertEqual(target.read_text(), '{"case": 1}')

    def test_poweroff_ends_the_session(self):
        self.assertEqual(self.client.poweroff(), dict(poweroff=True))
        self.thread.join(10)
        self.assertEqual(self.served, [True])

    def test_client_gives_up_when_the_vm_is_gone(self):
        self.client.alive = lambda: False
        with self.assertRaisesRegex(Failure, "QEMU exited"):
            self.client.hello(10)

    def test_client_deadline(self):
        silent, _ = socket.socketpair()
        self.addCleanup(silent.close)
        self.addCleanup(_.close)
        with self.assertRaisesRegex(Failure, "did not answer in time"):
            AgentClient(silent, lambda: True, poll=0.05).hello(0.2)


class HelpersTest(unittest.TestCase):
    def test_parameters_and_os_release(self):
        self.assertEqual(guest_agent.parameters("init=/x stackbench.nonce=ab stackbench.agent=/nix/store/y quiet"),
                         {"stackbench.nonce": "ab", "stackbench.agent": "/nix/store/y"})
        self.assertEqual(guest_agent.os_release_id('NAME="NixOS"\nID="nixos"\n'), "nixos")
        self.assertIsNone(guest_agent.os_release_id("NAME=x\n"))

    def test_find_port_by_name(self):
        sysfs = Path(tempfile.mkdtemp())
        for port, name in (("vport1p1", "other"), ("vport1p2", "stackbench")):
            (sysfs / port).mkdir()
            (sysfs / port / "name").write_text(name + "\n")
        self.assertEqual(guest_agent.find_port("stackbench", sysfs), Path("/dev/vport1p2"))
        self.assertIsNone(guest_agent.find_port("missing", sysfs))

    def test_extract_refuses_unsafe_members(self):
        tmp = Path(tempfile.mkdtemp())
        for member in ("../escape", "/abs", "link"):
            archive = tmp / f"{len(member)}.tar"
            with tarfile.open(archive, "w") as tar:
                info = tarfile.TarInfo(member)
                if member == "link":
                    info.type, info.linkname = tarfile.SYMTYPE, "/etc/passwd"
                tar.addfile(info, io.BytesIO(b""))
            with self.assertRaisesRegex(Failure, "unsafe guest archive member"):
                extract(archive, tmp / "dest")
        self.assertFalse((tmp / "escape").exists())


if __name__ == "__main__":
    unittest.main()
