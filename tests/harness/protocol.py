"""Frames between the host harness and the guest agent.

A frame is a kind byte, a big-endian 32-bit length and the payload. Requests and
replies are JSON frames; a file transfer is a run of data frames ended by an
empty one. The host harness and the guest agent share this file (the agent
derivation copies it), so it uses the standard library only and no package imports.
"""
import json
import struct

JSON = b"J"
DATA = b"D"
HEADER = struct.Struct(">cI")
MAX_JSON = 16 << 20
CHUNK = 1 << 20


class ProtocolError(RuntimeError):
    pass


class Channel:
    """`recv(n)` returns 1..n bytes, or b"" when the peer is gone; `send(data)` writes all of data."""

    def __init__(self, recv, send):
        self.recv, self.send = recv, send

    def read_exact(self, size):
        parts, remaining = [], size
        while remaining:
            part = self.recv(remaining)
            if not part:
                raise ProtocolError("channel closed")
            parts.append(part)
            remaining -= len(part)
        return b"".join(parts)

    def write_frame(self, kind, payload):
        self.send(HEADER.pack(kind, len(payload)) + payload)

    def read_frame(self):
        kind, size = HEADER.unpack(self.read_exact(HEADER.size))
        if kind not in (JSON, DATA):
            raise ProtocolError(f"unknown frame kind {kind!r}")
        if size > (MAX_JSON if kind == JSON else CHUNK):
            raise ProtocolError(f"oversized frame: {size} bytes")
        return kind, self.read_exact(size)

    def send_json(self, value):
        payload = json.dumps(value).encode()
        if len(payload) > MAX_JSON:
            raise ProtocolError(f"oversized message: {len(payload)} bytes")
        self.write_frame(JSON, payload)

    def receive_json(self):
        kind, payload = self.read_frame()
        if kind != JSON:
            raise ProtocolError("expected a message, got data")
        try:
            value = json.loads(payload)
        except ValueError as error:
            raise ProtocolError(f"malformed message: {error}") from None
        if not isinstance(value, dict):
            raise ProtocolError("message is not an object")
        return value

    def send_stream(self, source):
        while chunk := source.read(CHUNK):
            self.write_frame(DATA, chunk)
        self.write_frame(DATA, b"")

    def receive_stream(self, sink, limit):
        total = 0
        while True:
            kind, payload = self.read_frame()
            if kind != DATA:
                raise ProtocolError("expected data, got a message")
            if not payload:
                return total
            total += len(payload)
            if total > limit:
                raise ProtocolError(f"stream exceeds {limit} bytes")
            sink.write(payload)
