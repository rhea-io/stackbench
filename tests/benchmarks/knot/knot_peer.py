"""The Knot client's connections from the client namespace: connecting through the
client VF and the capacity probe, knot-bench's (capacity_phase) or knotd's
(throttle_phase). Standard library only (its tests run without dnspython);
knot_client.py adds the DNS protocol checks on top."""
import errno
import os
import select
import socket
import struct
import sys
import time

# Today's workload (moved from benchmarks/knot/tests/mlx5_client.py, unchanged).
CLIENTS_PER_OWNER = 16      # knot-bench --max-clients
EXCESS = 8                  # attempts beyond the cap, all of which must be rejected
CAPACITY_SECONDS = 0.4      # within the 700 ms idle timeout
# A client that sends nothing, or a query that never ends, is closed within this: the 700 ms idle timeout,
# knot-bench's sweep every 2 s (benchmarks/knot/port/runtime.c KB_SWEEP_MS) and a margin.
EXPIRY_SECONDS = 6


def require(value, message):
    if not value:
        raise AssertionError(message)


def open_connection(address, timeout):
    """socket.create_connection for an IP literal `address` (host, port), except that a connect
    that times out first names, on stderr, the local address and port its SYN came from
    (diagnosis of a churn connection the server never answered)."""
    host, port = address
    sock = socket.socket(socket.AF_INET6 if ":" in host else socket.AF_INET, socket.SOCK_STREAM)
    try:
        sock.settimeout(timeout)
        started = time.time()
        try:
            sock.connect((host, port))
        except TimeoutError:
            local = sock.getsockname()
            print(f"knot_peer: connect from {local[0]}:{local[1]} to {host}:{port} timed out after {timeout} s, "
                  f"started at {started:.6f} (wall clock)", file=sys.stderr, flush=True)
            raise
        return sock
    except BaseException:
        sock.close()
        raise


def connect_peer(address, port, deadline=None, source=None):
    """A connection to the server from `source` (the client VF's address). With a
    deadline (the churn), waits out a temporary lack of ephemeral ports."""
    while True:
        remaining = 3 if deadline is None else deadline - time.monotonic()
        require(remaining > 0, "Seastar churn deadline waiting for client port")
        try:
            sock = open_connection((address, port), timeout=min(3, remaining))
        except OSError as error:
            # Normal active close can occupy every peer ephemeral port in
            # TIME_WAIT. Wait for Linux to release them, without changing close
            # semantics or relying on timestamp-dependent tcp_tw_reuse.
            if deadline is None or error.errno != errno.EADDRNOTAVAIL:
                raise
            time.sleep(min(0.25, max(0, deadline - time.monotonic())))
            continue
        try:
            require(source is None or sock.getsockname()[0] == source, "client did not use the second VF")
            return sock
        except BaseException:
            sock.close()
            raise


def capacity_phase(connect, workers):
    """Count overload rejections within 400ms, before the 700ms idle timeout."""
    sockets = []
    pending = set()
    attempts = established_rejections = handshake_resets = 0
    end = time.monotonic() + CAPACITY_SECONDS

    def observe_close(sock, deadline):
        remaining = deadline - time.monotonic()
        require(remaining > 0, "capacity closure deadline exceeded")
        sock.settimeout(remaining)
        try:
            require(sock.recv(1) == b"", "capacity client received unexpected data")
        except OSError as error:
            if error.errno != errno.ECONNRESET:
                raise
        require(time.monotonic() < deadline, "capacity closure deadline exceeded")
        pending.remove(sock)

    try:
        for _ in range(CLIENTS_PER_OWNER * workers + EXCESS):
            require(time.monotonic() < end, "capacity connection deadline exceeded")
            attempts += 1
            try:
                sock = connect(end)
            except OSError as error:
                # Caladan may accept and reject an excess connection before
                # Linux's connect returns. Only that observed reset is rejection.
                if error.errno != errno.ECONNRESET:
                    raise
                handshake_resets += 1
            else:
                sockets.append(sock)
                pending.add(sock)
            require(time.monotonic() < end, "capacity connection deadline exceeded")
        while pending:
            remaining = end - time.monotonic()
            if remaining <= 0:
                break
            readable, _, _ = select.select(list(pending), [], [], min(0.01, remaining))
            for sock in readable:
                observe_close(sock, end)
                established_rejections += 1
        rejected = handshake_resets + established_rejections
        require(rejected >= EXCESS, "connection cap failed before idle expiry")
        admitted = len(pending)
        require(admitted > 0, "connection cap retained no clients")
        require(attempts == rejected + admitted, "capacity accounting mismatch")
        # Successful handshakes alone do not prove admission. Clients still
        # open at the early cutoff are retained and must subsequently expire.
        expiry = time.monotonic() + EXPIRY_SECONDS
        while pending:
            remaining = expiry - time.monotonic()
            require(remaining > 0, "capacity retained clients did not expire")
            readable, _, _ = select.select(list(pending), [], [], min(0.01, remaining))
            for sock in readable:
                observe_close(sock, expiry)
        return dict(attempts=attempts, established=len(sockets), handshake_resets=handshake_resets,
                    established_rejections=established_rejections, rejections=rejected,
                    admitted=admitted, expired=admitted)
    finally:
        for sock in sockets:
            sock.close()


def reply_id(data):
    """The ID of the one framed DNS reply `data` holds whole, None while it holds less; a reply
    without QR, or more than one message, is a problem."""
    if len(data) < 2 or len(data) < 2 + struct.unpack("!H", data[:2])[0]:
        return None
    size = struct.unpack("!H", data[:2])[0]
    require(size >= 12 and len(data) == 2 + size, f"capacity client received {len(data)} bytes, not one reply")
    ident, flags = struct.unpack("!HH", data[2:6])
    require(flags & 0x8000, "capacity client received a message that is no reply")
    return ident


def throttle_phase(address, port, source, workers, request, expiry_seconds):
    """knotd's cap (the stock case): it throttles where knot-bench rejects. A TCP worker holding its
    share of tcp-max-clients stops accepting (knot/server/tcp-handler.c tcp_wait_for_events): a
    connection beyond it waits in the listener's backlog, or past it (knotd's is 10) has its SYN
    dropped, instead of being closed. So the attempts of capacity_phase connect at once without
    blocking (a dropped SYN holds up no other), each sending the query request(i) (a framed DNS
    query of ID i) once connected, from `source`. Those answered within CAPACITY_SECONDS, before any
    of knotd's idle expiry, are admitted, and at least EXCESS must be left unanswered (throttled);
    the server must then close every admitted one within `expiry_seconds` (knotd's idle sweep)."""
    attempts = CLIENTS_PER_OWNER * workers + EXCESS
    family = socket.AF_INET6 if ":" in address else socket.AF_INET
    sockets, connecting, received, answered = [], set(), {}, []
    end = time.monotonic() + CAPACITY_SECONDS
    try:
        for _ in range(attempts):
            sock = socket.socket(family, socket.SOCK_STREAM)
            sockets.append(sock)
            sock.setblocking(False)
            code = sock.connect_ex((address, port))
            if code not in (0, errno.EINPROGRESS):
                raise OSError(code, os.strerror(code))
            connecting.add(sock)
        require(time.monotonic() < end, "capacity connection deadline exceeded")
        ident = {sock: i for i, sock in enumerate(sockets)}
        while (remaining := end - time.monotonic()) > 0:
            asked = [sock for sock in received if sock not in answered]
            readable, writable, _ = select.select(asked, list(connecting), [], min(0.01, remaining))
            for sock in writable:
                code = sock.getsockopt(socket.SOL_SOCKET, socket.SO_ERROR)
                if code:
                    raise OSError(code, os.strerror(code))
                require(source is None or sock.getsockname()[0] == source, "client did not use the second VF")
                query = request(ident[sock])
                require(sock.send(query) == len(query), "capacity query not sent whole")
                connecting.remove(sock)
                received[sock] = b""
            for sock in readable:
                try:
                    data = sock.recv(65537)
                except ConnectionResetError:  # closed with the query unread
                    data = b""
                require(data, "capacity client closed before idle expiry")
                received[sock] += data
                found = reply_id(received[sock])
                if found is not None:
                    require(found == ident[sock], "capacity client received another query's reply")
                    answered.append(sock)
        throttled = attempts - len(answered)
        require(throttled >= EXCESS, "connection cap failed before idle expiry")
        require(answered, "connection cap retained no clients")
        expiry, pending = time.monotonic() + expiry_seconds, set(answered)
        while pending:
            remaining = expiry - time.monotonic()
            require(remaining > 0, "capacity retained clients did not expire")
            readable, _, _ = select.select(list(pending), [], [], remaining)
            for sock in readable:
                try:
                    require(sock.recv(1) == b"", "capacity client received unexpected data")
                except ConnectionResetError:
                    pass
                pending.remove(sock)
        return dict(attempts=attempts, established=attempts - len(connecting), admitted=len(answered),
                    throttled=throttled, expired=len(answered))
    finally:
        for sock in sockets:
            sock.close()
