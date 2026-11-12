"""h2o's HTTP/1.1 client, run by guest.py in the client namespace: the correctness gate.

    h2o_client.py run --host H --port P --workload DIR --out DIR [--connections 8] [--rounds 4]
                      [--churn 200] [--churn-concurrency 8] [--only PATH ...] [--timeout S]
    h2o_client.py probe --host H --port P [--path PATH] [--timeout S]

run: the workload's documents (DIR/documents.json, the bytes of DIR/docs/,
each checked against its manifest digest first; --only: just those paths),
then <connections> keep-alive connections, all open at once (each waits for
the others after connecting), each GETting every document <rounds> times in
order, then <churn> one-request connections (document i % count) sent with
"Connection: close", each read to the server's close, <churn-concurrency> at
a time. Every response must be status 200 with a Content-Length body equal to
the document's bytes; a keep-alive response must not close its connection.
Writes <out>/client.json; exits 0 only without problems.

probe: one GET on a connection of its own; exits 0 if answered with HTTP 200,
2 if the connection failed, 3 otherwise.

One TCP connection per object, so a keep-alive connection is never silently
reopened. Standard library only.
"""
import argparse
from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
from pathlib import Path
import socket
import sys
import threading

import h2o_documents as documents

CONNECTIONS, ROUNDS, CHURN, CHURN_CONCURRENCY, REQUEST_SECONDS = 8, 4, 200, 8, 120
PROBE_PATH = documents.SMALL
# The most problems client.json keeps.
MAX_PROBLEMS = 50
LINE = 65537


class HttpError(Exception):
    pass


class Connection:
    """One TCP connection to h2o's listener; counts the bytes it sent and received."""

    def __init__(self, host, port, timeout):
        self.host, self.port = host, port
        self.sock = socket.create_connection((host, port), timeout=timeout)
        self.sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        self.reader = self.sock.makefile("rb")
        self.sent = self.received = 0

    def close(self):
        self.reader.close()
        self.sock.close()

    def line(self, where):
        line = self.reader.readline(LINE)
        if not line:
            raise HttpError(f"connection closed {where}")
        self.received += len(line)
        return line

    def get(self, path, close=False):
        """GET <path>; returns (status, body, headers with lower-case names)."""
        head = (f"GET {path} HTTP/1.1\r\nHost: {self.host}:{self.port}\r\n"
                + ("Connection: close\r\n" if close else "") + "\r\n").encode()
        self.sock.sendall(head)
        self.sent += len(head)
        status = self.line("before a response")
        parts = status.decode("latin-1").split(None, 2)
        if len(parts) < 2 or not parts[0].startswith("HTTP/1.") or not parts[1].isdigit():
            raise HttpError(f"bad status line {status[:200]!r}")
        headers = {}
        while True:
            line = self.line("in the response headers")
            if line in (b"\r\n", b"\n"):
                break
            name, sep, value = line.decode("latin-1").partition(":")
            if not sep:
                raise HttpError(f"bad header line {line[:200]!r}")
            headers[name.strip().lower()] = value.strip()
        if "transfer-encoding" in headers or "content-length" not in headers:
            raise HttpError(f"no Content-Length body: {headers}")
        length = headers["content-length"]
        if not length.isdigit():
            raise HttpError(f"bad Content-Length {length!r}")
        body = self.reader.read(int(length))
        self.received += len(body)
        if len(body) != int(length):
            raise HttpError(f"connection closed after {len(body)} of {length} body bytes")
        return int(parts[1]), body, headers

    def closed_by_server(self):
        """Whether the server closed the connection (EOF) with nothing more sent."""
        try:
            rest = self.reader.read()
        except OSError:
            return False
        self.received += len(rest)
        return rest == b""


def load(workload, only=None):
    """The workload's documents [(path, body)] in request order (only those of <only>), each
    checked against its manifest entry. Raises ValueError on any mismatch."""
    workload = Path(workload)
    entries = json.loads((workload / documents.MANIFEST).read_text())
    found = []
    for entry in entries:
        body = (workload / documents.DOCS / entry["file"]).read_bytes()
        if len(body) != entry["size"] or hashlib.sha256(body).hexdigest() != entry["sha256"]:
            raise ValueError(f"{entry['file']}: not the manifest's {entry['size']} bytes {entry['sha256']}")
        found.append((entry["path"], body))
    if only:
        unknown = sorted(set(only) - {path for path, _ in found})
        if unknown:
            raise ValueError(f"no documents {unknown} in the workload")
        found = [(path, body) for path, body in found if path in only]
    if not found:
        raise ValueError("no documents")
    return found


def response_problem(path, expected, status, body, headers, keepalive):
    """What is wrong with one response to GET <path> (None: nothing)."""
    if status != 200:
        return f"GET {path}: status {status}"
    if body != expected:
        first = next((i for i, (a, b) in enumerate(zip(body, expected)) if a != b), min(len(body), len(expected)))
        return f"GET {path}: {len(body)} body bytes differ from the document's {len(expected)} at byte {first}"
    if keepalive and headers.get("connection", "").lower() == "close":
        return f"GET {path}: the server closed a keep-alive connection"
    return None


class Run:
    def __init__(self, args, docs):
        self.args, self.docs = args, docs
        self.lock = threading.Lock()
        self.problems = []
        self.sent = self.received = self.body_bytes = 0
        self.open = self.max_open = 0

    def problem(self, text):
        with self.lock:
            self.problems.append(text)

    def account(self, conn, body_bytes):
        with self.lock:
            self.sent += conn.sent
            self.received += conn.received
            self.body_bytes += body_bytes

    def keepalive(self, index, barrier):
        """One keep-alive connection: every document <rounds> times; returns its request count."""
        args, conn, done, body_bytes = self.args, None, 0, 0
        try:
            conn = Connection(args.host, args.port, args.timeout)
            with self.lock:
                self.open += 1
                self.max_open = max(self.max_open, self.open)
            barrier.wait(args.timeout)
            for _ in range(args.rounds):
                for path, expected in self.docs:
                    status, body, headers = conn.get(path)
                    body_bytes += len(body)
                    problem = response_problem(path, expected, status, body, headers, True)
                    if problem:
                        self.problem(f"keep-alive connection {index}: {problem}")
                        return done
                    done += 1
            return done
        except (OSError, HttpError, threading.BrokenBarrierError) as error:
            barrier.abort()
            self.problem(f"keep-alive connection {index}: request {done + 1}: {type(error).__name__}: {error}")
            return done
        finally:
            if conn is not None:
                self.account(conn, body_bytes)
                with self.lock:
                    self.open -= 1
                conn.close()

    def churn(self, index):
        """One request with Connection: close; returns whether it was answered and closed by the server."""
        path, expected = self.docs[index % len(self.docs)]
        conn, body_bytes = None, 0
        try:
            conn = Connection(self.args.host, self.args.port, self.args.timeout)
            status, body, headers = conn.get(path, close=True)
            body_bytes = len(body)
            problem = response_problem(path, expected, status, body, headers, False)
            if problem:
                self.problem(f"one-request connection {index}: {problem}")
                return False
            if not conn.closed_by_server():
                self.problem(f"one-request connection {index}: GET {path}: the server did not close the connection")
                return False
            return True
        except (OSError, HttpError) as error:
            self.problem(f"one-request connection {index}: GET {path}: {type(error).__name__}: {error}")
            return False
        finally:
            if conn is not None:
                self.account(conn, body_bytes)
                conn.close()

    def run(self):
        args = self.args
        barrier = threading.Barrier(args.connections) if args.connections else None
        with ThreadPoolExecutor(max(1, args.connections)) as pool:
            requests = list(pool.map(lambda i: self.keepalive(i, barrier), range(args.connections)))
        per_connection = args.rounds * len(self.docs)
        with ThreadPoolExecutor(max(1, args.churn_concurrency)) as pool:
            closed = sum(pool.map(self.churn, range(args.churn)))
        return dict(documents=[path for path, _ in self.docs], rounds=args.rounds,
                    keepalive=dict(connections=args.connections, max_open=self.max_open,
                                   completed=sum(1 for n in requests if n == per_connection),
                                   requests=sum(requests)),
                    churn=dict(connections=args.churn, server_closed=closed),
                    sent_bytes=self.sent, received_bytes=self.received, body_bytes=self.body_bytes,
                    problems=self.problems[:MAX_PROBLEMS], problem_count=len(self.problems))


def run(args):
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    try:
        docs = load(args.workload, args.only)
    except (OSError, ValueError, KeyError, TypeError) as error:
        summary = dict(problems=[f"unreadable workload {args.workload}: {error}"], problem_count=1)
    else:
        summary = Run(args, docs).run()
    (out / "client.json").write_text(json.dumps(summary, indent=1) + "\n")
    for problem in summary["problems"][:10]:
        print(problem, file=sys.stderr)
    return 1 if summary["problem_count"] else 0


def probe(args):
    try:
        conn = Connection(args.host, args.port, args.timeout)
    except OSError as error:
        print(f"connect: {error}")
        return 2
    try:
        status, _, _ = conn.get(args.path)
    except (OSError, HttpError) as error:
        print(f"GET {args.path}: {type(error).__name__}: {error}")
        return 3
    finally:
        conn.close()
    print(f"GET {args.path}: status {status}")
    return 0 if status == 200 else 3


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    commands = parser.add_subparsers(dest="command", required=True)
    for name in ("run", "probe"):
        command = commands.add_parser(name)
        command.add_argument("--host", required=True)
        command.add_argument("--port", type=int, required=True)
        command.add_argument("--timeout", type=float, default=REQUEST_SECONDS)
    commands.choices["probe"].add_argument("--path", default=PROBE_PATH)
    command = commands.choices["run"]
    command.add_argument("--workload", required=True)
    command.add_argument("--out", required=True)
    command.add_argument("--connections", type=int, default=CONNECTIONS)
    command.add_argument("--rounds", type=int, default=ROUNDS)
    command.add_argument("--churn", type=int, default=CHURN)
    command.add_argument("--churn-concurrency", type=int, default=CHURN_CONCURRENCY)
    command.add_argument("--only", nargs="*")
    args = parser.parse_args(argv)
    return run(args) if args.command == "run" else probe(args)


if __name__ == "__main__":
    sys.exit(main())
