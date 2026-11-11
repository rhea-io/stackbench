"""Manticore's HTTP client, run by guest.py in the client namespace (salvaged
from the earlier Manticore live harness's client).

    manticore_client.py run --host H --port P --workload DIR --out DIR
                            [--connections 8] [--churn 200] [--churn-concurrency 8] [--timeout S]
    manticore_client.py probe --host H --port P [--timeout S]

run: every setup.json statement in order on one keep-alive connection, then
<connections> keep-alive connections each running every queries.json query
in order (all of them open together: each waits for the others after its
first answer), then <churn> one-query connections (query i % len(queries))
sent with "Connection: close", each read to the server's close. Every
request is POST /sql?mode=raw with the form field `query`. Writes
<out>/responses/connNN.json ({name: raw body}), <out>/responses/churn.json
([{name, body}], one per one-query connection) and <out>/client.json; exits
0 only without problems.

probe: one SHOW TABLES on a connection of its own; exits 0 if answered with
HTTP 200, 2 if the connection failed, 3 otherwise.

A small HTTP/1.1 client of its own: one TCP connection per object, so a
keep-alive connection is never silently reopened, and every response is read
by its Content-Length. Standard library only.
"""
import argparse
from concurrent.futures import ThreadPoolExecutor
import json
from pathlib import Path
import socket
import threading
import time
import urllib.parse

PROBE_SQL = "SHOW TABLES"
CONNECTIONS, CHURN, CHURN_CONCURRENCY, REQUEST_SECONDS = 8, 200, 8, 120


class HttpError(Exception):
    pass


class Connection:
    """One TCP connection to searchd's HTTP listener."""

    def __init__(self, host, port, timeout):
        self.host, self.port = host, port
        self.sock = socket.create_connection((host, port), timeout=timeout)
        self.sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        self.local = self.sock.getsockname()
        self.reader = self.sock.makefile("rb")
        self.sent = self.received = 0

    def close(self):
        self.reader.close()
        self.sock.close()

    def request(self, sql, close=False, method="POST"):
        """Execute a SQL request; returns (status, body bytes, headers)."""
        body = urllib.parse.urlencode({"query": sql}).encode() if method == "POST" else b""
        path = "/sql?mode=raw" if method == "POST" else "/sql?mode=raw&query=" + urllib.parse.quote(sql, safe="")
        head = (f"{method} {path} HTTP/1.1\r\nHost: {self.host}:{self.port}\r\n"
                "Content-Type: application/x-www-form-urlencoded\r\n"
                f"Content-Length: {len(body)}\r\n" + ("Connection: close\r\n" if close else "") + "\r\n").encode()
        self.sock.sendall(head + body)
        self.sent += len(head) + len(body)
        line = self.reader.readline(65537)
        if not line:
            raise HttpError("connection closed before a response")
        self.received += len(line)
        parts = line.decode("latin-1").split(None, 2)
        if len(parts) < 2 or not parts[0].startswith("HTTP/1.") or not parts[1].isdigit():
            raise HttpError(f"bad status line {line[:200]!r}")
        headers = {}
        while True:
            line = self.reader.readline(65537)
            if not line:
                raise HttpError("connection closed in the response headers")
            self.received += len(line)
            if line in (b"\r\n", b"\n"):
                break
            name, _, value = line.decode("latin-1").partition(":")
            headers[name.strip().lower()] = value.strip()
        if "chunked" in headers.get("transfer-encoding", "").lower() or not headers.get("content-length",
                                                                                         "").isdigit():
            raise HttpError(f"response without a Content-Length: {headers}")
        length = int(headers["content-length"])
        data = self.reader.read(length)
        self.received += len(data)
        if len(data) != length:
            raise HttpError(f"connection closed after {len(data)} of {length} body bytes")
        return int(parts[1]), data, headers

    def await_close(self):
        """After a Connection: close response: 'closed' once the server ends the
        connection (end of stream, or a reset), else raises HttpError."""
        try:
            extra = self.reader.read(1)
        except ConnectionResetError:
            return "reset"
        except socket.timeout:
            raise HttpError("the server did not close the connection after Connection: close")
        if extra:
            raise HttpError("data after the response on a Connection: close connection")
        return "closed"


def text(data):
    return data.decode("utf-8", errors="replace")


def answer_errors(body):
    """A raw body: JSON, every result set without an error."""
    try:
        value = json.loads(body)
    except (ValueError, TypeError) as error:
        return [f"not JSON ({error})"]
    sets = value if isinstance(value, list) else [value]
    if not sets or not all(isinstance(s, dict) for s in sets):
        return ["not a list of result sets"]
    return [f"server error: {s['error']}" for s in sets if s.get("error")]


def exchange(conn, name, sql, close=False):
    """One query: (body text or None, problems)."""
    try:
        status, data, headers = conn.request(sql, close)
    except (OSError, HttpError) as error:
        return None, [f"{name}: {type(error).__name__}: {error}"]
    body = text(data)
    problems = [] if status == 200 else [f"{name}: HTTP {status}: {body[:300]}"]
    if not close and headers.get("connection", "").lower() == "close":
        problems.append(f"{name}: the server closed a keep-alive connection")
    return body, problems + [f"{name}: {p}" for p in answer_errors(body)]


def run(args):
    out = Path(args.out)
    responses = out / "responses"
    responses.mkdir(parents=True, exist_ok=True)
    workload = Path(args.workload)
    setup = json.loads((workload / "setup.json").read_text())
    queries = json.loads((workload / "queries.json").read_text())
    summary = dict(host=args.host, port=args.port, problems=[],
                   setup=dict(statements=len(setup), completed=0),
                   keepalive=dict(connections=args.connections, max_open=0, completed=0),
                   churn=dict(connections=args.churn, server_closed=0, resets=0, concurrency=args.churn_concurrency))
    lock = threading.Lock()
    totals = dict(sent=0, received=0)

    def account(conn):
        with lock:
            totals["sent"] += conn.sent
            totals["received"] += conn.received

    def save():
        summary.update(sent_bytes=totals["sent"], received_bytes=totals["received"])
        (out / "client.json").write_text(json.dumps(summary, indent=1) + "\n")

    # setup, in order on one connection
    started = time.monotonic()
    try:
        conn = Connection(args.host, args.port, args.timeout)
    except OSError as error:
        summary["problems"].append(f"setup: cannot connect: {error}")
        save()
        return 1
    try:
        for index, sql in enumerate(setup):
            _, found = exchange(conn, f"setup statement {index}", sql)
            if found:
                summary["problems"] += found
                break
            summary["setup"]["completed"] += 1
    finally:
        account(conn)
        conn.close()
    summary["setup"]["seconds"] = round(time.monotonic() - started, 3)
    if summary["problems"]:
        save()
        return 1

    # keep-alive connections, all open together
    barrier = threading.Barrier(args.connections, timeout=args.timeout)
    records = [dict(answered=0, problems=[]) for _ in range(args.connections)]
    bodies = [dict() for _ in range(args.connections)]
    state = dict(open=0, max_open=0)

    def keepalive(index):
        record = records[index]
        try:
            conn = Connection(args.host, args.port, args.timeout)
        except OSError as error:
            record["problems"].append(f"cannot connect: {error}")
            barrier.abort()
            return
        record["local"] = list(conn.local)
        counted = False
        try:
            for position, query in enumerate(queries):
                body, found = exchange(conn, query["name"], query["sql"])
                if body is not None:
                    bodies[index][query["name"]] = body
                if found:
                    record["problems"] += found
                    break
                record["answered"] += 1
                if position == 0:
                    # answered once, so accepted and open: wait for the others
                    with lock:
                        state["open"] += 1
                        state["max_open"] = max(state["max_open"], state["open"])
                    counted = True
                    try:
                        barrier.wait()
                    except threading.BrokenBarrierError:
                        record["problems"].append("the keep-alive connections were not open together")
                        break
        finally:
            if not counted:
                barrier.abort()
            with lock:
                state["open"] -= counted
            account(conn)
            conn.close()
            record.update(sent_bytes=conn.sent, received_bytes=conn.received)

    started = time.monotonic()
    threads = [threading.Thread(target=keepalive, args=(i,)) for i in range(args.connections)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    summary["keepalive"].update(max_open=state["max_open"], seconds=round(time.monotonic() - started, 3),
                                completed=sum(r["answered"] == len(queries) for r in records), records=records)
    for index, record in enumerate(records):
        summary["problems"] += [f"keep-alive connection {index}: {p}" for p in record["problems"]]
        (responses / f"conn{index:02d}.json").write_text(json.dumps(bodies[index], indent=1) + "\n")

    # one-query connections closed by the server
    def churn(index):
        query = queries[index % len(queries)]
        try:
            conn = Connection(args.host, args.port, args.timeout)
        except OSError as error:
            return query["name"], None, None, [f"one-query connection {index}: cannot connect: {error}"]
        ending = None
        try:
            body, found = exchange(conn, query["name"], query["sql"], close=True)
            if body is not None and not found:
                try:
                    ending = conn.await_close()
                except (OSError, HttpError) as error:
                    found = [f"{type(error).__name__}: {error}"]
        finally:
            account(conn)
            conn.close()
        return query["name"], body, ending, [f"one-query connection {index}: {p}" for p in found]

    started = time.monotonic()
    entries = []
    with ThreadPoolExecutor(args.churn_concurrency) as pool:
        for name, body, ending, found in pool.map(churn, range(args.churn)):
            summary["problems"] += found
            entries.append(dict(name=name, body=body))
            summary["churn"]["server_closed"] += ending is not None
            summary["churn"]["resets"] += ending == "reset"
    summary["churn"]["seconds"] = round(time.monotonic() - started, 3)
    (responses / "churn.json").write_text(json.dumps(entries, indent=1) + "\n")

    # one answer per query, whichever connection asked
    for query in queries:
        name = query["name"]
        seen = {b[name] for b in bodies if name in b} | {e["body"] for e in entries
                                                          if e["name"] == name and e["body"] is not None}
        if len(seen) > 1:
            summary["problems"].append(f"{name}: {len(seen)} different answers across the connections")
    save()
    return 0 if not summary["problems"] else 1


def probe(args):
    try:
        conn = Connection(args.host, args.port, args.timeout)
    except OSError as error:
        print(f"probe: cannot connect: {error}")
        return 2
    try:
        status, data, _ = conn.request(PROBE_SQL, close=True)
    except (OSError, HttpError) as error:
        print(f"probe: {type(error).__name__}: {error}")
        return 3
    finally:
        conn.close()
    print(f"probe: HTTP {status}: {text(data)[:300]}")
    return 0 if status == 200 else 3


def get(args):
    try:
        conn = Connection(args.host, args.port, args.timeout)
        try:
            status, data, _ = conn.request(args.sql, close=True, method="GET")
        finally:
            conn.close()
        if status != 200:
            print(f"GET: HTTP {status}")
            return 1
        Path(args.out).write_text(text(data))
        return 0
    except (OSError, HttpError) as error:
        print(f"GET: {error}")
        return 1


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    commands = parser.add_subparsers(dest="command", required=True)
    for name in ("run", "probe", "get"):
        sub = commands.add_parser(name)
        sub.add_argument("--host", required=True)
        sub.add_argument("--port", required=True, type=int)
        sub.add_argument("--timeout", type=float, default=REQUEST_SECONDS)
        if name == "get":
            sub.add_argument("--sql", required=True)
            sub.add_argument("--out", required=True)
        if name == "run":
            sub.add_argument("--workload", required=True)
            sub.add_argument("--out", required=True)
            sub.add_argument("--connections", type=int, default=CONNECTIONS)
            sub.add_argument("--churn", type=int, default=CHURN)
            sub.add_argument("--churn-concurrency", type=int, default=CHURN_CONCURRENCY)
    args = parser.parse_args(argv)
    return {"run": run, "probe": probe, "get": get}[args.command](args)


if __name__ == "__main__":
    raise SystemExit(main())
