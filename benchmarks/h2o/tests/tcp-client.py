#!/usr/bin/env python3
"""Exercise an existing H2O IPv4 HTTP/1.1 endpoint with concurrent keepalive clients."""
import argparse
from concurrent.futures import ThreadPoolExecutor
from http.client import HTTPConnection

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("host")
parser.add_argument("port", type=int)
parser.add_argument("--clients", type=int, default=16)
parser.add_argument("--requests", type=int, default=64)
parser.add_argument("--body", default="stackbench-h2o-ok\n")
args = parser.parse_args()
assert args.clients > 0 and args.requests > 1


def client(_):
    conn = HTTPConnection(args.host, args.port, timeout=10)
    try:
        conn.connect()
        sock = conn.sock
        for _ in range(args.requests):
            conn.request("GET", "/", headers={"Connection": "keep-alive"})
            response = conn.getresponse()
            assert response.status == 200, response.status
            assert response.version == 11
            assert response.read() == args.body.encode()
            assert conn.sock is sock, "server closed a keepalive connection"
        conn.request("GET", "/missing-file")
        response = conn.getresponse()
        assert response.status == 404, response.status
        response.read()
        assert conn.sock is sock
    finally:
        conn.close()


with ThreadPoolExecutor(max_workers=args.clients) as pool:
    list(pool.map(client, range(args.clients)))
print(f"PASS: {args.clients * args.requests} HTTP/1.1 requests, {args.clients} persistent connections, and 404s")
