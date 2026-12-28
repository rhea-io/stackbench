"""ntcp-lab's TCP echo peer for dpdk_echo, in the client namespace.

    ntcp_lab_echo.py --address A --port P

Listens on A:P and echoes whatever each connection sends until the peer closes
it, one thread per connection (dpdk_echo's closed-loop connections send requests
of --request-size octets, 16, 2000, 16384 or 65536, and wait for the same
octets back). Prints LISTENING once listening; on SIGTERM it prints its totals
and exits 0.
"""
import argparse
import signal
import socket
import sys
import threading

LISTENING = "ntcp-lab echo: listening"
CHUNK = 1 << 16
BACKLOG = 256


def main(argv=None):
    parser = argparse.ArgumentParser(prog="ntcp_lab_echo.py", description=__doc__,
                                     formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--address", required=True)
    parser.add_argument("--port", type=int, required=True)
    args = parser.parse_args(argv)
    totals = dict(connections=0, bytes=0)
    lock = threading.Lock()

    def echo(connection):
        with connection:
            connection.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            try:
                while data := connection.recv(CHUNK):
                    # counted first: who has the last octets may stop this process at once
                    with lock:
                        totals["bytes"] += len(data)
                    connection.sendall(data)
            except OSError:
                pass

    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    listener.bind((args.address, args.port))
    listener.listen(BACKLOG)
    stopped = threading.Event()
    signal.signal(signal.SIGTERM, lambda *_: stopped.set())

    def accept():
        while True:
            connection, _ = listener.accept()
            with lock:
                totals["connections"] += 1
            threading.Thread(target=echo, args=(connection,), daemon=True).start()

    threading.Thread(target=accept, daemon=True).start()
    print(f"{LISTENING} on {args.address}:{args.port}", flush=True)
    stopped.wait()
    with lock:
        print(f"ntcp-lab echo: {totals['connections']} connections, {totals['bytes']} bytes echoed", flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
