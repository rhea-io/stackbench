"""The zone of a runner's load, one name with one address for each key, and the check that a server answers it.

    knot_names.py write DIRECTORY [--names N] [--zone ZONE] [--pattern PATTERN]
    knot_names.py check ADDRESS PORT [--names N] [--zone ZONE] [--pattern PATTERN] [--sample K] [--seconds S]

`write` makes DIRECTORY/<zone>zone, the same bytes for the same parameters: unsigned, with SOA, NS and the NS's address
beside the names, and no wildcard, so that any other name is answered NXDOMAIN. A key is written in decimal without
leading zeros, as Xylem fills its pattern. `check` asks a running server over one TCP connection, as Xylem does (no RD,
no EDNS), for every name, or with --sample for the first, the last and K random ones, and for two just outside: exit
status 0 if each answer is its one address and nothing else and those outside don't exist, else 1 with the first reason
on stderr.

Standard library only, and nothing beside it: `python3 -IB` runs it from anywhere.
"""
import argparse
from pathlib import Path
import random
import socket
import struct
import sys
import time

NAMES, ZONE, PATTERN = 1_000_000, "bench.test.", "h{key}.bench.test."
KEY = "{key}"
# A key's address is 10.0.0.0 and the key.
MOST_NAMES = 1 << 24
TTL = 300
HEAD = f"$TTL {TTL}\n@ SOA ns hostmaster 1 3600 600 86400 {TTL}\n@ NS ns\nns A 192.0.2.53\n"
# The names written at once, and the queries in flight on the check's connection: as many as a client's open ones.
CHUNK, PIPELINE = 1 << 16, 1024
SECONDS = 120
A, IN, NXDOMAIN = 1, 1, 3
# The flags of an authoritative answer to a query without RD: QR and AA.
AUTHORITATIVE = 0x8400
# An owner that points to the question's name, the first after the header.
QUESTIONED = 0xC00C


class NamesError(ValueError):
    pass


def require(value, message):
    if not value:
        raise NamesError(message)


def owner(names, zone, pattern):
    """The names' owner within the zone, <pattern> less <zone>, once the parameters make a zone."""
    require(1 <= names <= MOST_NAMES, f"{names} names are not 1 to {MOST_NAMES}")
    require(zone.endswith(".") and all(zone[:-1].split(".")), f"zone {zone!r} is not a name with its final dot")
    label = pattern.removesuffix("." + zone)
    require(label != pattern and label.count(KEY) == 1 and label.replace(KEY, "0").replace("-", "0").isalnum(),
            f"pattern {pattern!r} is not one label with one {KEY} in {zone}")
    return label


def address(key):
    return bytes((10, key >> 16, key >> 8 & 255, key & 255))


def write(directory, names=NAMES, zone=ZONE, pattern=PATTERN):
    """The zone's file, written into <directory>: its path."""
    first, last = owner(names, zone, pattern).split(KEY)
    path = Path(directory) / f"{zone}zone"
    with path.open("w") as out:
        out.write(f"$ORIGIN {zone}\n{HEAD}")
        for start in range(0, names, CHUNK):
            out.write("".join(f"{first}{key}{last} A 10.{key >> 16}.{key >> 8 & 255}.{key & 255}\n"
                              for key in range(start, min(start + CHUNK, names))))
    return path


def question(name):
    """The question for the address of <name>."""
    return b"".join(bytes((len(label),)) + label.encode() for label in name.split(".")) + struct.pack("!HH", A, IN)


def query(asked, number=0):
    """The message with the ID <number> that asks <asked>, its length before it."""
    return struct.pack("!7H", 12 + len(asked), number, 0, 1, 0, 0, 0) + asked


def judge(name, asked, wanted, answer):
    """Refuses the message <answer> to the question <asked> for <name> unless it is the address <wanted> alone, its owner
    a pointer to the question's, or where that is None says that the name does not exist."""
    require(len(answer) >= 12, f"{name}: an answer of {len(answer)} bytes")
    number, flags, _, answers, authorities, additional = struct.unpack_from("!6H", answer)
    if wanted is None:
        right = answer[2:8] == struct.pack("!3H", AUTHORITATIVE | NXDOMAIN, 1, 0) and answer[12:12 + len(asked)] == asked
        what = "NXDOMAIN"
    else:
        right = answer == struct.pack("!6H", number, AUTHORITATIVE, 1, 1, 0, 0) + asked + struct.pack(
            "!3HIH", QUESTIONED, A, IN, TTL, len(wanted)) + wanted
        what = f"the address {'.'.join(map(str, wanted))} alone"
    require(right, f"{name}: not {what} but RCODE {flags & 15}, flags {flags:#06x}, {answers} answers, {authorities} "
            f"authorities and {additional} additional records: {answer.hex()}")


def check(host, port, names=NAMES, zone=ZONE, pattern=PATTERN, sample=None, seconds=SECONDS):
    """Asks the server on <host>:<port> as the module's docstring says, within <seconds>, and closes the connection as
    the server does then: the names asked for and the mean size of their answers, the two bytes of the length included.
    Raises NamesError, or OSError where the connection fails."""
    owner(names, zone, pattern)
    keys = range(names) if sample is None else [0, names - 1, *random.sample(range(names), min(sample, names))]
    # h00 is no other way to write h0
    outside = [pattern.replace(KEY, key) for key in (str(names), "00")]
    end = time.monotonic() + seconds

    def remaining():
        left = end - time.monotonic()
        if left <= 0:
            raise TimeoutError(f"not done in {seconds} s")
        return left

    with socket.create_connection((host, port), timeout=remaining()) as connection:
        stream = connection.makefile("rb")

        def exactly(size):
            data = stream.read(size)
            require(len(data) == size, "the server closed the connection")
            return data

        def ask(wanted):
            """Asks for <wanted>, [(name, its address or None)], at once: the bytes of the answers."""
            connection.settimeout(remaining())
            asked, waiting, size = [question(name) for name, _ in wanted], set(range(len(wanted))), 0
            connection.sendall(b"".join(query(asked[number], number) for number in waiting))
            for _ in wanted:
                answer = exactly(int.from_bytes(exactly(2), "big"))
                number = int.from_bytes(answer[:2], "big")
                require(number in waiting, f"an answer to query {number}, which is not open")
                waiting.remove(number)
                name, found = wanted[number]
                judge(name, asked[number], found, answer)
                size += 2 + len(answer)
            return size

        size = sum(ask([(pattern.replace(KEY, str(key)), address(key)) for key in keys[start:start + PIPELINE]])
                   for start in range(0, len(keys), PIPELINE))
        ask([(name, None) for name in outside])
        connection.shutdown(socket.SHUT_WR)
        connection.settimeout(remaining())
        require(stream.read(1) == b"", "the server sent more than its answers")
    return len(keys), size / len(keys)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    commands = parser.add_subparsers(dest="command", required=True)
    writes, checks = commands.add_parser("write"), commands.add_parser("check")
    writes.add_argument("directory")
    checks.add_argument("address")
    checks.add_argument("port", type=int)
    checks.add_argument("--sample", type=int)
    checks.add_argument("--seconds", type=float, default=SECONDS)
    for command in (writes, checks):
        command.add_argument("--names", type=int, default=NAMES)
        command.add_argument("--zone", default=ZONE)
        command.add_argument("--pattern", default=PATTERN)
    given = parser.parse_args(argv)
    zone = given.names, given.zone, given.pattern
    try:
        if given.command == "write":
            print(write(given.directory, *zone))
        else:
            count, mean = check(given.address, given.port, *zone, given.sample, given.seconds)
            print(f"{count} names right, {mean:.3f} bytes an answer with its length; the names outside don't exist")
    except (NamesError, OSError) as error:
        print(f"knot_names.py {given.command}: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
