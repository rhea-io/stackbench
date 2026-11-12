"""ntcp-lab's dpdk_echo matrix: every run's name, what it requests and its argv.

In order: --members 1, 2 and 4 under --steering none, rss, rules and auto, but one member under
rss (dpdk_echo refuses rss on its one queue: there is nothing to spread); --members 4
--steering rules --isolate with a --neighbor entry for the peer; the per-address
mode (no --members) with one --ip per member, the server address first; then the
TSO runs, the same argv plus --request-size 65536 (dpdk_echo's requests are 16
octets by default, and only a write of more than a segment forms a TSO
aggregate): --members 1 --steering auto, --members 4 under every steering and
--members 4 --steering rules --isolate. Every run
takes the server VF with mlx5's dv_flow_en=1, EAL --in-memory, the case's prefix,
the echo peer as --server, and one --cpu per member from the server CPUs after the
first one, which EAL's main lcore takes (dpdk_echo pins it to the first CPU of its
affinity).

Every run opens the same total of connections, matrix()'s `connections`: --members
splits --connections among the members, while the per-address mode opens
--connections from every --ip, so its run gets --connections connections / ADDRESSES.
"""
import ipaddress
import itertools

DEVICE_ARGS = "dv_flow_en=1"
MEMBERS = (1, 2, 4)
STEERINGS = ("none", "rss", "rules", "auto")
ISOLATE_MEMBERS = 4
# dpdk_echo's --request-size: its default, and that of the TSO runs, named -64k.
REQUEST_SIZE = 16
TSO_REQUEST_SIZE = 65536
# (members, steering) of the TSO runs beside the isolated one.
TSO_RUNS = ((1, "auto"), *((4, s) for s in STEERINGS))
# The MSS of the server's segments: the peer's MTU of 1500 less IPv4 (20) and TCP with timestamps (32).
MSS = 1448
# --request-size of the segment runs, named -16k and -2000, and the (members, steering) of each.
SEGMENT_RUNS = (16384, 2000)
SEGMENT_RUN = (1, "auto")
# Networks of the per-address mode, one address each.
ADDRESSES = 4
# METRIC steering of each explicit mode (dpdk_echo's USAGE); auto reports its choice.
STEERING_CODES = {"none": 1, "rss": 2, "rules": 3}
STEERING_NAMES = {code: name for name, code in STEERING_CODES.items()}


class RunError(ValueError):
    pass


def require(value, message):
    if not value:
        raise RunError(message)


def suffix(size):
    """A TSO run's name suffix for its request size: -64k, -16k, -2000."""
    return f"-{size // 1024}k" if size % 1024 == 0 else f"-{size}"


TSO_SUFFIX = suffix(TSO_REQUEST_SIZE)


def shape(size, mss=MSS):
    """The one aggregate a request of `size` octets leaves as where PSH joins it: (segments, octets of
    the last one); 16384 -> (12, 456), 2000 -> (2, 552)."""
    segments = -(-size // mss)
    return segments, size - (segments - 1) * mss


def further_addresses(server, client, prefix, count):
    """`count` addresses of the server's subnet that are neither address in use, lowest first."""
    network = ipaddress.ip_interface(f"{server}/{prefix}").network
    taken = {ipaddress.ip_address(server), ipaddress.ip_address(client)}
    found = [str(a) for a in itertools.islice((a for a in network.hosts() if a not in taken), count)]
    require(len(found) == count, f"{network} has no {count} free addresses beside {server} and {client}")
    return found


def member_cpus(server_cpus, count):
    """One CPU per member, after the first server CPU (EAL's main lcore)."""
    require(len(server_cpus) > count, f"{count} members need {count + 1} server CPUs, not {list(server_cpus)}")
    return list(server_cpus[1:1 + count])


def address_connections(connections, count):
    """Each address's --connections in the per-address mode: `connections` in total over `count`."""
    require(connections % count == 0, f"{connections} connections do not split evenly over {count} addresses")
    return connections // count


def specs():
    """(name, members, steering, isolate, request_size) of every run, in order; members None: the
    per-address mode."""
    runs = [(f"members{n}-{s}", n, s, False, REQUEST_SIZE) for n in MEMBERS for s in STEERINGS
            if (n, s) != (1, "rss")]
    runs.append((f"members{ISOLATE_MEMBERS}-rules-isolate", ISOLATE_MEMBERS, "rules", True, REQUEST_SIZE))
    runs.append((f"per-address{ADDRESSES}", None, None, False, REQUEST_SIZE))
    runs += [(f"members{n}-{s}{TSO_SUFFIX}", n, s, False, TSO_REQUEST_SIZE) for n, s in TSO_RUNS]
    runs.append((f"members{ISOLATE_MEMBERS}-rules-isolate{TSO_SUFFIX}", ISOLATE_MEMBERS, "rules", True,
                 TSO_REQUEST_SIZE))
    n, s = SEGMENT_RUN
    runs += [(f"members{n}-{s}{suffix(size)}", n, s, False, size) for size in SEGMENT_RUNS]
    return runs


def argv(program, device, ips, prefix, server, cpus, duration, connections, members=None, steering=None,
         isolate=False, neighbor=None, request_size=REQUEST_SIZE):
    words = [program, "--dev", device, "--eal", "--in-memory"]
    for ip in ips:
        words += ["--ip", ip]
    words += ["--prefix", str(prefix), "--server", server, "--duration", str(duration),
              "--connections", str(connections)]
    for cpu in cpus:
        words += ["--cpu", str(cpu)]
    if isolate:
        words += ["--isolate", "--neighbor", neighbor]
    if members is not None:
        words += ["--members", str(members), "--steering", steering]
    if request_size != REQUEST_SIZE:
        words += ["--request-size", str(request_size)]
    return words


def matrix(program, pci, server_address, client_address, prefix, port, client_mac, server_cpus, duration,
           connections):
    """Every run: {name, members, steering, isolate, request_size, ips, cpus, argv}."""
    device = f"{pci},{DEVICE_ARGS}"
    peer = f"{client_address}:{port}"
    runs = []
    for name, members, steering, isolate, request_size in specs():
        ips = [server_address] if members else \
            [server_address, *further_addresses(server_address, client_address, prefix, ADDRESSES - 1)]
        cpus = member_cpus(server_cpus, members or len(ips))
        each = connections if members else address_connections(connections, len(ips))
        neighbor = f"{client_address}={client_mac}" if isolate else None
        runs.append(dict(name=name, members=members, steering=steering, isolate=isolate,
                         request_size=request_size, ips=ips, cpus=cpus,
                         argv=argv(program, device, ips, prefix, peer, cpus, duration, each, members,
                                   steering, isolate, neighbor, request_size)))
    return runs
