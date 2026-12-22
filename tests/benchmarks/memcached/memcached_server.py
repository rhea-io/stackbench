"""How memcached (benchmarks/memcached) starts and stops on every stack: the one statement of it, for the
guest module (guest.py) and for bin/stackbench-launch (tests/launch), each of which has this file beside it."""
import os
from signal import SIGTERM

NAME = "memcached"
EXECUTABLE = "bin/memcached"
STOP = SIGTERM
# Its listen() on the load port (-b's default: benchmarks/memcached/memcached.c settings_init()).
LISTEN_BACKLOG = 1024
# The most memory it caches in (-m, MiB): no eviction of the load's keys (host.py LOAD_KEYS, VALUE_SIZE).
MEMORY_MB = 1024
# What -c allows beyond the load's connections. On kernel sockets it bounds every descriptor of the process
# (memcached.c account_startup_fds(), RLIMIT_NOFILE), and a connection over it is answered with an error.
SPARE_CONNECTIONS = 1024
# -o: no background thread, for a load of at most 196,608 keys, none of which expires or is evicted: the LRU maintainer
# and crawler, the slab mover and the hash table's expansion have nothing to do for it. The table has the size it would
# grow to for the load's 100,000 keys: 2^16 buckets, the default, expand beyond 98,304 (assoc.c assoc_start_expand()).
# Left are the main thread, which sets the clock once a second (memcached.c clock_handler()), and the logger, which
# has no option and sleeps for as long as nobody watches (logger.c logger_thread()). Without the maintainer the LRU
# lists are not segmented, and a worker moves an item to its list's head itself, at most once in 60 s (items.c
# do_item_update()).
NO_BACKGROUND = "hashpower=17,no_hashexpand,no_lru_crawler,no_lru_maintainer,no_slab_reassign"


def argv(variant, owners, address, port, memory_mb, native_args=(), connections=None, options=None):
    """memcached of the variant <variant> (its store path) with <owners> owners on <address>:<port>, TCP only,
    caching in <memory_mb> MiB, as root if this process is (memcached requires -u of root); the stack's native
    arguments follow a standalone `--` (stack_controller_run splits memcached's arguments there). With
    <connections>, it admits that many and SPARE_CONNECTIONS more; without, its default of 1024 in all. <options>:
    its extended options, -o's. It has no option that binds a worker to a CPU (thread.c: every worker's cpu is -1)."""
    command = [f"{variant}/{EXECUTABLE}", "-U", "0", "-l", address, "-p", str(port), "-t", str(owners), "-m",
               str(memory_mb)]
    if connections is not None:
        command += ["-c", str(connections + SPARE_CONNECTIONS)]
    if options is not None:
        command += ["-o", options]
    if os.geteuid() == 0:
        command += ["-u", "root"]
    return command + ["--", *native_args] if native_args else command
