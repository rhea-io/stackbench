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


def argv(variant, owners, address, port, memory_mb, native_args=(), connections=None):
    """memcached of the variant <variant> (its store path) with <owners> owners on <address>:<port>, TCP only,
    caching in <memory_mb> MiB, as root if this process is (memcached requires -u of root); the stack's native
    arguments follow a standalone `--` (stack_controller_run splits memcached's arguments there). With
    <connections>, it admits that many and SPARE_CONNECTIONS more; without, its default of 1024 in all. It has no
    option that binds a worker to a CPU (thread.c: every worker's cpu is -1)."""
    command = [f"{variant}/{EXECUTABLE}", "-U", "0", "-l", address, "-p", str(port), "-t", str(owners), "-m",
               str(memory_mb)]
    if connections is not None:
        command += ["-c", str(connections + SPARE_CONNECTIONS)]
    if os.geteuid() == 0:
        command += ["-u", "root"]
    return command + ["--", *native_args] if native_args else command
