"""How mtd (benchmarks/masstree) starts and stops on every stack: the one statement of it, for the
guest module (guest.py) and for bin/stackbench-launch (tests/launch), each of which has this file beside it."""
from signal import SIGINT

NAME = "mtd"
EXECUTABLE = "bin/mtd"
# Its only clean exit.
STOP = SIGINT
# Its listen() on the load port (benchmarks/masstree/mtd.cc).
LISTEN_BACKLOG = 4096


def argv(variant, owners, port, native_args=(), cores=(), *, logging):
    """mtd of the variant <variant> (its store path) with <owners> owners on <port>; the stack's native
    arguments follow a standalone `--` (stack_controller_run splits mtd's arguments there). With <cores>, one
    CPU per owner, mtd binds owner k's thread to cores[k] (mtd.cc opt_pin, opt_cores), which only a stack of the
    executor's STACK_WORKER_THREAD_AFFINITY takes; without, its threads run on any CPU of the process."""
    command = [f"{variant}/{EXECUTABLE}", *([] if logging else ["--no-log"]), f"--threads={owners}", f"--port={port}"]
    if cores:
        command += ["--pin", f"--cores={','.join(map(str, cores))}"]
    return command + ["--", *native_args] if native_args else command
