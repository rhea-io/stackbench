"""The evalsync manager of one server launch, a framework script that a plugin
runs with its own interpreter (one with evalsync; the agent's Python has none):
plugin.Context.framework_script(EVALSYNC_MANAGER).

    evalsync_manager.py --experiment ID --client NAME --state FILE --measuring-seconds S --end-seconds E

Binds the experiment's manager, then records in FILE (JSON, replaced atomically
at each step): `listening` once the server may start, `measuring` once the
server entered measurement within S seconds (with the `workers` connected by
then), and within E more seconds `ended` (every worker DONE or ERROR), `done`
(the server's state is DONE) and `measurement_done` (it ended its
measurement). Exits 0 only if all hold. Stopped by SIGTERM, it records the
`workers` connected by then and `stopped`.
"""
import argparse
import json
import os
from pathlib import Path
import signal
import sys

from evalsync.manager import ExperimentManager
from evalsync.proto.sync_pb2 import ServiceState


def save(path, value):
    temporary = Path(f"{path}.tmp")
    temporary.write_text(json.dumps(value, indent=2) + "\n")
    os.replace(temporary, path)


def stopped(number, _):
    raise SystemExit(128 + number)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--experiment", required=True)
    parser.add_argument("--client", required=True)
    parser.add_argument("--state", type=Path, required=True)
    parser.add_argument("--measuring-seconds", type=float, required=True)
    parser.add_argument("--end-seconds", type=float, required=True)
    args = parser.parse_args(argv)
    signal.signal(signal.SIGTERM, stopped)
    state = dict(experiment=args.experiment, client=args.client, listening=False, measuring=False, ended=False,
                 done=False, measurement_done=False, workers={})
    manager = ExperimentManager(args.experiment, 1)
    try:
        state["listening"] = True
        save(args.state, state)
        manager.wait_for_all_measuring(timeout=args.measuring_seconds)
        with manager.state_cond:
            workers = dict(manager.connected_workers)
        state.update(measuring=manager.all_workers_entered_measurement(),
                     workers={k: ServiceState.Name(v) for k, v in workers.items()})
        save(args.state, state)
        if not state["measuring"]:
            return 1
        manager.wait_for_end_of_all_workers(timeout=args.end_seconds)
        with manager.state_cond:
            workers = dict(manager.connected_workers)
            done_measuring = set(manager.measurement_done_workers)
        state.update(workers={k: ServiceState.Name(v) for k, v in workers.items()},
                     ended=bool(workers) and all(v in (ServiceState.DONE, ServiceState.ERROR)
                                                 for v in workers.values()),
                     done=workers.get(args.client) == ServiceState.DONE,
                     measurement_done=args.client in done_measuring)
        save(args.state, state)
        return 0 if state["ended"] and state["done"] and state["measurement_done"] else 1
    except SystemExit:
        with manager.state_cond:
            workers = dict(manager.connected_workers)
        state.update(stopped=True, workers={k: ServiceState.Name(v) for k, v in workers.items()})
        save(args.state, state)
        raise
    finally:
        manager.cleanup()


if __name__ == "__main__":
    sys.exit(main())
