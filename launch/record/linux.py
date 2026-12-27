"""masstree.linux's cell launcher with the latency recorder."""
import json
from pathlib import Path
import subprocess
import sys

sys.path.insert(0, str(Path(__file__).parent))
from record import KEYS, RecordError, analyse, core, place, require


def launch(launcher, loader, split, fill, given):
    app, cpus = given["app"], given["cpus"]
    require(app.get("threads", 1) == 1, "app: the Linux recorder needs one thread")
    record = app.pop("record")
    env = {}  # as the ordinary cell: one variable more moves the stack
    if record is not None:
        require(set(record) == KEYS, f"app: record has {sorted(record)}, expected {sorted(KEYS)}")
        require(record["interruptions"] is True, "app: Linux needs interruptions enabled")
        require(len(cpus) > 1 and core(cpus[-1]).isdisjoint(cpus[:-1]), "cpus: the recorder needs its own core")
        env = dict(SB_RECORD=loader, SB_SERVER=str(cpus[0]), SB_READER=str(cpus[-1]),
                   SB_OUT=place(record["dir"], given["dir"]), SB_PORT=str(given["port"]),
                   SB_INTERFACE=given["nic"]["interface"], SB_AFTER=fill,
                   SB_DELAY=str(record["delay_ms"]), SB_WINDOW=str(record["window_ms"]))
    started = subprocess.run([launcher], input=json.dumps(given), stdout=subprocess.PIPE, text=True)
    require(started.returncode == 0, f"{launcher} ended with {started.returncode}")
    cell = json.loads(started.stdout)
    server, = cell["processes"]
    server["env"].update(env)
    if record is not None:
        analyse(server, split, given["dir"], env["SB_OUT"])
    return cell


if __name__ == "__main__":
    try:
        print(json.dumps(launch(*sys.argv[1:], json.load(sys.stdin)), indent=1))
    except (RecordError, OSError, ValueError, KeyError, TypeError) as error:
        sys.exit(f"stackbench-launch record masstree.linux: {error!r}")
