"""masstree.linux's cell launcher with the latency recorder."""
import json
from pathlib import Path
import subprocess
import sys

sys.path.insert(0, str(Path(__file__).parent))
from record import RecordError, analyse, core, options, place, require


def launch(launcher, loader, split, fill, given):
    given = dict(given, app=given["app"].copy())
    cpus = given["cpus"]
    record = options(given["app"], "Linux")
    if record is not None:
        require(record["interruptions"] is True, "app: Linux needs interruptions enabled")
        require(len(cpus) > 1 and core(cpus[-1]).isdisjoint(cpus[:-1]), "cpus: the recorder needs its own core")
        env = dict(SB_RECORD=loader, SB_SERVER=str(cpus[0]), SB_READER=str(cpus[-1]),
                   SB_OUT=place(record["dir"], given["dir"]), SB_PORT=str(given["port"]),
                   SB_INTERFACE=given["nic"]["interface"], SB_AFTER=fill,
                   SB_DELAY=str(record["delay_ms"]), SB_WINDOW=str(record["window_ms"]))
    started = subprocess.run([launcher], input=json.dumps(given), stdout=subprocess.PIPE, text=True)
    require(started.returncode == 0, f"{launcher} ended with {started.returncode}")
    cell = json.loads(started.stdout)
    if record is None:
        return cell  # as the ordinary cell: one variable more moves the stack
    server, = cell["processes"]
    server["env"].update(env)
    cell.pop("anon_huge_pages", None)  # The runner can only supply analyse.py's PID.
    analyse(server, split, given["dir"], env["SB_OUT"])
    print("stackbench-launch record masstree.linux: Linux streams to disk without enforcing max_requests",
          file=sys.stderr)
    Path(env["SB_OUT"]).parent.mkdir()
    return cell


if __name__ == "__main__":
    try:
        print(json.dumps(launch(*sys.argv[1:], json.load(sys.stdin)), indent=1))
    except (RecordError, OSError, ValueError, KeyError, TypeError) as error:
        sys.exit(f"stackbench-launch record masstree.linux: {error!r}")
