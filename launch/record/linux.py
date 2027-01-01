"""masstree.linux's cell launcher with the eBPF latency recorder (launch-record.masstree.linux.ebpf)."""
import json
from pathlib import Path
import shutil
import subprocess
import sys

sys.path.insert(0, str(Path(__file__).parent))
import record as rec
from record import (RecordError, analyse, base_cpus, check_cpus, core, load_meta, make_scratch, options, place,
                    require)


def launch(launcher, loader, split, fill, default_delay_ms, given, meta_path=None):
    meta = load_meta(meta_path)
    base, extra = base_cpus(meta, "linux"), meta["record"]["linux"]["ebpf"]["recorder_cpus"]
    require(type(given) is dict, "the input must be an object")
    require(type(given.get("app")) is dict, "app must be an object")
    given = dict(given, app=given["app"].copy())
    record, legacy = options(given["app"], "Linux", default_delay_ms)
    cpus = given.get("cpus")
    if record is None:
        check_cpus(cpus, base, core)
        given["cpus"] = cpus[:base]
    elif legacy:
        require(record["interruptions"] is True, "app: Linux needs interruptions enabled")
        require(type(cpus) is list and len(cpus) >= base + extra and core(cpus[-1]).isdisjoint(cpus[:-1]),
                "cpus: the recorder needs its own core")
        recording = place(record["dir"], given["dir"])
        reader_cpu = cpus[-1]
    else:
        check_cpus(cpus, base + extra, core)
        given["cpus"] = cpus[:base]
        reader_cpu = cpus[base]
    started = subprocess.run([launcher], input=json.dumps(given), stdout=subprocess.PIPE, text=True)
    require(started.returncode == 0, f"{launcher} ended with {started.returncode}")
    cell = json.loads(started.stdout)
    if record is None:
        return cell  # as the ordinary cell: one variable more moves the stack
    server, = cell["processes"]
    cell.pop("anon_huge_pages", None)  # The runner can only supply analyse.py's PID.
    if legacy:
        server["env"].update(
            SB_RECORD=loader, SB_SERVER=str(cpus[0]), SB_READER=str(reader_cpu),
            SB_OUT=recording, SB_PORT=str(given["port"]),
            SB_INTERFACE=given["nic"]["interface"], SB_AFTER=str(fill),
            SB_DELAY=str(record["delay_ms"]), SB_WINDOW=str(record["window_ms"]),
        )
        analyse(server, split, given["dir"], recording)
        print("stackbench-launch record masstree.linux.ebpf: Linux streams to disk without enforcing max_requests",
              file=sys.stderr)
        Path(recording).parent.mkdir()
        return cell
    scratch = make_scratch(given["dir"], rec.SCRATCH_ROOT)
    try:
        recording = str(scratch / "latency.rec")
        server["env"].update(
            SB_RECORD=loader, SB_SERVER=str(cpus[0]), SB_READER=str(reader_cpu),
            SB_OUT=recording, SB_PORT=str(given["port"]),
            SB_INTERFACE=given["nic"]["interface"], SB_AFTER=str(fill),
            SB_DELAY=str(record["delay_ms"]), SB_WINDOW=str(record["duration_ms"]),
        )
        analyse(server, split, given["dir"], recording)
        return cell
    except BaseException:
        shutil.rmtree(scratch, ignore_errors=True)
        raise


def main(launcher, loader, split, fill, default_delay_ms, meta_path=None):
    try:
        print(json.dumps(launch(launcher, loader, split, fill, default_delay_ms, json.load(sys.stdin),
                                meta_path=meta_path), indent=1))
    except (RecordError, OSError, ValueError, KeyError, TypeError) as error:
        sys.exit(f"stackbench-launch record masstree.linux.ebpf: {error!r}")


if __name__ == "__main__":
    main(*sys.argv[1:])
