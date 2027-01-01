# Copyright (c) 2025-2026 Minhu Wang. SPDX-License-Identifier: MIT
"""masstree.{fstack,iip}'s cell launcher with the in-process ethdev latency recorder."""
import json
from pathlib import Path
import subprocess
import sys

sys.path.insert(0, str(Path(__file__).parent))

from record import RecordError, options, require  # noqa: E402


def launch(launcher, backend, fill, default_delay_ms, given):
    require(type(given) is dict, "the input must be an object")
    require(type(given.get("app")) is dict, "app must be an object")
    require(type(given["app"].get("record")) is dict, f"{backend} requires an app.record object with duration_ms")
    given = dict(given, app=given["app"].copy())
    record, legacy = options(given["app"], backend, default_delay_ms)
    require(not legacy, "app: record has unknown fields; only duration_ms and delay_ms are allowed")
    started = subprocess.run([launcher], input=json.dumps(given), stdout=subprocess.PIPE, text=True)
    require(started.returncode == 0, f"{launcher} ended with {started.returncode}")
    cell = json.loads(started.stdout)
    server, = cell["processes"]
    server["env"].update(
        SB_OUT=str(Path(given["dir"]) / "latency.csv"),
        SB_ADDRESS=given["address"],
        SB_AFTER=str(fill),
        SB_DELAY=str(record["delay_ms"]),
        SB_WINDOW=str(record["duration_ms"]),
    )
    server["stop_timeout_s"] = 300
    return cell


def main(launcher, backend, fill, default_delay_ms):
    try:
        print(json.dumps(launch(launcher, backend, fill, default_delay_ms, json.load(sys.stdin)), indent=1))
    except (RecordError, OSError, ValueError, KeyError, TypeError) as error:
        sys.exit(f"stackbench-launch record masstree.{backend}: {error!r}")


if __name__ == "__main__":
    main(*sys.argv[1:])
