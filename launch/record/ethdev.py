# Copyright (c) 2025-2026 Minhu Wang. SPDX-License-Identifier: MIT
"""Masstree launcher with ethdev capture in mtd or the stack's daemon."""
import json
from pathlib import Path
import subprocess
import sys
from urllib.parse import quote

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
    *before, server = cell["processes"]
    if before:
        daemon = before[0]
        require(daemon["name"] in ("tas-dp", "vpp"), f"unexpected ethdev daemon {daemon['name']!r}")
        # Include the whole run directory, even when each run's last component is the same.
        shm = f"/stackbench-{backend}-{quote(given['dir'], safe='')}"
        daemon["env"].update(
            LD_PRELOAD=str(Path(server["argv"][0]).parents[1] / "lib/libethdev_record.so"),
            SB_ADDRESS=given["address"],
            SB_PORT=str(given["port"]),
            SB_SHM=shm,
        )
        server["env"]["SB_SHM"] = shm
        cell["leftovers"].append("/dev/shm" + shm)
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
