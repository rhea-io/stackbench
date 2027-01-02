# Copyright (c) 2025-2026 Minhu Wang. SPDX-License-Identifier: MIT
"""bin/stackbench-plan of the recorder beside the NIC sniffer (record.py): plan.py's, whose last postprocess hook packs
the files of a "keep" run (pack.cc)."""
import json
from pathlib import Path
import sys

import plan as launch_plan
from stacks import StackError


def plan(cell, text, root, *, packer, delegate, tools=None):
    result = launch_plan.plan(cell, text, root, delegate=delegate, recorder=True, tools=tools)
    server = result["tasks"][-1]["env"]
    if server.get("SB_MARKS", "/dev/null") != "/dev/null":
        sniffer, = (task["env"] for task in result["tasks"] if task["name"] == "nic-sniffer")
        files = [sniffer["SB_SNIFF"], server["SB_MARKS"], *(server[name] for name in ("SB_PDUS", "SB_OUT", "SB_ARRIVALS", "SB_FRAMES") if name in server)]
        result["hooks"]["postprocess"].append(dict(name="pack-recordings", argv=[packer, "pack", *files], privileged=True))
    return result


def main(cell, root="/", **options):
    try:
        print(json.dumps(plan(cell, sys.stdin.read(), Path(root), **options), indent=1))
    except (StackError, OSError, ValueError, KeyError, TypeError) as error:
        print(f"stackbench-plan {cell['app']}.{cell['stack']}: {error}", file=sys.stderr)
        return 1
    return 0
