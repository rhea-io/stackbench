#!/usr/bin/env python3
"""Stackbench live test framework.

    tests/run.py boot --kernel K --out DIR
    tests/run.py --benchmark B (--all | --backend V ...) --workers 1,2 [--plan [--json]] --pf PF --out DIR
"""
from pathlib import Path
import sys

if sys.version_info < (3, 10):
    sys.exit("tests/run.py needs Python >= 3.10")
# Also under `python3 -I`, which the privileged re-execution uses.
tests = Path(__file__).resolve().parent
sys.path[:0] = [str(tests.parent / "launch"), str(tests)]

from harness.cli import main  # noqa: E402

if __name__ == "__main__":
    sys.exit(main())
