#!/usr/bin/env python3
"""Keep stack implementation details out of application code and build logic.

Pass benchmark directory names; defaults to the original Masstree check.
"""
from pathlib import Path
import re
import sys

benchmarks = Path(__file__).resolve().parents[3] / "benchmarks"
forbidden = re.compile(
    r"\bUSE_(?:CALADAN|IX|MTCP|TAS|LINUX|LYCO|EPOLL_URING)\b"
    r"|\bmux_caladan_\w+|Caladan::|caladan_support|caladan_libc"
    r"|#\s*include\s*[<\"]runtime/|stacks/caladan"
)
violations = []
applications = sys.argv[1:] or ["masstree"]
for name in applications:
    application = benchmarks / name
    assert application.is_dir(), f"Unknown benchmark: {name}"
    for path in sorted(application.rglob("*")):
        if path.is_file() and (path.suffix in (".c", ".cc", ".h", ".hh", ".sh", ".cmake")
                               or path.name == "CMakeLists.txt"):
            for number, line in enumerate(path.read_text().splitlines(), 1):
                if forbidden.search(line):
                    violations.append(f"{path.relative_to(benchmarks)}:{number}: {line}")
assert not violations, "Backend-specific application code:\n" + "\n".join(violations)
print(f"Backend-neutral source/build boundary ({', '.join(applications)}): PASS")
