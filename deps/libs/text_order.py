"""Run a server's CMake link once normally and once per numbered order of its .text input sections.

A section holds one function where the compiler gives it its own section (Rust), otherwise a group of
functions that move together (most C objects). The normal link supplies the map for all the orders.
"""

from collections import Counter
import hashlib
import os
from pathlib import Path
import random
import re
import subprocess
import sys

MAP, SCRIPT = Path("text-order.map"), Path("text-order.ld")
# What ld's default script places before the rest of .text stays there.
FIRST = """\
    *(.text.unlikely .text.*_unlikely .text.unlikely.*)
    *(.text.exit .text.exit.*)
    *(.text.startup .text.startup.*)
    *(.text.hot .text.hot.*)
"""
STAYS = re.compile(r"\.text\.((unlikely|exit|startup|hot)(\..*)?|.*_unlikely)")


def link(command, *options):
    subprocess.run([*command, f"-Wl,-Map={MAP}", *options], check=True)
    text = re.search(r"^\.text\s.*?(?=^\.)", MAP.read_text(), re.M | re.S)[0]
    found = re.findall(r"^ (\.\S+)\s+0x[0-9a-f]+\s+0x([0-9a-f]+) (.+)$", text, re.M)
    return [(section, file, int(size, 16)) for section, size, file in found]


def names(sections):
    """Demangled names without the hashes that change with a Rust crate's version."""
    mangled = "\n".join(section.removeprefix(".text").removeprefix(".") for section, _, _ in sections)
    functions = subprocess.run(["c++filt"], input=mangled, capture_output=True, text=True, check=True).stdout.split("\n")
    return [re.sub(r"\[[0-9a-f]+\]|\b[0-9a-f]{16}\b", "", function or os.path.basename(file))
            for function, (_, file, _) in zip(functions, sections, strict=True)]


shifts = sys.argv[1] == "shifts"
command = sys.argv[2:] if shifts else sys.argv[1:]
before = link(command)
# Only the normal link owns Ninja's depfile. Replacing it would trigger another link at install.
command = [arg for arg in command if not arg.startswith("-Wl,--dependency-file=")]
output = command.index("-o") + 1
program = Path(command[output]).name
stay = [s for s in before if STAYS.fullmatch(s[0])]
move = [s for s in before if not STAYS.fullmatch(s[0])]
# Keep the old key for the first occurrence; suffix repeats in map order.
seen = Counter()
named = []
for name, piece in zip(names(move), move, strict=True):
    named.append((f"{name}\0{seen[name]}" if seen[name] else name, piece))
    seen[name] += 1
for number in (range(25) if shifts else range(31)):
    order = before if shifts else move if not number else [s for _, s in sorted(named, key=lambda pair: hashlib.sha256(f"{pair[0]}\0{number}".encode()).digest())]
    # libx.a(y.o) in the map is libx.a:y.o in a script.
    lines = [f"    {re.sub(r'[(](.*)[)]$', r':\1', file)}({section})\n" for section, file, _ in order]
    if shifts:
        rng = random.Random(number)
        # Keep empty inputs for ld's normal alignment, but pad only code.
        FIRST = f"    . += {16 * rng.randrange(256) if number else 0};\n"
        for i, (_, _, size) in enumerate(order):
            if number and size and rng.randrange(16) == 0:
                lines[i] = "    . += 16;\n" + lines[i]
        SCRIPT = Path(os.environ["out"]) / f"s{number}.ld"
        SCRIPT.parent.mkdir(exist_ok=True)
        stay = []
    SCRIPT.write_text(f".text :\n{{\n{FIRST}{''.join(lines)}}}\n")
    target = Path(os.environ["out"]) / f"n{number}" / "bin" / program
    if shifts or not number:
        target = SCRIPT.with_suffix("") / "bin" / program if number else Path(command[output])
    target.parent.mkdir(parents=True, exist_ok=not number)
    command[output] = target
    if link(command, f"-Wl,--section-ordering-file={SCRIPT}") != stay + order:
        sys.exit(f"{target}: .text sections differ in name, size or order")
