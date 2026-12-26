"""Link a program with the functions of its .text in another order (test only).

    text_order.py COMPILER ARGUMENT...

CMakeLists.txt puts this before knot-bench's link command. The command runs once as it is, for the linker's map, then
again with the .text input sections of that map sorted by the names of object and function, last name first (the compiler
and the archives already go from first to last, which would leave neighbours together). Nothing is compiled differently
and no other output section is touched: a section is one function where the object has a section for each (Rust), else
the object's whole .text (most C code).
"""

import os
import re
import subprocess
import sys

MAP, SCRIPT = "text-order.map", "text-order.ld"
# What ld's default script places before the rest of .text stays there.
FIRST = """\
    *(.text.unlikely .text.*_unlikely .text.unlikely.*)
    *(.text.exit .text.exit.*)
    *(.text.startup .text.startup.*)
    *(.text.hot .text.hot.*)
"""
STAYS = re.compile(r"\.text\.((unlikely|exit|startup|hot)(\..*)?|.*_unlikely)")


def link(*options):
    subprocess.run([*sys.argv[1:], f"-Wl,-Map={MAP}", *options], check=True)
    with open(MAP) as f:
        text = re.search(r"^\.text\s.*?(?=^\.)", f.read(), re.M | re.S)[0]
    # (section, file) in link order, without the empty ones
    found = re.findall(r"^ (\.\S+)\s+0x[0-9a-f]+\s+0x([0-9a-f]+) (.+)$", text, re.M)
    return [(section, file) for section, size, file in found if int(size, 16)]


def names(sections):
    """Object, function and archive of each section, without the hashes that change with a Rust crate's version."""
    mangled = "\n".join(section.removeprefix(".text").removeprefix(".") for section, _ in sections)
    functions = subprocess.run(["c++filt"], input=mangled, capture_output=True, text=True, check=True).stdout.split("\n")
    return [re.sub(r"\[[0-9a-f]+\]|\b[0-9a-f]{16}\b", "", f"{re.split('[/(]', file)[-1]} {function} {os.path.basename(file)}")
            for function, (_, file) in zip(functions, sections, strict=True)]


before = link()
stay = [s for s in before if STAYS.fullmatch(s[0])]
move = [s for s in before if not STAYS.fullmatch(s[0])]
order = [s for _, s in sorted(zip(names(move), move), key=lambda pair: pair[0], reverse=True)]
with open(SCRIPT, "w") as f:
    # libx.a(y.o) in the map is libx.a:y.o in a script
    lines = [f"    {re.sub(r'[(](.*)[)]$', r':\1', file)}({section})\n" for section, file in order]
    f.write(f".text :\n{{\n{FIRST}{''.join(lines)}}}\n")
if link(f"-Wl,--section-ordering-file={SCRIPT}") != stay + order:
    sys.exit(f"{SCRIPT}: the linker placed .text in another order")
print(f"{len(order)} of {len(before)} .text sections sorted")
