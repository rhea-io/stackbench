"""Link our programs and libraries again with the same functions in the same order and filler between them.

record LD ARG...            what the compilers call for ld in a kit's build: links, and keeps the link's inputs
any PACKAGE PROGRAM         whether PACKAGE has an ELF file to load
kit PACKAGE PROGRAM OUT     after that build: the links of PACKAGE's ELF files, each shown to give PACKAGE's file
link K PACKAGE PROGRAM KIT OUT [OLD NEW]...
                            PACKAGE as layout K: its ELF files linked again, every store path OLD in it now NEW

PROGRAM: which of PACKAGE's programs are meant beside its shared libraries: one by its name, all (""), none ("-").
"""
from bisect import bisect_left
import json
import os
from pathlib import Path
import random
import re
import shlex
import shutil
import struct
import subprocess
import sys

# The filler, in steps of 16 bytes or of the section's alignment where that is larger: 0 to 4,080 bytes in front of the
# first function, a step before one function in 16, 0 to 4,080 bytes before one in N. N is a 32nd of the file's
# functions, so that a small file moves in as many parts as a large one, but never below 32 or above 256. Only a section
# can be moved: what falls before a later function of one (most C objects hold all theirs in one) goes before the next.
STEP, STEP_ONE_IN, PAGE, PARTS, PAGE_ONE_IN = 16, 16, 4096, 32, (32, 256)
TOP = os.environ.get("NIX_BUILD_TOP", "/build")
LINKS = Path(TOP, "layout-links")


def expanded(args):
    for arg in args:
        yield from expanded(shlex.split(Path(arg[1:]).read_text())) if arg.startswith("@") else [arg]


def run(*command, **options):
    return subprocess.run([str(part) for part in command], check=True, stdout=subprocess.PIPE, text=True, **options).stdout


def record(ld, *args):
    args = list(expanded(args))
    if "-o" not in args or {"-r", "-i", "--relocatable"} & {*args}:
        os.execv(ld, [ld, *args])
    if any(arg.startswith("-Map") for arg in args):
        sys.exit("layouts: this link writes a map of its own")
    if any(arg.endswith("/LLVMgold.so") for arg in args):
        # Clang's plugin makes its object again in a layout's link, under this name; its own choice is another each time.
        args += [f"-plugin-opt=obj-path={TOP}/{os.path.basename(args[args.index('-o') + 1])}.lto.o"]
    here = LINKS / str(os.getpid())
    here.mkdir(parents=True)
    # gcc's plugin then keeps the objects that it makes of the LTO ones.
    keeping = {**os.environ, "COLLECT_GCC_OPTIONS": os.environ.get("COLLECT_GCC_OPTIONS", "") + " '-save-temps'"}
    code = subprocess.run([ld, *args, f"-Map={here}/map"], env=keeping).returncode
    # ld --version links nothing.
    if code or not (here / "map").exists():
        sys.exit(code)
    loaded = re.findall(r"^LOAD (.+)$", (here / "map").read_text(), re.M)
    # ThinLTO numbers the objects after the first: .o, .o1, .o2, ...
    made = [name for name in loaded if re.search(r"\.o\d*$", name) and name not in args]
    inputs = loaded + [arg.split("=", 1)[-1] for arg in args]
    kept, gone = [], []
    for path in dict.fromkeys(os.path.abspath(name) for name in inputs):
        if path.startswith(TOP + "/") and not os.path.isdir(path) and path != os.path.abspath(args[args.index("-o") + 1]):
            if os.path.exists(path):
                Path(f"{here}/tree{path}").parent.mkdir(parents=True, exist_ok=True)
                os.link(os.path.realpath(path), f"{here}/tree{path}")
                kept.append(path)
            elif path in {os.path.abspath(name) for name in inputs[:-len(args)]}:
                gone.append(path)
    (here / "link.json").write_text(json.dumps(dict(ld=ld, args=args, made=made, cwd=os.getcwd(), top=TOP, files=kept, gone=gone,
                                                    strip=not os.environ.get("dontStrip"))))


def elves(package, program=""):
    """{path: the name it was linked as} of the shared libraries in PACKAGE and of the programs that PROGRAM means."""
    found = {}
    for path in sorted(Path(package).rglob("*")):
        if path.is_file() and not path.is_symlink():
            with path.open("rb") as file:
                head = file.read(18)
            name = re.sub(r"^\.(.*)-wrapped$", r"\1", path.name)
            if head[:4] == b"\x7fELF" and head[16] in (2, 3) and (program in ("", name) or re.search(r"\.so(\.|$)", name)):
                found[path] = name
    return found


def inside(tree, item, file):
    """Where the build's FILE is in a kit's TREE; relative names are the same in both."""
    return tree + file if file.startswith(item["top"] + "/") else file


def lld(item):
    """Whether LLD made ITEM: rustc's linker, with another map and no --section-ordering-file."""
    return item["ld"].endswith("/ld.lld")


def link(kit, item, target, script=None):
    """Link ITEM of KIT again to TARGET, finished as Nix's fixup does; its .text sections: [(section, file, size, address)]."""
    tree = f"{kit}/tree"
    args = []
    # gcc's plugin gives ld the objects made of LTO's after all others: it runs here, too, but gets the recorded ones.
    named = Path(TOP, "lto-wrapper")
    named.write_text(f"#!/bin/sh\nprintf '%s\\n' {shlex.join(item['made'])}\n")
    named.chmod(0o755)
    for before, arg in zip([""] + item["args"], item["args"]):
        if before == "-plugin" or arg.startswith("-plugin"):
            args += [f"-plugin-opt={named}" if arg.endswith("/lto-wrapper") else arg] if item["made"] else []
        elif not arg.startswith("--dependency-file"):
            # (where a path begins: a source tree has a build/ of its own)
            here = re.sub(rf"(^-[LT]|^|[=:,]){re.escape(item['top'])}/", rf"\g<1>{tree}{item['top']}/", arg)
            # A RUNPATH goes into the file and keeps its length; ld finds the libraries' own libraries in the kit.
            args += [arg, "-rpath-link", here] if before == "-rpath" else [here]
    args[args.index("-o") + 1] = str(target)
    run(item["ld"], *args, f"-Map={target}.map", *([f"{'-T' if lld(item) else '--section-ordering-file='}{script}"] if script else []),
        cwd=tree + item["cwd"], env={**os.environ, "COLLECT_GCC_OPTIONS": "'-save-temps'"})
    text = Path(f"{target}.map").read_text()
    os.remove(f"{target}.map")
    Path(f"{target}.lto_wrapper_args").unlink(missing_ok=True)
    if lld(item):
        found = re.findall(r"^ *(\w+) +\w+ +(\w+) +\d+ {9}(\S.*):\((\.text\S*)\)$", text, re.M)
        found = [(section, address, size, file) for address, size, file, section in found]
    else:
        text = re.search(r"^\.text\s.*?(?=^\.)", text, re.M | re.S)[0]
        found = re.findall(r"^ (\.\S+)\s+0x([0-9a-f]+)\s+0x([0-9a-f]+) (.+)$", text, re.M)
    return [(section, file.removeprefix(tree), int(size, 16), int(address, 16)) for section, address, size, file in found]


def runpath(file):
    """The bytes of FILE and where its RUNPATH starts in them, None without one."""
    data = Path(file).read_bytes()
    places = {name: (int(start, 16), int(size, 16)) for name, start, size in
              re.findall(r"\] \.(dynstr|dynamic) +\S+ +\S+ (\S+) (\S+)", run("readelf", "-SW", file))}
    start, size = places.get("dynamic", (0, 0))
    found = [value for tag, value in struct.iter_unpack("<QQ", data[start:start + size]) if tag in (15, 29)]
    return data, places["dynstr"][0] + found[0] if found else None


def finish(item, target, ordinary):
    """What came after ORDINARY's link: strip and the edits of its RUNPATH."""
    if item["strip"]:
        run("strip", "-p", *(["-S"] if " .symtab " in run("readelf", "-SW", ordinary) else []), target)
    (data, here), (source, there) = runpath(target), runpath(ordinary)
    if here:
        length = data.index(b"\0", here) - here
        # Demikernel sets a longer RUNPATH after Nix has shrunk it. patchelf moves the string table for it.
        path = source[there:source.index(b"\0", there)]
        if len(path) > length:
            run("patchelf", "--shrink-rpath", target)
            run("patchelf", "--set-rpath", os.fsdecode(path), target)
        else:
            Path(target).write_bytes(data[:here] + source[there:there + length] + data[here + length:])


def same(*files):
    """Whether two ELF files are the same but for the order of their dynamic strings, which a link without LTO's plugin changes."""
    views = []
    for file in files:
        data = bytearray(Path(file).read_bytes())
        for start, size in re.findall(r"\] \.(?:dynstr|dynsym|dynamic|gnu\.version_[rd]) +\S+ +\S+ (\S+) (\S+)", run("readelf", "-SW", file)):
            data[int(start, 16):int(start, 16) + int(size, 16)] = bytes(int(size, 16))
        views.append((data, run("readelf", "-dVW", "--dyn-syms", file)))
    return views[0] == views[1]


def functions(program):
    """[(address, size, name)] of PROGRAM's functions, in their order."""
    lines = [line.split() for line in run("nm", "-S", "--defined-only", program).splitlines()]
    return sorted((int(f[0], 16), int(f[1], 16), f[3]) for f in lines if len(f) == 4 and f[2] in "tTwWi" and int(f[1], 16))


def alignments(kit, item, files):
    """{(section, file): its alignment} of the .text sections in FILES, named as link() names them."""
    tree, found, file = f"{kit}/tree", {}, None
    paths = sorted({re.sub(r"\([^()]*\)$", "", inside(tree, item, file)) for file in files})
    for line in run("readelf", "-SW", *paths, paths[0], cwd=tree + item["cwd"]).splitlines():
        if line.startswith("File: "):
            file = line[6:].removeprefix(tree)
        elif fields := re.match(r"\s*\[ *\d+\] (\.text\S*) .* (\d+)$", line):
            found[fields[1], file] = max(found.get((fields[1], file), 1), int(fields[2]))
    return found


def renamer(names):
    """The function that puts NEW for OLD in bytes, for NAMES = OLD NEW...; no byte may move."""
    renames = [(old.encode(), new.encode()) for old, new in zip(names[::2], names[1::2], strict=True)]
    if any(len(old) != len(new) for old, new in renames):
        sys.exit("layouts: a store path would change its length")

    def renamed(data):
        for old, new in renames:
            data = data.replace(old, new)
        return data

    return renamed


def keep(package, program, out):
    """The kit OUT of PACKAGE: the links whose results it installs, with their inputs."""
    links, kept, again = {}, {}, Path(TOP, "layout-again")
    for file in sorted(LINKS.glob("*/link.json"), key=os.path.getmtime):
        item = json.loads(file.read_text())
        links[os.path.basename(item["args"][item["args"].index("-o") + 1])] = item, file.parent / "tree"
    Path(out, "tree").mkdir(parents=True)
    for path, name in elves(package, program).items():
        item, tree = links.get(name, ({"gone": "it"}, None))
        if item["gone"]:
            print(f"layouts: {path} can't be linked again, {item['gone']} wasn't recorded")
            continue
        for file in item["files"]:
            target = Path(f"{out}/tree{file}")
            target.parent.mkdir(parents=True, exist_ok=True)
            if target.exists() and target.read_bytes() != Path(f"{tree}{file}").read_bytes():
                sys.exit(f"layouts: {file} changed between two links")
            shutil.copy(f"{tree}{file}", target)
        Path(f"{out}/tree{item['cwd']}").mkdir(parents=True, exist_ok=True)
        sections = link(out, item, again)
        starts = sorted({address for address, _, _ in functions(again)})
        finish(item, again, path)
        if not same(again, path):
            sys.exit(f"layouts: linked again, {path} has other bytes")
        align = alignments(out, item, {file for _, file, _, _ in sections})
        item["sections"] = [(section, file, size, align.get((section, file), 1),
                             bisect_left(starts, address + size) - bisect_left(starts, address))
                            for section, file, size, address in sections]
        kept[str(path.relative_to(package))] = item
    Path(out, "links.json").write_text(json.dumps(kept))


def script(item, key, tree):
    """The order of ITEM's sections as it is, with the filler drawn from KEY."""
    draw = random.Random(key)
    one_in = min(max(sum(count for *_, count in item["sections"]) // PARTS, PAGE_ONE_IN[0]), PAGE_ONE_IN[1])
    steps, large, lines = 0, [draw.randrange(PAGE)], []
    for section, file, _, align, count in item["sections"]:
        step = max(STEP, align)
        for i in range(max(count, 1)):
            if count:
                steps += draw.randrange(STEP_ONE_IN) == 0
                large += [draw.randrange(PAGE)] if draw.randrange(one_in) == 0 else []
            if i == 0:
                lines.append(f". += {steps * step + sum(size - size % step for size in large)};")
                steps, large = 0, []
        # libx.a(y.o) in the map is libx.a:y.o in a script. A pattern for what LTO made: ld would open a plain name at once.
        name = re.sub(r"o(?=\d*$)", "[o]", file) if file in item["made"] else re.sub(r"\((.*)\)$", r":\1", inside(tree, item, file))
        lines.append(f"{name}({section})")
    text = ".text :\n{\n" + "\n".join(lines) + "\n}\n"
    return f"SECTIONS {{\n{text}}} INSERT BEFORE .init;\n" if lld(item) else text


def shift(number, package, program, kit, out, *names):
    """PACKAGE as layout NUMBER, without what only a build reads and without the programs that PROGRAM doesn't mean."""
    renamed = renamer(names)
    kept = json.loads(Path(kit, "links.json").read_text()) if kit else {}
    every, wanted = elves(package), elves(package, program)
    for path in sorted(Path(package).rglob("*")):
        relative = path.relative_to(package)
        target = Path(out, relative)
        if {"include", "nix-support", "examples", "licenses"} & {*relative.parts} or path.suffix in (".a", ".la", ".pc", ".cmake"):
            continue
        if path.is_symlink():
            target.symlink_to(os.fsdecode(renamed(os.fsencode(os.readlink(path)))))
        elif path.is_dir():
            target.mkdir(parents=True)
        elif path not in every:
            target.write_bytes(renamed(path.read_bytes()))
            shutil.copymode(path, target)
        elif path in wanted:
            if str(relative) not in kept:
                sys.exit(f"layouts: {path} can't be shifted, its kit has no link of it")
            item = kept[str(relative)]
            order = Path(TOP, "layout.ld")
            order.write_text(script(item, f"{number} {wanted[path]}", f"{kit}/tree"))
            if [s[:3] for s in link(kit, item, target, order)] != [tuple(s[:3]) for s in item["sections"]]:
                sys.exit(f"layouts: {target}'s sections differ in name, size or order")
            finish(item, target, path)
            target.write_bytes(renamed(target.read_bytes()))
            if [f[1:] for f in functions(target)] != [f[1:] for f in functions(path)]:
                sys.exit(f"layouts: {target}'s functions differ in name, size or order")


if __name__ == "__main__":
    sys.exit(dict(record=record, any=lambda *package: not elves(*package), kit=keep, link=shift)[sys.argv[1]](*sys.argv[2:]))
