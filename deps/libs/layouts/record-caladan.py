"""Give GCC a writable location for Caladan's archive@offset.debug.temp.o files in a debug kit."""
import os
from pathlib import Path
import runpy
import shutil
import sys


def record(tool, lib, ld, *args):
    layouts = runpy.run_path(tool)
    args = list(layouts["expanded"](args))
    if "-o" not in args:
        return layouts["record"](ld, *args)

    # A link can name the same archive directly and through socket-mux's symlinkJoin.
    output = args.index("-o") + 1
    archives = {Path(lib, name).resolve(): name for name in ("libruntime.a", "libnet.a", "libbase.a")}
    inputs = {}
    for i, arg in enumerate(args):
        if i == output or arg.startswith("-") or not os.path.isfile(arg):
            continue
        name = archives.get(Path(arg).resolve())
        if name:
            inputs[i] = name
    if not inputs:
        return layouts["record"](ld, *args)

    # A directory per output keeps concurrent links apart. Replay uses the recorded working directory.
    folder = Path(os.path.relpath(args[output] + ".caladan-lto"))
    if not folder.resolve().is_relative_to(layouts["TOP"]):
        sys.exit(f"layouts: {folder} is outside the build tree")
    folder.mkdir()
    try:
        for name in set(inputs.values()):
            shutil.copyfile(Path(lib, name), folder / name)
        for i, name in inputs.items():
            args[i] = str(folder / name)
        layouts["record"](ld, *args)
    finally:
        # record() has hard-linked the inputs it needs into the kit's capture tree.
        shutil.rmtree(folder)


if __name__ == "__main__":
    record(*sys.argv[1:])
