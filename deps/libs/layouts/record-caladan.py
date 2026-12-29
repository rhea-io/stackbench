"""Give GCC a writable location for Caladan's archive@offset.debug.temp.o files in a debug kit."""
import os
from pathlib import Path
import runpy
import shutil
import sys


def record(tool, lib, ld, *args):
    layouts = runpy.run_path(tool)
    args = list(layouts["expanded"](args))
    archives = {f"{lib}/lib{name}.a" for name in ("runtime", "net", "base")}.intersection(args)
    if not archives or "-o" not in args:
        return layouts["record"](ld, *args)

    # A directory per output keeps concurrent links apart. Replay uses the recorded working directory.
    folder = Path(os.path.relpath(args[args.index("-o") + 1] + ".caladan-lto"))
    if not folder.resolve().is_relative_to(layouts["TOP"]):
        sys.exit(f"layouts: {folder} is outside the build tree")
    folder.mkdir()
    try:
        copies = {src: str(folder / Path(src).name) for src in archives}
        for src, dest in copies.items():
            shutil.copyfile(src, dest)
        layouts["record"](ld, *(copies.get(arg, arg) for arg in args))
    finally:
        # record() has hard-linked the inputs it needs into the kit's capture tree.
        shutil.rmtree(folder)


if __name__ == "__main__":
    record(*sys.argv[1:])
