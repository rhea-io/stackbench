"""The guest's store: a read-only squashfs image of exactly the boot's closure.

Each top-level entry of the image is one store path, so the guest mounts the
image as the lower layer of /nix/store. Built per boot in the run's state
directory by the unprivileged phase and removed when the boot ends.
"""
from .nix import store_path
from .process import require

# lz4: several-GB closures (TF Serving) compress and decompress fast enough per boot.
COMPRESSION = ("-comp", "lz4")


def image_argv(mksquashfs, closure, image, processors):
    paths = sorted(set(closure))
    require(paths, "empty closure")
    for path in paths:
        store_path(path, "closure member")
    require(str(image).startswith("/") and not str(image).startswith("/nix/"), f"image path {image}")
    # -keep-as-directory keeps a single-path closure a directory entry too.
    return [mksquashfs, *paths, str(image), "-keep-as-directory", "-all-root", "-no-xattrs", "-noappend",
            *COMPRESSION, "-processors", str(processors), "-quiet", "-no-progress"]
