"""h2o's static document set: the files h2o serves (file.dir) and their manifest.

    h2o_documents.py OUT

writes OUT/docs/<file> for every document and OUT/documents.json, the
manifest: [{path, file, size, sha256}] in request order. Every byte is a
function of the document's name (SHA-256 in counter mode), so the set is the
same on every build. "/" names the directory index, index.html. The sizes
cover an empty body, one byte, a small one, one MSS, a page, the 16 KiB load
document and bodies that take many segments and writes (64 KiB, 1 MiB).

Standard library only; installed next to guest.py in the guest root.
"""
import hashlib
import json
from pathlib import Path
import sys

INDEX = "index.html"
# (file, size) of every document but the index.
SIZES = (("b0.bin", 0), ("b1.bin", 1), ("b64.bin", 64), ("b1460.bin", 1460), ("b4096.bin", 4096),
         ("b16384.bin", 16384), ("b65536.bin", 65536), ("b1048576.bin", 1048576))
# The load's documents (guest.py): a small one and a 16 KiB one.
SMALL, LARGE = "/b64.bin", "/b16384.bin"
MANIFEST = "documents.json"
DOCS = "docs"


def content(name, size):
    """<size> bytes of SHA-256(name, block counter) blocks."""
    out = bytearray()
    block = 0
    while len(out) < size:
        out += hashlib.sha256(f"stackbench-h2o:{name}:{block}".encode()).digest()
        block += 1
    return bytes(out[:size])


def index():
    rows = "".join(f'<li><a href="/{name}">{name}</a> {size}</li>\n' for name, size in SIZES)
    return f"<!DOCTYPE html>\n<html><head><title>stackbench h2o</title></head><body><ul>\n{rows}</ul></body></html>\n"


def documents():
    """[(request path, file name, body)] in request order."""
    return [("/", INDEX, index().encode())] + [(f"/{name}", name, content(name, size)) for name, size in SIZES]


def manifest():
    return [dict(path=path, file=name, size=len(body), sha256=hashlib.sha256(body).hexdigest())
            for path, name, body in documents()]


def write(out):
    out = Path(out)
    (out / DOCS).mkdir(parents=True)
    for _, name, body in documents():
        (out / DOCS / name).write_bytes(body)
    (out / MANIFEST).write_text(json.dumps(manifest(), indent=1) + "\n")


if __name__ == "__main__":
    write(sys.argv[1])
