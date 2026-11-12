"""The measure's PredictRequests of one ranking load, for xylem's grpc protocol.

    predict_requests.py requests TFS_RANKING_LOAD REQUESTS CANDIDATES SEED OUTPUT.json
    predict_requests.py check MESSAGES COUNT

`requests` writes, in protobuf's JSON mapping, exactly the requests tfs-ranking-load (the
client root's bin/tfs-ranking-load, loaded as a module) gives ghz for that pool size,
candidates and seed; xylem's tools/tfs-predict-request.py --framed turns them into its
messages_file. `check` fails unless MESSAGES holds COUNT non-empty gRPC-framed messages
(flag 0, big-endian length) and nothing else.

Standard library only.
"""
import importlib.machinery
import importlib.util
import json
import struct
import sys


def client_module(path):
    loader = importlib.machinery.SourceFileLoader("tfs_ranking_load", path)
    module = importlib.util.module_from_spec(importlib.util.spec_from_loader(loader.name, loader))
    loader.exec_module(module)
    return module


def requests(client, count, candidates, seed):
    module = client_module(client)
    args = module.parse_args(["--target", "unused:0", "--requests", str(count), "--candidates", str(candidates),
                              "--seed", str(seed)])
    users, titles = module.read_dataset()
    return module.make_requests(args, users, titles)


def framed(data):
    """The messages of gRPC-framed `data`; ValueError on anything else."""
    messages, offset = [], 0
    while offset < len(data):
        if len(data) - offset < 5 or data[offset] != 0:
            raise ValueError(f"no uncompressed message prefix at byte {offset}")
        (length,) = struct.unpack(">I", data[offset + 1:offset + 5])
        message = data[offset + 5:offset + 5 + length]
        if not length or len(message) != length:
            raise ValueError(f"message at byte {offset}: {len(message)} of {length} bytes")
        messages.append(message)
        offset += 5 + length
    return messages


def main(argv):
    if argv[:1] == ["requests"] and len(argv) == 6:
        _, client, count, candidates, seed, output = argv
        with open(output, "w") as f:
            json.dump(requests(client, int(count), int(candidates), int(seed)), f)
        return 0
    if argv[:1] == ["check"] and len(argv) == 3:
        with open(argv[1], "rb") as f:
            found = len(framed(f.read()))
        if found != int(argv[2]):
            sys.exit(f"predict_requests: {argv[1]} holds {found} messages, not {argv[2]}")
        print(f"predict_requests: {argv[1]}: {found} messages", file=sys.stderr)
        return 0
    sys.exit(__doc__)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
