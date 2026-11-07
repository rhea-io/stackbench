"""The TF Serving plugin's validation PredictRequests and their in-process ratings.

Usage: validation.py MODEL_BASE_PATH ML_100K_ZIP OUTPUT

Writes OUTPUT, a JSON object {"requests": [...]}, each entry
{"name", "request", "expected"}: the exact grpcurl PredictRequest JSON and
the SavedModel's in-process ratings for it, as TF Serving loads it:
- "observed-pairs": PAIRS observed (user, movie) pairs drawn from u.data;
- "one-user": one of those users against TITLES distinct u.item titles.
"""

import base64
import json
import random
import sys
import zipfile

import tensorflow as tf

PAIRS = 32
TITLES = 16
SEED = 20261105


def string_tensor(values):
    return {"dtype": "DT_STRING", "tensor_shape": {"dim": [{"size": len(values)}]},
            "string_val": [base64.b64encode(v.encode("utf-8")).decode("ascii") for v in values]}


def request(users, movies):
    return {"model_spec": {"name": "ranking", "signature_name": "serving_default"},
            "inputs": {"user_id": string_tensor(users), "movie_title": string_tensor(movies)}}


def main(model, archive, output):
    with zipfile.ZipFile(archive) as zf:
        items = zf.read("ml-100k/u.item").decode("latin-1").splitlines()
        data = zf.read("ml-100k/u.data").decode("ascii").splitlines()
    title = {line.split("|")[0]: line.split("|")[1] for line in items if line}
    pairs = sorted({(f[0], title[f[1]]) for f in (line.split("\t") for line in data if line)})
    rng = random.Random(SEED)
    observed = rng.sample(pairs, PAIRS)
    user = observed[0][0]
    movies = rng.sample(sorted(set(title.values())), TITLES)
    cases = [("observed-pairs", [u for u, _ in observed], [m for _, m in observed]),
             ("one-user", [user] * TITLES, movies)]
    signature = tf.saved_model.load(f"{model}/1").signatures["serving_default"]
    result = []
    for name, users, titles in cases:
        rating = signature(user_id=tf.constant(users), movie_title=tf.constant(titles))["rating"].numpy()
        expected = [float(v) for v in rating.reshape(-1)]
        assert len(expected) == len(users), (name, rating.shape)
        result.append(dict(name=name, request=request(users, titles), expected=expected))
        print(f"{name}: {len(users)} ratings, first {expected[:3]}", flush=True)
    with open(output, "w") as f:
        json.dump(dict(requests=result), f, indent=1)
        f.write("\n")


if __name__ == "__main__":
    if len(sys.argv) != 4:
        sys.exit(__doc__)
    main(*sys.argv[1:])
