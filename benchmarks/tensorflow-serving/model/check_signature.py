"""Check the exported ranking SavedModel with TensorFlow alone (no Keras).

Usage: check_signature.py MODEL_BASE_PATH ML_100K_ZIP
"""

import sys
import zipfile

import numpy as np
import tensorflow as tf


def main(base, archive):
    loaded = tf.saved_model.load(f"{base}/1")
    assert "serving_default" in loaded.signatures, list(loaded.signatures)
    signature = loaded.signatures["serving_default"]

    args, kwargs = signature.structured_input_signature
    assert args == (), args
    assert sorted(kwargs) == ["movie_title", "user_id"], kwargs
    for name, spec in kwargs.items():
        assert spec.dtype == tf.string, (name, spec)
        assert spec.shape.as_list() == [None], (name, spec)

    outputs = signature.structured_outputs
    assert list(outputs) == ["rating"], outputs
    assert outputs["rating"].dtype == tf.float32, outputs["rating"]
    assert outputs["rating"].shape.as_list() == [None], outputs["rating"]

    with zipfile.ZipFile(archive) as zf:
        items = zf.read("ml-100k/u.item").decode("latin-1").splitlines()
    titles = [line.split("|")[1] for line in items if line]
    # Known users and titles, plus out-of-vocabulary strings.
    users = [str(u) for u in range(1, 944)] + ["0", "no-such-user"]
    movies = (titles * 2)[:len(users) - 1] + ["No Such Movie (2099)"]
    result = signature(user_id=tf.constant(users), movie_title=tf.constant(movies))
    assert set(result) == {"rating"}, list(result)
    ratings = result["rating"]
    assert ratings.dtype == tf.float32, ratings.dtype
    assert ratings.shape.as_list() == [len(users)], ratings.shape
    values = ratings.numpy()
    assert np.all(np.isfinite(values)), values

    empty = signature(user_id=tf.constant([], tf.string),
                      movie_title=tf.constant([], tf.string))["rating"]
    assert empty.shape.as_list() == [0], empty.shape

    print(f"signature ok; {len(values)} ratings in "
          f"[{values.min():.3f}, {values.max():.3f}], mean {values.mean():.3f}")


if __name__ == "__main__":
    if len(sys.argv) != 3:
        sys.exit(__doc__)
    main(sys.argv[1], sys.argv[2])
