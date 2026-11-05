"""Train the MovieLens-100K ranking model and export it as a SavedModel.

Usage: train.py ML_100K_ZIP OUT_DIR

Writes OUT_DIR/1/, whose serving_default signature maps string tensors
user_id and movie_title of shape [None] to a float32 rating of the same length.
"""

import os
import sys
import zipfile

os.environ["KERAS_BACKEND"] = "tensorflow"

import numpy as np
import tensorflow as tf

# Single-threaded, deterministic TF; this must run before any op executes.
tf.config.threading.set_inter_op_parallelism_threads(1)
tf.config.threading.set_intra_op_parallelism_threads(1)
tf.config.experimental.enable_op_determinism()

import keras

SEED = 42
EMBEDDING_DIM = 32
BATCH_SIZE = 8192
EPOCHS = 3
LEARNING_RATE = 0.1
TRAIN_FRACTION = 0.8


def read_ratings(archive):
    """Return (user_ids, movie_titles, ratings, all_titles) from ml-100k.zip."""
    with zipfile.ZipFile(archive) as zf:
        items = zf.read("ml-100k/u.item").decode("latin-1")
        data = zf.read("ml-100k/u.data").decode("ascii")
    titles = {}
    for line in items.splitlines():
        if line:
            fields = line.split("|")
            titles[fields[0]] = fields[1]
    users, movies, ratings = [], [], []
    for line in data.splitlines():
        if line:
            user, item, rating, _timestamp = line.split("\t")
            users.append(user)
            movies.append(titles[item])
            ratings.append(float(rating))
    return (np.array(users, dtype=object), np.array(movies, dtype=object),
            np.array(ratings, dtype=np.float32), titles.values())


def tower(name, vocabulary):
    """A string input looked up in its vocabulary and embedded."""
    inputs = keras.Input(shape=(), dtype="string", name=name)
    lookup = keras.layers.StringLookup(
        vocabulary=vocabulary, mask_token=None, name=f"{name}_lookup")
    embedding = keras.layers.Embedding(
        lookup.vocabulary_size(), EMBEDDING_DIM, name=f"{name}_embedding")
    return inputs, embedding(lookup(inputs))


def build_model(user_vocabulary, title_vocabulary):
    user_input, user_embedding = tower("user_id", user_vocabulary)
    title_input, title_embedding = tower("movie_title", title_vocabulary)
    x = keras.layers.Concatenate()([user_embedding, title_embedding])
    x = keras.layers.Dense(256, activation="relu")(x)
    x = keras.layers.Dense(64, activation="relu")(x)
    rating = keras.layers.Dense(1)(x)
    model = keras.Model(
        inputs={"user_id": user_input, "movie_title": title_input},
        outputs=rating, name="ranking")
    model.compile(
        optimizer=keras.optimizers.Adagrad(learning_rate=LEARNING_RATE),
        loss=keras.losses.MeanSquaredError(),
        metrics=[keras.metrics.RootMeanSquaredError()])
    return model


def dataset(users, movies, ratings):
    features = {"user_id": tf.constant(users.astype(str)),
                "movie_title": tf.constant(movies.astype(str))}
    return tf.data.Dataset.from_tensor_slices((features, ratings)).batch(BATCH_SIZE)


def export(model, path):
    archive = keras.export.ExportArchive()
    archive.track(model)

    def serve(user_id, movie_title):
        rating = model({"user_id": user_id, "movie_title": movie_title}, training=False)
        return {"rating": tf.cast(tf.squeeze(rating, axis=-1), tf.float32)}

    archive.add_endpoint(
        name="serving_default",
        fn=serve,
        input_signature=[tf.TensorSpec([None], tf.string, name="user_id"),
                         tf.TensorSpec([None], tf.string, name="movie_title")])
    archive.write_out(path)


def main(archive, out):
    keras.utils.set_random_seed(SEED)
    users, movies, ratings, all_titles = read_ratings(archive)
    user_vocabulary = sorted(set(users))
    title_vocabulary = sorted(set(all_titles))
    print(f"ratings={len(ratings)} users={len(user_vocabulary)} "
          f"titles={len(title_vocabulary)}", flush=True)

    order = np.random.default_rng(SEED).permutation(len(ratings))
    users, movies, ratings = users[order], movies[order], ratings[order]
    split = int(len(ratings) * TRAIN_FRACTION)

    model = build_model(user_vocabulary, title_vocabulary)
    model.fit(dataset(users[:split], movies[:split], ratings[:split]),
              epochs=EPOCHS, verbose=2)
    _loss, rmse = model.evaluate(
        dataset(users[split:], movies[split:], ratings[split:]), verbose=0)
    print(f"test RMSE over {len(ratings) - split} ratings: {rmse:.4f}", flush=True)

    path = os.path.join(out, "1")
    export(model, path)

    # The exported signature must reproduce the in-memory model.
    sample_users = tf.constant(users[split:split + 64].astype(str))
    sample_movies = tf.constant(movies[split:split + 64].astype(str))
    expected = model({"user_id": sample_users, "movie_title": sample_movies},
                     training=False).numpy()[:, 0]
    served = tf.saved_model.load(path).signatures["serving_default"](
        user_id=sample_users, movie_title=sample_movies)["rating"].numpy()
    np.testing.assert_allclose(served, expected, rtol=0, atol=1e-5)
    print(f"exported {path}", flush=True)


if __name__ == "__main__":
    if len(sys.argv) != 3:
        sys.exit(__doc__)
    main(sys.argv[1], sys.argv[2])
