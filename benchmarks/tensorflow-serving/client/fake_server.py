"""A fake tensorflow.serving.PredictionService for testing the load client.

Usage: fake_server.py MODEL_BASE_PATH PROTOSET PORT_FILE PEERS_FILE

Answers Predict for model "ranking" with the SavedModel's in-process ratings,
on an ephemeral 127.0.0.1 port written to PORT_FILE. Each new client
connection (peer address) is appended to PEERS_FILE.

Message classes come from the client's predict.protoset in a private
descriptor pool: generated tensorflow/... Python modules would collide with
the tensorflow package's own copies, which this process imports too.
"""

import os
import sys
import threading
from concurrent import futures

import grpc
import tensorflow as tf
from google.protobuf import descriptor_pb2, descriptor_pool, message_factory


def load_messages(protoset):
    with open(protoset, "rb") as f:
        files = descriptor_pb2.FileDescriptorSet.FromString(f.read())
    pool = descriptor_pool.DescriptorPool()
    for proto in files.file:
        pool.Add(proto)
    message = lambda name: message_factory.GetMessageClass(pool.FindMessageTypeByName(name))
    dtypes = pool.FindEnumTypeByName("tensorflow.DataType").values_by_name
    return (message("tensorflow.serving.PredictRequest"),
            message("tensorflow.serving.PredictResponse"),
            dtypes["DT_STRING"].number, dtypes["DT_FLOAT"].number)


def main(base, protoset, port_file, peers_file):
    request_type, response_type, dt_string, dt_float = load_messages(protoset)
    signature = tf.saved_model.load(f"{base}/1").signatures["serving_default"]
    peers, lock = set(), threading.Lock()

    def string_input(request, name, context):
        tensor = request.inputs[name]
        dims = [d.size for d in tensor.tensor_shape.dim]
        if tensor.dtype != dt_string or dims != [len(tensor.string_val)]:
            context.abort(grpc.StatusCode.INVALID_ARGUMENT, f"{name} must be a 1-D DT_STRING tensor")
        return list(tensor.string_val)

    def predict(request, context):
        peer = context.peer()
        with lock:
            if peer not in peers:
                peers.add(peer)
                with open(peers_file, "a") as f:
                    f.write(peer + "\n")
        if request.model_spec.name != "ranking":
            context.abort(grpc.StatusCode.NOT_FOUND, f"no model {request.model_spec.name!r}")
        if request.model_spec.signature_name not in ("", "serving_default"):
            context.abort(grpc.StatusCode.INVALID_ARGUMENT, "unknown signature")
        if sorted(request.inputs) != ["movie_title", "user_id"]:
            context.abort(grpc.StatusCode.INVALID_ARGUMENT, "inputs must be user_id and movie_title")
        users = string_input(request, "user_id", context)
        movies = string_input(request, "movie_title", context)
        if len(users) != len(movies):
            context.abort(grpc.StatusCode.INVALID_ARGUMENT, "input lengths differ")
        ratings = signature(user_id=tf.constant(users, tf.string),
                            movie_title=tf.constant(movies, tf.string))["rating"].numpy()
        response = response_type()
        response.model_spec.name = "ranking"
        response.model_spec.signature_name = "serving_default"
        response.model_spec.version.value = 1
        output = response.outputs["rating"]
        output.dtype = dt_float
        output.tensor_shape.dim.add().size = len(ratings)
        output.float_val.extend(ratings.tolist())
        return response

    handler = grpc.method_handlers_generic_handler("tensorflow.serving.PredictionService", {
        "Predict": grpc.unary_unary_rpc_method_handler(
            predict,
            request_deserializer=request_type.FromString,
            response_serializer=response_type.SerializeToString),
    })
    server = grpc.server(futures.ThreadPoolExecutor(max_workers=8))
    server.add_generic_rpc_handlers((handler,))
    port = server.add_insecure_port("127.0.0.1:0")
    server.start()
    with open(port_file + ".tmp", "w") as f:
        f.write(f"{port}\n")
    os.rename(port_file + ".tmp", port_file)
    server.wait_for_termination()


if __name__ == "__main__":
    if len(sys.argv) != 5:
        sys.exit(__doc__)
    main(*sys.argv[1:])
