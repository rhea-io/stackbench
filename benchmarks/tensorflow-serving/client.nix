# gRPC load-generating client for the ranking model, and its tests.
{ pkgs, lib }:

let
  dataset = import ./model/dataset.nix { inherit pkgs; };
  inherit (import ./model.nix { inherit pkgs lib; }) model;

  servingSrc = pkgs.fetchFromGitHub {
    owner = "tensorflow";
    repo = "serving";
    rev = "75c8de0a8042f02ecbe6f95909bad8cd684a67f6";
    hash = "sha256-Jp9yxs9hcBKxuXSdaMuN/j6kKro8UpreBrRS8RVcX/8=";
  };

  # Only the TensorFlow protos that prediction_service.proto imports.
  tensorflowProtos = pkgs.fetchFromGitHub {
    owner = "tensorflow";
    repo = "tensorflow";
    rev = "a481b10260dfdf833a1b16007eead49c1d7febf3";
    sparseCheckout = [
      "tensorflow/core/example"
      "tensorflow/core/framework"
      "tensorflow/core/protobuf"
    ];
    hash = "sha256-vytNFA9yPEofduBTc8auUedyXH8cxe5DFIa9dFLLpeg=";
  };

  protoset = pkgs.runCommand "tensorflow-serving-predict.protoset" {
    nativeBuildInputs = [ pkgs.protobuf ];
  } ''
    protoc -I${servingSrc} -I${tensorflowProtos} \
      --include_imports --descriptor_set_out="$out" \
      tensorflow_serving/apis/prediction_service.proto
  '';

  loadScript = pkgs.replaceVars ./client/tfs-ranking-load.py {
    python = pkgs.python3;
    ghz = pkgs.ghz;
    inherit protoset dataset;
  };

  client = pkgs.runCommand "tensorflow-serving-ranking-client" { } ''
    install -Dm644 ${protoset} "$out/share/tensorflow-serving/predict.protoset"
    install -Dm755 ${loadScript} "$out/bin/tfs-ranking-load"
  '';

  testPython = pkgs.python3.withPackages (ps: [ ps.tensorflow ps.numpy ps.grpcio ps.protobuf ]);
in
{
  inherit client;

  tests = {
    client = pkgs.runCommand "tensorflow-serving-test-client" {
      nativeBuildInputs = [ testPython pkgs.grpcurl ];
      env = {
        TF_CPP_MIN_LOG_LEVEL = "1";
        CUDA_VISIBLE_DEVICES = "";
      };
    } ''
      export HOME=$TMPDIR
      python3 -I ${./client/check_client.py} \
        ${client}/bin/tfs-ranking-load \
        ${client}/share/tensorflow-serving/predict.protoset \
        ${model} ${dataset} ${./client/fake_server.py}
      touch "$out"
    '';
  };
}
