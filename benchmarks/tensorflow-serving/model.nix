# MovieLens ranking model exported as a SavedModel, and its tests.
{ pkgs, lib }:

let
  dataset = import ./model/dataset.nix { inherit pkgs; };

  trainPython = pkgs.python3.withPackages (ps: [ ps.tensorflow ps.keras ps.numpy ]);
  # The tests load the SavedModel with TensorFlow alone, as TF Serving does.
  checkPython = pkgs.python3.withPackages (ps: [ ps.tensorflow ps.numpy ]);

  # $out is a TF Serving model base path: the SavedModel is version 1/.
  model = pkgs.runCommand "tensorflow-serving-ranking-model" {
    nativeBuildInputs = [ trainPython ];
    env = {
      PYTHONHASHSEED = "0";
      TF_CPP_MIN_LOG_LEVEL = "1";
      CUDA_VISIBLE_DEVICES = "";
    };
  } ''
    export HOME=$TMPDIR
    mkdir -p "$out"
    python3 -I ${./model/train.py} ${dataset} "$out"
    test -f "$out/1/saved_model.pb"
    test -d "$out/1/variables"
  '';
in
{
  inherit model;

  tests = {
    model = pkgs.runCommand "tensorflow-serving-test-model" {
      nativeBuildInputs = [ checkPython ];
      env = {
        TF_CPP_MIN_LOG_LEVEL = "1";
        CUDA_VISIBLE_DEVICES = "";
      };
    } ''
      export HOME=$TMPDIR
      python3 -I ${./model/check_signature.py} ${model} ${dataset}
      touch "$out"
    '';
  };
}
