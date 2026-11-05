# Nix support for the live mlx5 runtime matrix (tests/runtime_matrix.py).
#
# - vmTools: what the guest runs besides the variant, staged with its closure
#   from the pinned nixpkgs: the Python of the guest workload (with evalsync,
#   which Knot's mlx5_guest imports), grpcurl, perf, inferno (collapse-perf
#   and flamegraph) and gdb.
# - live-validation: the two validation PredictRequests (observed ML-100K
#   pairs, one user against several titles) and the SavedModel's in-process
#   ratings for them. Computed in the sandbox, so the guest needs no
#   TensorFlow to check a served rating.
# - live-selftest: the harness's pure parts in the sandbox (plan, profile
#   derivation, server configuration, artifact writers, refusal and counter
#   logic, and the flamegraph post-processing of a canned perf script with the
#   staged inferno).
{ pkgs, lib, evalsync, model, ... }:

let
  dataset = import ./model/dataset.nix { inherit pkgs; };
  checkPython = pkgs.python3.withPackages (ps: [ ps.tensorflow ps.numpy ]);
  perf = pkgs.linuxPackages_6_12.perf;

  vmTools = pkgs.symlinkJoin {
    name = "tensorflow-serving-test-tools";
    paths = [
      (pkgs.writeShellScriptBin "tfs-test-python" ''
        exec ${evalsync.python}/bin/python "$@"
      '')
      (pkgs.writeShellScriptBin "tfs-test-gdb" ''
        exec ${pkgs.gdb}/bin/gdb "$@"
      '')
      (pkgs.writeShellScriptBin "tfs-test-perf" ''
        exec ${perf}/bin/perf "$@"
      '')
      (pkgs.writeShellScriptBin "tfs-test-grpcurl" ''
        exec ${pkgs.grpcurl}/bin/grpcurl "$@"
      '')
      (pkgs.writeShellScriptBin "tfs-test-collapse-perf" ''
        exec ${pkgs.inferno}/bin/inferno-collapse-perf "$@"
      '')
      (pkgs.writeShellScriptBin "tfs-test-flamegraph" ''
        exec ${pkgs.inferno}/bin/inferno-flamegraph "$@"
      '')
    ];
  };

  validation = pkgs.runCommand "tensorflow-serving-live-validation" {
    nativeBuildInputs = [ checkPython ];
    env = {
      TF_CPP_MIN_LOG_LEVEL = "1";
      CUDA_VISIBLE_DEVICES = "";
    };
  } ''
    export HOME=$TMPDIR
    mkdir -p "$out"
    python3 -I ${./tests/validation.py} ${model.model} ${dataset} "$out/validation.json"
  '';

  selftest = pkgs.runCommand "tensorflow-serving-test-live-selftest" { } ''
    mkdir -p harness/benchmarks/tensorflow-serving harness/benchmarks/knot
    cp -r ${./tests} harness/benchmarks/tensorflow-serving/tests
    cp -r ${../knot/tests} harness/benchmarks/knot/tests
    chmod -R u+w harness
    timeout 600 ${vmTools}/bin/tfs-test-python -B harness/benchmarks/tensorflow-serving/tests/selftest.py \
      --tools ${vmTools} --validation ${validation}/validation.json --dataset ${dataset} 2>&1 | tee selftest.log
    grep -q '^OK' selftest.log
    install -Dm644 selftest.log "$out/selftest.log"
  '';
in
{
  tests = {
    inherit vmTools;
    live-validation = validation;
    live-selftest = selftest;
  };
}
