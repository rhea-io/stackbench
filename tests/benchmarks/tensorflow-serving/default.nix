# The TF Serving plugin's derivations: the guest root (the guest module and its
# verdicts; bin/tfs-grpcurl; the two validation PredictRequests with the
# SavedModel's own ratings for them, computed here with TensorFlow so that the
# guest needs none; each variant's identity as evaluated, for the build-identity
# checks; the measure's request messages per load), the model base path and the
# load client (case roots of every case), the measure-mode load root: xylem
# (bin/xylem), and the plugin's own sandbox test: whole cases of the real stock
# and Linux variants on loopback.
{ pkgs, benchmarks, profileTools, xylem }:
let
  inherit (pkgs) lib;
  tfs = benchmarks.tensorflow-serving;
  dataset = import ../../../benchmarks/tensorflow-serving/model/dataset.nix { inherit pkgs; };
  checkPython = pkgs.python3.withPackages (ps: [ ps.tensorflow ps.numpy ]);
  # The ranking loads (host.py's LOADS and LOAD_SEEDS).
  loads = builtins.fromJSON (builtins.readFile ./loads.json);

  # The measure's gRPC messages per load: tfs-ranking-load's own requests of the load (its pool,
  # candidates and seed, those ghz sends), serialized and framed by xylem's own encoder.
  predict = pkgs.runCommand "stackbench-tensorflow-serving-predict" { nativeBuildInputs = [ pkgs.python3 ]; }
    (''
      mkdir -p $out
    '' + lib.concatStrings (lib.mapAttrsToList
      (name: load: ''
        python3 -I ${./predict_requests.py} requests ${tfs.client}/bin/tfs-ranking-load \
          ${toString load.requests} ${toString load.candidates} ${toString load.seed} ${name}.json
        python3 -I ${xylem.src}/tools/tfs-predict-request.py --framed ${name}.json $out/${name}.bin
        python3 -I ${./predict_requests.py} check $out/${name}.bin ${toString load.requests}
      '')
      loads));

  validation = pkgs.runCommand "stackbench-tensorflow-serving-validation"
    {
      nativeBuildInputs = [ checkPython ];
      env = {
        TF_CPP_MIN_LOG_LEVEL = "1";
        CUDA_VISIBLE_DEVICES = "";
      };
    } ''
    export HOME=$TMPDIR
    mkdir -p $out
    python3 -I ${./validation.py} ${tfs.model} ${dataset} $out/validation.json
  '';

  # The stock binary and the socket-mux variants, with what the build checks compare:
  # paths only (no build of any variant follows from the guest root).
  variants = lib.filterAttrs
    (name: value: lib.isDerivation value
      && (name == "stock" || (value.backend or null) == name))
    tfs;
  path = value: if value == null then null else builtins.unsafeDiscardStringContext (toString value);
  ownerCore = value: name: if value ? ownerCore then path (value.ownerCore.mux.${name} or null) else null;
  builds = pkgs.writeText "stackbench-tensorflow-serving-builds.json" (builtins.toJSON (lib.mapAttrs
    (name: value: {
      backend = value.backend or null;
      path = path value.outPath;
      backendLibs = ownerCore value "backendLibs";
      custom_dpdk = ownerCore value "custom_dpdk";
    })
    variants));

  guest = pkgs.runCommand "stackbench-tensorflow-serving-guest" { } ''
    d=$out/share/stackbench-plugin
    install -Dm444 ${./guest.py} $d/guest.py
    install -Dm444 ${./tfs_verdicts.py} $d/tfs_verdicts.py
    install -Dm444 ${validation}/validation.json $d/validation.json
    install -Dm444 ${builds} $d/builds.json
    mkdir -p $d/predict
    install -m444 ${predict}/*.bin $d/predict/
    mkdir -p $out/bin
    printf '#!%s\nexec %s "$@"\n' ${pkgs.runtimeShell} ${pkgs.grpcurl}/bin/grpcurl > $out/bin/tfs-grpcurl
    chmod 555 $out/bin/tfs-grpcurl
  '';

  src = lib.fileset.toSource {
    root = ../../..;
    fileset = lib.fileset.unions [ ../../harness ../../guest/agent ../../stacks ../../../launch/stacks ../../selftest ./. ];
  };

  selftest = pkgs.runCommand "stackbench-tensorflow-serving-selftest"
    {
      TFS_VARIANT = tfs.linux;
      TFS_STOCK = tfs.stock;
      TFS_MODEL = tfs.model;
      TFS_CLIENT = tfs.client;
      TFS_GUEST_ROOT = guest;
      TFS_DATASET = dataset;
      STACKBENCH_PROFILE_TOOLS = profileTools;
    } ''
    cp -r ${src} work
    chmod -R u+w work
    cd work/tests/benchmarks/tensorflow-serving
    PYTHONPATH=$PWD/../../../launch:$PWD/../..:$PWD/../../stacks ${pkgs.python3}/bin/python3 -B -m unittest -v test_loopback
    touch $out
  '';
in
{
  inherit guest validation predict selftest;
  model = tfs.model;
  client = tfs.client;
  # xylem's package installs bin/xylem itself.
  load = xylem;
}
