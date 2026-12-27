# The h2o plugin's derivations: the static document set (docs/ and
# documents.json, generated here by h2o_documents.py; a root of every case),
# the guest root (the guest module and its helpers, each variant's identity as
# evaluated for the build-identity checks, and bin/h2o-test-python, the
# client's interpreter), the plugin's own sandbox test: whole cases of the
# real stock and Linux variants on loopback, and the measure-mode load root:
# xylem (bin/xylem).
{ pkgs, benchmarks, xylem }:
let
  inherit (pkgs) lib;
  h2o = benchmarks.h2o;

  # The documents and their manifest, the same bytes on every build.
  workload = pkgs.runCommand "stackbench-h2o-workload" { } ''
    ${pkgs.python3}/bin/python3 -I -B ${../../../launch/h2o_documents.py} $out
  '';

  # The stock binary and the socket-mux variants, with what the build checks
  # compare: paths only (no build of any variant follows from the guest root).
  variants = lib.filterAttrs
    (name: value: lib.isDerivation value
      && (name == "stock" || ((value.backend or null) == name && name != "lyco")))
    h2o;
  path = value: if value == null || value == "" then null else builtins.unsafeDiscardStringContext (toString value);
  builds = pkgs.writeText "stackbench-h2o-builds.json" (builtins.toJSON (lib.mapAttrs
    (name: value: {
      backend = value.backend or null;
      path = path value.outPath;
      backendLibs = path (value.backendLibs or null);
      custom_dpdk = path (value.custom_dpdk or null);
    })
    variants));

  guest = pkgs.runCommand "stackbench-h2o-guest" { } ''
    d=$out/share/stackbench-plugin
    install -Dm444 ${./guest.py} $d/guest.py
    install -Dm444 ${./h2o_client.py} $d/h2o_client.py
    install -Dm444 ${../../../launch/h2o_documents.py} $d/h2o_documents.py
    install -Dm444 ${../../../launch/h2o_server.py} $d/h2o_server.py
    install -Dm444 ${builds} $d/builds.json
    mkdir -p $out/bin
    printf '#!%s\nexec %s "$@"\n' ${pkgs.runtimeShell} ${pkgs.python3}/bin/python3 > $out/bin/h2o-test-python
    chmod 555 $out/bin/h2o-test-python
  '';

  src = lib.fileset.toSource {
    root = ../../..;
    fileset = lib.fileset.unions [ ../../harness ../../guest/agent ../../stacks ../../../launch/stacks ../../selftest ./. ];
  };

  selftest = pkgs.runCommand "stackbench-h2o-selftest"
    {
      H2O_STOCK = h2o.stock;
      H2O_VARIANT = h2o.linux;
      H2O_GUEST_ROOT = guest;
      H2O_WORKLOAD = workload;
    } ''
    cp -r ${src} work
    chmod -R u+w work
    cd work/tests/benchmarks/h2o
    PYTHONPATH=$PWD/../../../launch:$PWD/../..:$PWD/../../stacks ${pkgs.python3}/bin/python3 -B -m unittest -v test_loopback
    touch $out
  '';
in
{
  inherit guest workload selftest;

  # xylem's package installs bin/xylem itself.
  load = xylem;
}
