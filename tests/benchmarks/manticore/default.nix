# The Manticore plugin's derivations: the correctness workload (setup.json and
# queries.json, generated here by manticore_workload.py; a root of every case),
# the guest root (the guest module and its helpers, the workload's expected
# answers computed with it, each variant's identity as evaluated for the
# build-identity checks, and bin/manticore-test-{python,mariadb}, the client
# tools), the plugin's own sandbox test: whole cases of the real stock and
# Linux variants on loopback, and the measure-mode load root: xylem (bin/xylem).
{ pkgs, benchmarks, xylem }:
let
  inherit (pkgs) lib;
  manticore = benchmarks.manticore;

  # The documents, queries and answers, deterministic for the generator's seed.
  corpus = pkgs.runCommand "stackbench-manticore-corpus" { } ''
    ${pkgs.python3}/bin/python3 -I -B ${./manticore_workload.py} $out
  '';

  workload = pkgs.runCommand "stackbench-manticore-workload" { } ''
    mkdir -p $out
    cp ${corpus}/setup.json ${corpus}/queries.json $out/
  '';

  # The stock binary and the socket-mux variants, with what the build checks compare:
  # paths only (no build of any variant follows from the guest root).
  variants = lib.filterAttrs
    (name: value: lib.isDerivation value
      && (name == "stock" || (value.backend or null) == name))
    manticore;
  path = value: if value == null then null else builtins.unsafeDiscardStringContext (toString value);
  builds = pkgs.writeText "stackbench-manticore-builds.json" (builtins.toJSON (lib.mapAttrs
    (name: value: {
      backend = value.backend or null;
      path = path value.outPath;
      backendLibs = path (value.backendLibs or null);
      custom_dpdk = path (value.custom_dpdk or null);
    })
    variants));

  guest = pkgs.runCommand "stackbench-manticore-guest" { } ''
    d=$out/share/stackbench-plugin
    install -Dm444 ${./guest.py} $d/guest.py
    install -Dm444 ${./manticore_client.py} $d/manticore_client.py
    install -Dm444 ${./manticore_verdicts.py} $d/manticore_verdicts.py
    install -Dm444 ${./manticore_workload.py} $d/manticore_workload.py
    install -Dm444 ${corpus}/expected.json $d/expected.json
    install -Dm444 ${builds} $d/builds.json
    mkdir -p $out/bin
    printf '#!%s\nexec %s "$@"\n' ${pkgs.runtimeShell} ${pkgs.python3}/bin/python3 > $out/bin/manticore-test-python
    printf '#!%s\nexec %s "$@"\n' ${pkgs.runtimeShell} ${pkgs.mariadb.client}/bin/mariadb > $out/bin/manticore-test-mariadb
    chmod 555 $out/bin/manticore-test-python $out/bin/manticore-test-mariadb
  '';

  src = lib.fileset.toSource {
    root = ../../..;
    fileset = lib.fileset.unions [ ../../harness ../../guest/agent ../../stacks ../../../launch/stacks ../../selftest ./. ];
  };

  selftest = pkgs.runCommand "stackbench-manticore-selftest"
    {
      MANTICORE_STOCK = manticore.stock;
      MANTICORE_VARIANT = manticore.linux;
      MANTICORE_GUEST_ROOT = guest;
      MANTICORE_WORKLOAD = workload;
    } ''
    cp -r ${src} work
    chmod -R u+w work
    cd work/tests/benchmarks/manticore
    PYTHONPATH=$PWD/../../../launch:$PWD/../..:$PWD/../../stacks ${pkgs.python3}/bin/python3 -B -m unittest -v test_loopback
    touch $out
  '';
in
{
  inherit guest workload selftest;

  # xylem's package installs bin/xylem itself.
  load = xylem;
}
