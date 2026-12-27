# The ClickHouse plugin's derivations: the guest root (the guest module and its client, each
# variant's identity as evaluated for the build-identity checks, and bin/clickhouse-test-python,
# the client's interpreter), the plugin's own sandbox test: whole cases of the real Linux variant
# on loopback, and the measure-mode load root: xylem (bin/xylem). The guest root names the
# variants by path only: no build of ClickHouse follows from it; the sandbox test builds the Linux
# variant.
{ pkgs, benchmarks, xylem }:
let
  inherit (pkgs) lib;
  clickhouse = benchmarks.clickhouse;

  # The variants of the stacks and stock, with what the build checks compare: paths only. Linux's
  # socket-mux has no backendLibs ("").
  variants = lib.filterAttrs
    (name: value: lib.isDerivation value && (value.backend or null) == name)
    clickhouse // { stock = clickhouse.stockReference; };
  path = value: if value == null || value == "" then null else builtins.unsafeDiscardStringContext (toString value);
  builds = pkgs.writeText "stackbench-clickhouse-builds.json" (builtins.toJSON (lib.mapAttrs
    (name: value: {
      backend = value.backend or value.stackbenchBackend;
      path = path value.outPath;
      backendLibs = path (value.backendLibs or null);
      custom_dpdk = path (value.custom_dpdk or null);
    })
    variants));

  guest = pkgs.runCommand "stackbench-clickhouse-guest" { } ''
    d=$out/share/stackbench-plugin
    install -Dm444 ${./guest.py} $d/guest.py
    install -Dm444 ${./clickhouse_client.py} $d/clickhouse_client.py
    install -Dm444 ${builds} $d/builds.json
    mkdir -p $out/bin
    printf '#!%s\nexec %s "$@"\n' ${pkgs.runtimeShell} ${pkgs.python3}/bin/python3 > $out/bin/clickhouse-test-python
    chmod 555 $out/bin/clickhouse-test-python
  '';

  src = lib.fileset.toSource {
    root = ../../..;
    fileset = lib.fileset.unions [ ../../harness ../../guest/agent ../../stacks ../../../launch/stacks ../../selftest ./. ];
  };

  selftest = pkgs.runCommand "stackbench-clickhouse-selftest"
    {
      CLICKHOUSE_VARIANT = clickhouse.linux;
      CLICKHOUSE_GUEST_ROOT = guest;
    } ''
    cp -r ${src} work
    chmod -R u+w work
    cd work/tests/benchmarks/clickhouse
    PYTHONPATH=$PWD/../../../launch:$PWD/../..:$PWD/../../stacks ${pkgs.python3}/bin/python3 -B -m unittest -v test_loopback
    touch $out
  '';
in
{
  inherit guest selftest;

  # xylem's package installs bin/xylem itself.
  load = xylem;
}
