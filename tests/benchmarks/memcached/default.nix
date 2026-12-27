# The memcached plugin's derivations: the guest root (the guest module and its client, each
# variant's identity as evaluated for the build-identity checks, and bin/memcached-test-python, the
# client's interpreter), the plugin's own sandbox test: whole cases of the real stock binary and
# Linux variant on loopback, and the measure-mode load root: xylem (bin/xylem).
{ pkgs, benchmarks, xylem }:
let
  inherit (pkgs) lib;
  memcached = benchmarks.memcached;

  # The stock binary and the variants of the stacks, with what the build checks compare: paths
  # only (no build of any variant follows from the guest root). Stock has no backend, and neither
  # it nor Linux's has backendLibs or custom_dpdk (null).
  variants = lib.filterAttrs
    (name: value: lib.isDerivation value && (name == "stock" || (value.backend or null) == name))
    memcached;
  path = value: if value == null || value == "" then null else builtins.unsafeDiscardStringContext (toString value);
  builds = pkgs.writeText "stackbench-memcached-builds.json" (builtins.toJSON (lib.mapAttrs
    (name: value: {
      backend = value.backend or null;
      path = path value.outPath;
      backendLibs = path (value.backendLibs or null);
      custom_dpdk = path (value.custom_dpdk or null);
    })
    variants));

  guest = pkgs.runCommand "stackbench-memcached-guest" { } ''
    d=$out/share/stackbench-plugin
    install -Dm444 ${./guest.py} $d/guest.py
    install -Dm444 ${./memcached_client.py} $d/memcached_client.py
    install -Dm444 ${../../../launch/memcached_server.py} $d/memcached_server.py
    install -Dm444 ${builds} $d/builds.json
    mkdir -p $out/bin
    printf '#!%s\nexec %s "$@"\n' ${pkgs.runtimeShell} ${pkgs.python3}/bin/python3 > $out/bin/memcached-test-python
    chmod 555 $out/bin/memcached-test-python
  '';

  src = lib.fileset.toSource {
    root = ../../..;
    fileset = lib.fileset.unions [ ../../harness ../../guest/agent ../../stacks ../../../launch/stacks ../../selftest ./. ];
  };

  selftest = pkgs.runCommand "stackbench-memcached-selftest"
    {
      MEMCACHED_STOCK = memcached.stock;
      MEMCACHED_VARIANT = memcached.linux;
      MEMCACHED_GUEST_ROOT = guest;
    } ''
    cp -r ${src} work
    chmod -R u+w work
    cd work/tests/benchmarks/memcached
    PYTHONPATH=$PWD/../../../launch:$PWD/../..:$PWD/../../stacks ${pkgs.python3}/bin/python3 -B -m unittest -v test_loopback
    touch $out
  '';
in
{
  inherit guest selftest;

  # xylem's package installs bin/xylem itself.
  load = xylem;
}
