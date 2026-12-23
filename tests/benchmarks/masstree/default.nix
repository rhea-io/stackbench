# The Masstree plugin's derivations: the guest root (the guest module and its client, each
# variant's identity as evaluated for the build-identity checks, and bin/masstree-test-python, the
# client's interpreter), the plugin's own sandbox test: whole cases of the real stock binary and
# Linux variant on loopback, and the variant under pipelined requests, and the measure-mode load roots: xylem (bin/xylem) and linuxptp (bin/hwstamp_ctl).
{ pkgs, benchmarks, benchmarks-trace ? { }, xylem }:
let
  inherit (pkgs) lib;
  masstree = benchmarks.masstree;
  masstreeTrace = benchmarks-trace.masstree or { };

  # The stock binary and the variants of the stacks, with what the build checks compare: paths only
  # (no build of any variant follows from the guest root). Linux's socket-mux has no backendLibs ("").
  variants = lib.filterAttrs
    (name: value: lib.isDerivation value && (name == "stock" || (value.backend or null) == name))
    masstree;
  traceVariants = lib.filterAttrs
    (name: value: lib.isDerivation value && (value.backend or null) == name)
    masstreeTrace;
  path = value: if value == null || value == "" then null else builtins.unsafeDiscardStringContext (toString value);
  describeVariants = attrs: builtins.toJSON (lib.mapAttrs
    (name: value: {
      backend = value.backend or null;
      path = path value.outPath;
      backendLibs = path (value.backendLibs or null);
      custom_dpdk = path (value.custom_dpdk or null);
    })
    attrs);
  builds = pkgs.writeText "stackbench-masstree-builds.json" (describeVariants variants);
  buildsTrace = pkgs.writeText "stackbench-masstree-builds-trace.json" (describeVariants traceVariants);

  guest = pkgs.runCommand "stackbench-masstree-guest" { } ''
    d=$out/share/stackbench-plugin
    install -Dm444 ${./guest.py} $d/guest.py
    install -Dm444 ${./masstree_client.py} $d/masstree_client.py
    install -Dm444 ${./masstree_server.py} $d/masstree_server.py
    install -Dm444 ${builds} $d/builds.json
    install -Dm444 ${buildsTrace} $d/builds-trace.json
    mkdir -p $out/bin
    printf '#!%s\nexec %s "$@"\n' ${pkgs.runtimeShell} ${pkgs.python3}/bin/python3 > $out/bin/masstree-test-python
    chmod 555 $out/bin/masstree-test-python
  '';

  src = lib.fileset.toSource {
    root = ../..;
    fileset = lib.fileset.unions [ ../../harness ../../guest/agent ../../stacks ../../selftest ./. ];
  };

  selftest = pkgs.runCommand "stackbench-masstree-selftest"
    {
      MASSTREE_STOCK = masstree.stock;
      MASSTREE_VARIANT = masstree.linux;
      MASSTREE_GUEST_ROOT = guest;
    } ''
    cp -r ${src} work
    chmod -R u+w work
    cd work/benchmarks/masstree
    PYTHONPATH=$PWD/../.. ${pkgs.python3}/bin/python3 -B -m unittest -v test_loopback test_pipeline
    touch $out
  '';
in
{
  inherit guest selftest;

  # xylem's package installs bin/xylem itself.
  load = xylem;
  # bin/hwstamp_ctl, which switches the client VF's hardware timestamps on for a run of Xylem's
  # (--measure-client-timestamps hardware).
  timestamps = pkgs.linuxptp;
}
