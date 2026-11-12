# The HAProxy plugin's derivations: the guest root (the guest module and its
# helpers; bin/haproxy-test-python, evalsync's interpreter, which runs the
# upstream, the clients and the evalsync managers; bin/haproxy-test-gdb, the
# debugger of the bounded diagnostic captures; the release facts of the pinned
# source and each variant's known deviations, for the build-identity checks),
# Caladan's worker-TLS probe (a case root of Caladan's cases), the measure-mode
# load root: xylem (bin/xylem), and the plugin's own sandbox test: whole cases
# of the real Linux variant on loopback, and the refusal of two owners by the
# owner-limit probe (a TEST BUILD).
{ pkgs, evalsync, stack-executor, benchmarks, xylem }:
let
  inherit (pkgs) lib;
  haproxy = benchmarks.haproxy;
  # The variants (benchmarks/haproxy/default.nix), with their known deviations as evaluated.
  variants = lib.filterAttrs
    (name: value: name != "stock" && lib.isDerivation value
      && (value.stackbenchBackend or null) == name)
    haproxy;
  builds = pkgs.writeText "stackbench-haproxy-builds.json"
    (builtins.toJSON (lib.mapAttrs (_: value: { known_deviations = value.knownDeviations; }) variants));

  guest = pkgs.runCommand "stackbench-haproxy-guest" { nativeBuildInputs = [ pkgs.python3 ]; } ''
    d=$out/share/stackbench-plugin
    install -Dm444 ${./guest.py} $d/guest.py
    for helper in haproxy_peer haproxy_diagnostics haproxy_caladan; do
      install -Dm444 ${./.}/$helper.py $d/$helper.py
    done
    python3 -I ${./haproxy_release.py} ${haproxy.source} ${haproxy.linux.version} $d/release.json
    install -Dm444 ${builds} $d/builds.json
    mkdir -p $out/bin
    printf '#!%s\nexec %s -s "$@"\n' ${pkgs.runtimeShell} ${evalsync.python}/bin/python > $out/bin/haproxy-test-python
    printf '#!%s\nexec %s "$@"\n' ${pkgs.runtimeShell} ${pkgs.gdb}/bin/gdb > $out/bin/haproxy-test-gdb
    chmod 555 $out/bin/haproxy-test-python $out/bin/haproxy-test-gdb
  '';

  # The stack-executor's live probe of Caladan's per-worker native TLS blocks.
  workerTls = stack-executor.caladan.tests.worker-tls;

  src = lib.fileset.toSource {
    root = ../..;
    fileset = lib.fileset.unions [ ../../harness ../../guest/agent ../../stacks ../../selftest ./. ];
  };

  selftest = pkgs.runCommand "stackbench-haproxy-selftest"
    {
      HAPROXY_VARIANT = haproxy.linux;
      HAPROXY_OWNER_LIMIT_PROBE = haproxy.ownerLimitProbe;
      HAPROXY_GUEST_ROOT = guest;
      HAPROXY_DEFAULT_NIX = ../../../benchmarks/haproxy/default.nix;
    } ''
    cp -r ${src} work
    chmod -R u+w work
    cd work/benchmarks/haproxy
    PYTHONPATH=$PWD/../.. ${guest}/bin/haproxy-test-python -B -m unittest -v test_loopback
    touch $out
  '';
in
{
  inherit guest workerTls selftest;

  # xylem's package installs bin/xylem itself.
  load = xylem;
}
