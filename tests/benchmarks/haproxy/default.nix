# The HAProxy plugin's derivations: the guest root (the guest module and its
# helpers; bin/haproxy-test-python, evalsync's interpreter, which runs the
# upstream, the clients and the evalsync managers; bin/haproxy-test-gdb, the
# debugger of the bounded diagnostic captures; the release facts of the pinned
# source, benchmarks/haproxy/upstream.json's, and each variant's known
# deviations, for the build-identity checks; the measurement's upstream,
# upstream.json: h2o-linux of the run's build type
# with its build record and the h2o plugin's document set, generated here by its
# h2o_documents.py, installed beside guest.py),
# Caladan's worker-TLS probe (a case root of Caladan's cases), the measure-mode
# load root: xylem (bin/xylem), and the plugin's own sandbox test: whole cases
# of the real stock binary and Linux variant on loopback, the refusal of two
# owners by the owner-limit probe (a TEST BUILD), and the backpressure cases'
# limit against the stacks' sources, which tests.selftest's tree lacks.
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

  # The measurement's upstream: h2o-linux of the run's build type, serving the
  # h2o plugin's documents (the same derivation as its workload).
  h2o = benchmarks.h2o.linux;
  documents = pkgs.runCommand "stackbench-h2o-workload" { } ''
    ${pkgs.python3}/bin/python3 -I -B ${../../../launch/h2o_documents.py} $out
  '';
  upstream = pkgs.writeText "stackbench-haproxy-upstream.json" (builtins.toJSON {
    executable = "${h2o}/bin/h2o";
    path = "${h2o}";
    package = "${h2o.pname}-${h2o.version}";
    build = h2o.stackbenchVariantBuild;
    docs = "${documents}/docs";
    manifest = "${documents}/documents.json";
  });

  guest = pkgs.runCommand "stackbench-haproxy-guest" { nativeBuildInputs = [ pkgs.python3 ]; } ''
    d=$out/share/stackbench-plugin
    install -Dm444 ${./guest.py} $d/guest.py
    for helper in haproxy_peer haproxy_diagnostics haproxy_caladan; do
      install -Dm444 ${./.}/$helper.py $d/$helper.py
    done
    install -Dm444 ${../../../launch/h2o_documents.py} $d/h2o_documents.py
    install -Dm444 ${upstream} $d/upstream.json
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
    root = ../../..;
    fileset = lib.fileset.unions [
      ../../harness
      ../../guest/agent
      ../../stacks
      ../../../launch/stacks
      ../../selftest
      ./.
      ../../../frameworks/socket-mux/src
      ../../../stacks/caladan/runtime/net/tcp.h
      ../../../stacks/gvisor/upstream/pkg/tcpip/transport/tcp/protocol.go
      ../../../stacks/seastar/include/seastar/net/tcp.hh
    ];
  };

  selftest = pkgs.runCommand "stackbench-haproxy-selftest"
    {
      HAPROXY_VARIANT = haproxy.linux;
      HAPROXY_STOCK = haproxy.stock;
      HAPROXY_OWNER_LIMIT_PROBE = haproxy.ownerLimitProbe;
      HAPROXY_GUEST_ROOT = guest;
      HAPROXY_DEFAULT_NIX = ../../../benchmarks/haproxy/default.nix;
      HAPROXY_UPSTREAM_JSON = ../../../benchmarks/haproxy/upstream.json;
    } ''
    cp -r ${src} work
    chmod -R u+w work
    cd work/tests/benchmarks/haproxy
    PYTHONPATH=$PWD/../../../launch:$PWD/../..:$PWD/../../stacks ${guest}/bin/haproxy-test-python -B -m unittest -v test_loopback \
      test_host.PlanTest.test_the_backpressure_cases_need_more_than_any_stack_holds
    touch $out
  '';
in
{
  inherit guest workerTls selftest;

  # xylem's package installs bin/xylem itself.
  load = xylem;
}
