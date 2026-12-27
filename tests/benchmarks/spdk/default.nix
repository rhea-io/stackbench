# The SPDK plugin's derivations: the guest root (the guest module, its NVMe/TCP client, the target's
# command line and configuration and the receive-window sampler, stock's and each variant's identity as
# evaluated for the build-identity checks, bin/spdk-test-python, the client's and sampler's
# interpreter, and bin/spdk-tcpdump, the measured windows' capture), the measure-mode client root:
# the Linux variant (bin/spdk_nvmf_perf, SPDK's initiator over the client namespace's kernel TCP) and
# the measure-mode load root: xylem (bin/xylem). No sandbox test of the target: it needs EAL, which
# the build sandbox does not run (benchmarks/spdk/tests/runtime_smoke.py runs outside it). `selftest`
# compares guest.py's FIXED_RECEIVE_BUFFERS and CAPPED_RECEIVE_BUFFERS with the adapters' and the
# stacks' sources, which tests.selftest's tree lacks.
{ pkgs, benchmarks, xylem }:
let
  inherit (pkgs) lib;
  spdk = benchmarks.spdk;

  # The stock target and the variants of the stacks, with what the build checks compare: paths only
  # (no build of any variant follows from the guest root). Linux's socket-mux has no backendLibs ("").
  variants = lib.filterAttrs
    (name: value: lib.isDerivation value
      && (name == "stock" || (value.backend or null) == name))
    spdk;
  path = value: if value == null || value == "" then null else builtins.unsafeDiscardStringContext (toString value);
  builds = pkgs.writeText "stackbench-spdk-builds.json" (builtins.toJSON (lib.mapAttrs
    (name: value: {
      backend = value.backend or null;
      path = path value.outPath;
      backendLibs = path (value.backendLibs or null);
      custom_dpdk = path (value.custom_dpdk or null);
    })
    variants));

  guest = pkgs.runCommand "stackbench-spdk-guest" { } ''
    d=$out/share/stackbench-plugin
    install -Dm444 ${./guest.py} $d/guest.py
    install -Dm444 ${./spdk_client.py} $d/spdk_client.py
    install -Dm444 ${../../../launch/spdk_server.py} $d/spdk_server.py
    install -Dm444 ${./spdk_windows.py} $d/spdk_windows.py
    install -Dm444 ${builds} $d/builds.json
    mkdir -p $out/bin
    printf '#!%s\nexec %s "$@"\n' ${pkgs.runtimeShell} ${pkgs.python3}/bin/python3 > $out/bin/spdk-test-python
    chmod 555 $out/bin/spdk-test-python
    ln -s ${pkgs.tcpdump}/bin/tcpdump $out/bin/spdk-tcpdump
  '';

  src = lib.fileset.toSource {
    root = ../../..;
    fileset = lib.fileset.unions [
      ../../harness
      ../../guest/agent
      ../../stacks
      ../../../launch/stacks
      ../../../launch/spdk_server.py
      ../../selftest
      ./.
      ../../../frameworks/socket-mux/src
      ../../../benchmarks/spdk/src/userspace_tcp/sock_internal.h
      ../../../stacks/caladan/runtime/net/tcp.h
      ../../../stacks/demikernel/src/rust/runtime/network/config/tcp.rs
      ../../../stacks/fstack/freebsd/kern/uipc_sockbuf.c
      ../../../stacks/fstack/config.ini
      ../../../stacks/fstack/freebsd/netinet/tcp_input.c
      ../../../stacks/fstack/freebsd/sys/param.h
      ../../../stacks/fstack/freebsd/sys/sockbuf.h
      ../../../stacks/iip/iip/main.c
      ../../../stacks/mtcp/mtcp/src/core.c
      ../../../stacks/seastar/include/seastar/net/tcp.hh
      ../../../stacks/tas/lib/sockets/control.c
      ../../../stacks/tas/tas/config.c
      ../../../stacks/vpp/src/vcl/vcl_cfg.c
    ];
  };

  selftest = pkgs.runCommand "stackbench-spdk-selftest" { } ''
    cp -r ${src} work
    chmod -R u+w work
    cd work/tests/benchmarks/spdk
    PYTHONPATH=$PWD/../../../launch:$PWD/../..:$PWD/../../stacks ${guest}/bin/spdk-test-python -B -m unittest -v test_guest.ReceiveBuffersSourceTest
    touch $out
  '';
in
{
  inherit guest selftest;

  # spdk_nvmf_perf of the Linux variant.
  client = spdk.linux;

  # xylem's package installs bin/xylem itself.
  load = xylem;
}
