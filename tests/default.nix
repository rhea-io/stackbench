# Live test framework: the NixOS guest per kernel, Caladan's kernel modules per
# kernel, the guest agent, the host tools, the plugins (the framework's smoke
# plugin and tests/benchmarks/<name>), the self-tests of all of them and the
# vendored components' upstream reports (tests/upstream, whose fetches are `libs`').
# `evalsync`, `stack-executor` (its stack tests, e.g. Caladan's worker-TLS probe)
# `benchmarks` (the flake's benchmark sets), `profileTools` (the framework's
# flamegraph tools) and `xylem` (the latency measurement tool, a measure-mode
# load) are what plugins may take beside pkgs.
{ pkgs, libs, nixosSystem, evalsync, stack-executor, benchmarks, benchmarks-trace ? { }, xylem, orders, workloads, workload }:
let
  inherit (pkgs) lib;

  # Guest kernels by nixpkgs name (linuxPackages_<name>); adding a kernel is one entry.
  kernelNames = [ "6_12" "6_6" ];
  defaultKernel = "6_12";

  kernelPackages = lib.genAttrs kernelNames (name: pkgs."linuxPackages_${name}");
  guest = import ./guest { inherit pkgs nixosSystem; };
  guests = lib.mapAttrs (_: guest.makeGuest) kernelPackages;

  # Tools the host harness runs; never taken from the host itself.
  hostTools = {
    qemu = pkgs.qemu_kvm;
    squashfsTools = pkgs.squashfsTools;
    utilLinux = pkgs.util-linux;
    iproute2 = pkgs.iproute2;
    kmod = pkgs.kmod;
  };

  # A bare-metal site's tools (tests/harness/bare.py): PATH of the case phase on its server node and
  # of tests/guest/agent/remote.py on both nodes, whose own tools are never used.
  bareTools = pkgs.buildEnv {
    name = "stackbench-bare-tools";
    paths = with pkgs; [ bash coreutils findutils gnugrep gnutar iproute2 ethtool util-linux procps iputils kmod openssh linuxptp pciutils ];
  };

  # The guest's flamegraph tools beside the guest system's perf (tests/guest/agent/profiling.py),
  # a root of the cases that record a flamegraph.
  profileTools = pkgs.runCommand "stackbench-profile-tools" { } ''
    mkdir -p $out/bin
    ln -s ${pkgs.inferno}/bin/inferno-collapse-perf ${pkgs.inferno}/bin/inferno-flamegraph $out/bin/
  '';

  # Opt-in per-request latency breakdown tools (tests/trace): CO-RE eBPF collector,
  # control window helper, and offline 5-bucket joiner.
  traceTools = import ./trace { inherit pkgs; };

  # evalsync's interpreter, a root of the cases whose server its launcher starts (run.py --launcher), for
  # tests/guest/agent/evalsync_manager.py.
  launchTools = pkgs.writeShellScriptBin "stackbench-evalsync-python" ''
    exec ${evalsync.python}/bin/python -s "$@"
  '';

  # Plugins: their guest roots and client tools as derivations. A plugin's
  # default.nix takes the inputs it names of { pkgs, evalsync, stack-executor,
  # benchmarks, benchmarks-trace, profileTools, traceTools, xylem } and may add
  # `selftest`, which tests.selftest builds.
  pluginInputs = { inherit pkgs evalsync stack-executor benchmarks benchmarks-trace profileTools traceTools xylem; };
  importPlugin = path:
    let f = import path; in f (builtins.intersectAttrs (builtins.functionArgs f) pluginInputs);
  smoke = importPlugin ./smoke;
  plugins = lib.optionalAttrs (builtins.pathExists ./benchmarks)
    (lib.mapAttrs (name: _: importPlugin (./benchmarks + "/${name}"))
      (lib.filterAttrs (name: type: type == "directory" && builtins.pathExists (./benchmarks + "/${name}/default.nix"))
        (builtins.readDir ./benchmarks)));

  # What the harness builds for one derivation: the plan keeps the derivation,
  # the build realises exactly that output.
  describe = drv: {
    drv = drv.drvPath;
    output = drv.outputName;
    path = drv.outPath;
  };

  bootRoots = g: {
    host = hostTools;
    guest = {
      system = g.toplevel;
      agent = guest.agent;
      caladanModules = g.caladanModules;
    };
  };

  # The data-path provenance gate (tests/provenance), which tests.selftest builds.
  provenance = import ./provenance { inherit pkgs benchmarks; };

  selftest = import ./selftest {
    inherit pkgs kernelPackages guests profileTools traceTools provenance workload;
    plugins = { inherit smoke; } // plugins;
  };

  # bin/stackbench-launch of each cell (tests/launch), the flake's `launch`.
  launch = import ./launch { inherit pkgs evalsync benchmarks orders workloads; };

  # Every vendored component's upstream report (tests/upstream).
  upstream = import ./upstream { inherit pkgs libs; };
in
{
  inherit defaultKernel hostTools bareTools selftest smoke profileTools traceTools launchTools provenance upstream launch;
  benchmarks = plugins;
  kernels = lib.mapAttrs (_: kp: kp.kernel.version) kernelPackages;
  agent = guest.agent;
  systems = lib.mapAttrs (_: g: g.toplevel) guests;
  caladanModules = lib.mapAttrs (_: g: g.caladanModules) guests;
  boot = lib.mapAttrs (_: bootRoots) guests;
  # `tests/run.py boot` evaluates this: { host, guest } of { name = describe drv; }.
  bootPlan = lib.mapAttrs (_: g: lib.mapAttrs (_: lib.mapAttrs (_: describe)) (bootRoots g)) guests;
}
