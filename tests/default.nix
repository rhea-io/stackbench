# Live test framework: the NixOS guest per kernel, Caladan's kernel modules per
# kernel, the guest agent, the host tools, the plugins (the framework's smoke
# plugin and tests/benchmarks/<name>) and the self-tests of all of them.
# `evalsync`, `stack-executor` (its stack tests, e.g. Caladan's worker-TLS probe)
# and `benchmarks` (the flake's benchmark sets) are what plugins may take beside
# pkgs.
{ pkgs, nixosSystem, evalsync, stack-executor, benchmarks }:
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

  # Plugins: their guest roots and client tools as derivations. A plugin's
  # default.nix takes the inputs it names of { pkgs, evalsync, stack-executor,
  # benchmarks } and may add `selftest`, which tests.selftest builds.
  pluginInputs = { inherit pkgs evalsync stack-executor benchmarks; };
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

  selftest = import ./selftest {
    inherit pkgs kernelPackages guests;
    plugins = { inherit smoke; } // plugins;
  };
in
{
  inherit defaultKernel hostTools selftest smoke;
  benchmarks = plugins;
  kernels = lib.mapAttrs (_: kp: kp.kernel.version) kernelPackages;
  agent = guest.agent;
  systems = lib.mapAttrs (_: g: g.toplevel) guests;
  caladanModules = lib.mapAttrs (_: g: g.caladanModules) guests;
  boot = lib.mapAttrs (_: bootRoots) guests;
  # `tests/run.py boot` evaluates this: { host, guest } of { name = describe drv; }.
  bootPlan = lib.mapAttrs (_: g: lib.mapAttrs (_: lib.mapAttrs (_: describe)) (bootRoots g)) guests;
}
