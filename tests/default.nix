# Live test framework: the NixOS guest per kernel, Caladan's kernel modules per
# kernel, the guest agent, the host tools and the framework's self-tests.
{ pkgs, nixosSystem }:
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
  };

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

  selftest = import ./selftest { inherit pkgs kernelPackages guests; };
in
{
  inherit defaultKernel hostTools selftest;
  kernels = lib.mapAttrs (_: kp: kp.kernel.version) kernelPackages;
  agent = guest.agent;
  systems = lib.mapAttrs (_: g: g.toplevel) guests;
  caladanModules = lib.mapAttrs (_: g: g.caladanModules) guests;
  boot = lib.mapAttrs (_: bootRoots) guests;
  # `tests/run.py boot` evaluates this: { host, guest } of { name = describe drv; }.
  bootPlan = lib.mapAttrs (_: g: lib.mapAttrs (_: lib.mapAttrs (_: describe)) (bootRoots g)) guests;
}
