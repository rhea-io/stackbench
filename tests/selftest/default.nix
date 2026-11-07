# The framework's own tests in the Nix sandbox: no hardware, no root, no network.
# Host-side code must run on Python 3.10 (the oldest supported host Python) and the
# guest agent on the guest's python3, so both run the whole suite. Per kernel it
# also checks that the guest's module tree has the mlx5 VF and RDMA drivers, that
# perf matches the kernel and that Caladan's modules carry the kernel's vermagic.
{ pkgs, kernelPackages, guests }:
let
  inherit (pkgs) lib;

  src = lib.fileset.toSource {
    root = ./..;
    fileset = lib.fileset.unions [ ../run.py ../harness ../guest/agent ./. ];
  };

  kernelCheck = name: kp:
    assert lib.assertMsg (kp.perf.version == kp.kernel.version)
      "tests.kernels.${name}: perf ${kp.perf.version} does not match kernel ${kp.kernel.version}";
    let
      release = kp.kernel.modDirVersion;
      modules = guests.${name}.caladanModules;
    in
    ''
      echo "kernel ${name}: ${release}"
      for module in mlx5_core mlx5_ib ib_uverbs rdma_ucm; do
        modinfo -b ${kp.kernel} -k ${release} -F filename $module > /dev/null \
          || { echo "kernel ${name}: $module missing from the module tree"; exit 1; }
      done
      for module in ksched fake_idle; do
        vermagic=$(modinfo -F vermagic ${modules}/lib/modules/${release}/extra/$module.ko)
        [ "''${vermagic%% *}" = "${release}" ] \
          || { echo "kernel ${name}: $module vermagic '$vermagic'"; exit 1; }
      done
    '';
in
pkgs.runCommand "stackbench-tests-selftest"
{
  nativeBuildInputs = [ pkgs.python310 pkgs.python3 pkgs.kmod ];
} ''
  ${lib.concatStrings (lib.mapAttrsToList kernelCheck kernelPackages)}
  cp -r ${src} work
  chmod -R u+w work
  cd work
  for python in python3.10 python3; do
    echo "selftest: $($python --version)"
    $python -B -m unittest discover -s selftest -t . -v
  done
  touch $out
''
