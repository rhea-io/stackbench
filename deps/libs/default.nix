# `machine`: the CPU every DPDK of these libs, and so its consumers (its pkg-config
# -march), is built for: null, the build host's (-march=native), or a -march name
# such as "skylake-avx512" (DPDK's cpu_instruction_set) for machines other than the build host.
{ pkgs, machine ? null }:

let
  dpdkOf = import ./dpdk { inherit pkgs; };
  makeDPDK = args: dpdkOf (args // pkgs.lib.optionalAttrs (machine != null) {
    dpdk_option = "${args.dpdk_option or ""} -Dcpu_instruction_set=${machine}";
  });
  intel-ipsec-mb = import ./intel-ipsec-mb { inherit pkgs; };
  selectStdenv = import ./select-stdenv { inherit pkgs; };
  likwid = import ./likwid { inherit pkgs; };
  profile-stdenv = import ./profile-stdenv { inherit pkgs; };
  profile-clang-stdenv = import ./profile-clang-stdenv { inherit pkgs; };
  buildType = import ./build-type { inherit pkgs; };
in
{
  inherit makeDPDK intel-ipsec-mb selectStdenv likwid profile-stdenv profile-clang-stdenv buildType;

  # Default DPDK package
  dpdk = makeDPDK { };
}
