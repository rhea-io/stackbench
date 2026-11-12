{ pkgs }:

let
  makeDPDK = import ./dpdk { inherit pkgs; };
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
