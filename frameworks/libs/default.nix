{ pkgs }:

let
  makeDPDK = import ./dpdk { inherit pkgs; };
  selectStdenv = import ./select-stdenv { inherit pkgs; };
  likwid = import ./likwid { inherit pkgs; };
  profile-stdenv = import ./profile-stdenv { inherit pkgs; };
  profile-clang-stdenv = import ./profile-clang-stdenv { inherit pkgs; };
in
{
  inherit makeDPDK selectStdenv likwid profile-stdenv profile-clang-stdenv;

  # Default DPDK package
  dpdk = makeDPDK { };
}
