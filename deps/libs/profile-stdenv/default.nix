{ pkgs }:
let
  profilingGlibc = pkgs.glibc.overrideAttrs (old: {
    configureFlagsArray = [ "CFLAGS=-O2 -g -fno-omit-frame-pointer -fno-optimize-sibling-calls -fno-shrink-wrap" ];
    dontStrip = true;
  });
  profilingGcc = pkgs.wrapCCWith {
    cc = pkgs.gcc-unwrapped;
    libc = profilingGlibc;
    bintools = pkgs.binutils.override {
      libc = profilingGlibc;
    };
  };
in
(pkgs.overrideCC pkgs.stdenv profilingGcc)
