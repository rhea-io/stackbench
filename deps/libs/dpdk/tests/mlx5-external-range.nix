# Guarded two-VF hardware regression; requires an isolated guest, not host EAL setup.
{ pkgs, dpdk }:
pkgs.stdenv.mkDerivation {
  pname = "mlx5-external-range-test";
  version = "1";
  dontUnpack = true;
  NIX_ENFORCE_NO_NATIVE = 0;
  hardeningDisable = [ "all" ];
  nativeBuildInputs = [ pkgs.pkg-config ];
  buildInputs = [ dpdk ];
  buildPhase = ''
    $CC -O2 -Wall -Wextra -Werror ${./mlx5-external-range.c} -o mlx5-external-range-test \
      $(pkg-config --cflags --libs libdpdk) \
      -Wl,--no-as-needed -L${dpdk}/lib/dpdk/pmds-25.2 -lrte_net_mlx5 -Wl,--as-needed
  '';
  installPhase = ''
    mkdir -p $out/bin
    cp mlx5-external-range-test $out/bin/
  '';
}
