let
  root = ../../..;
  flake = builtins.getFlake (toString root);
  pkgs = flake.inputs.nixpkgs.legacyPackages.x86_64-linux;
  libs = import (root + /deps/libs) { inherit pkgs; };
  iip = (import (root + /stacks/iip/default.nix) { inherit pkgs libs; }).default;
in
pkgs.stdenv.mkDerivation {
  name = "socket-iip-resources-regression";
  src = ../.;
  nativeBuildInputs = [ pkgs.pkg-config ];
  buildInputs = [ iip pkgs.numactl ];
  dontConfigure = true;
  NIX_ENFORCE_NO_NATIVE = 0;
  buildPhase = ''
    $CC -std=gnu11 -Wall -Wextra -Werror -DUSE_IIP -Isrc/include \
      $(pkg-config --cflags iip) tests/iip_resources.c src/socket_mux.c \
      -o iip_resources $(pkg-config --libs iip) -lnuma
  '';
  installPhase = ''install -Dm755 iip_resources $out/bin/iip_resources'';
}
