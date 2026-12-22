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
    # No spare blocks under the sanitizers: a freed one must be free.
    for flags in "" "-fsanitize=address,undefined -fno-sanitize=alignment -fno-omit-frame-pointer -DTX_SPARE_BLOCKS=0"; do
      $CC -std=gnu11 -Wall -Wextra -Werror -DUSE_IIP -Isrc/include \
        $(pkg-config --cflags iip) $flags tests/iip_send_buffer.c src/socket_mux.c \
        -o iip_send_buffer''${flags:+_sanitized} $(pkg-config --libs iip) -lnuma
    done
  '';
  # The sanitized program needs its symbols to name a line.
  dontStrip = true;
  installPhase = ''
    for test in iip_resources iip_send_buffer iip_send_buffer_sanitized; do
      install -Dm755 $test $out/bin/$test
    done
  '';
}
