{ fixed ? false }:
let
  root = ../../..;
  flake = builtins.getFlake (toString root);
  pkgs = flake.inputs.nixpkgs.legacyPackages.x86_64-linux;
  libs = import (root + /deps/libs) { inherit pkgs; };
  iip = (import (root + /stacks/iip/default.nix) { inherit pkgs libs; }).makeIIP { inherit fixed; build_type = "Release"; };
  sbSettingsHeader = pkgs.lib.fileset.toSource {
    root = ../../settings;
    fileset = ../../settings/sb_settings.h;
  };
in
pkgs.stdenv.mkDerivation {
  name = "socket-iip-resources-regression";
  src = ../.;
  nativeBuildInputs = [ pkgs.pkg-config ];
  buildInputs = [ iip ];
  dontConfigure = true;
  NIX_ENFORCE_NO_NATIVE = 0;
  hardeningDisable = [ "all" ];
  # The package's flags: iip.pc's -O3, assertions in the engine alone (src/CMakeLists.txt), no hardening.
  buildPhase = ''
    $CC -std=gnu11 -Wall -Wextra -Werror -DUSE_IIP -DIIP_ADAPTER_NDEBUG -Isrc/include -I${sbSettingsHeader} \
      $(pkg-config --cflags iip) tests/iip_resources.c src/socket_mux.c \
      -o iip_resources $(pkg-config --libs iip)
    for flags in "" "-fsanitize=address,undefined -fno-sanitize=alignment -fno-omit-frame-pointer"; do
      $CC -std=gnu11 -Wall -Wextra -Werror -DUSE_IIP -DIIP_ADAPTER_NDEBUG -Isrc/include -I${sbSettingsHeader} \
        $(pkg-config --cflags iip) $flags tests/iip_receive.c src/socket_mux.c \
        -o iip_receive''${flags:+_sanitized} $(pkg-config --libs iip)
    done
  '';
  # The sanitized program needs its symbols to name a line.
  dontStrip = true;
  installPhase = ''
    for test in iip_resources iip_receive iip_receive_sanitized; do
      install -Dm755 $test $out/bin/$test
    done
  '';
}
