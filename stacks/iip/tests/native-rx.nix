{ txMetadataFix ? true, startupGetoptFix ? true, sentUnackedLossFix ? true, sackBoundsFix ? true }:
let
  root = ../../..;
  flake = builtins.getFlake (toString root);
  pkgs = flake.inputs.nixpkgs.legacyPackages.x86_64-linux;
  libs = import (root + /deps/libs) { inherit pkgs; };
  # Test-only historical fixes, in reverse production order. Normal tests use
  # the vendored sources unchanged; negative controls roll back only chosen fixes.
  disabledFixes = pkgs.lib.optional (!sackBoundsFix) ./rollback/sack-bounds.patch
    ++ pkgs.lib.optional (!sentUnackedLossFix) ./rollback/sent-unacked-loss.patch
    ++ pkgs.lib.optional (!startupGetoptFix) ./rollback/startup-getopt.patch
    ++ pkgs.lib.optional (!txMetadataFix) ./rollback/tx-checksum-metadata.patch;
  nativeIip = (import ../default.nix { inherit pkgs libs; }).default;
  iip = if disabledFixes == [ ] then nativeIip else
  nativeIip.overrideAttrs (old: {
    postPatch = (old.postPatch or "") + pkgs.lib.concatMapStrings
      (fix: ''
        patch --batch --reverse --fuzz=0 --no-backup-if-mismatch -p1 -i ${fix}
      '')
      disabledFixes;
  });
in
pkgs.stdenv.mkDerivation {
  name = "iip-native-rx-regression";
  src = pkgs.fetchFromGitHub {
    owner = "yasukata";
    repo = "bench-iip";
    rev = "a93f859d2ca35a93b8891cba14f9d8d2eacea17f";
    hash = "sha256-tBWiyQRB9PwGS7zVpJ6IdgtCgiOTurOAgPraan8ZTz8=";
  };
  nativeBuildInputs = [ pkgs.pkg-config ];
  buildInputs = [ iip pkgs.numactl ];
  dontConfigure = true;
  NIX_ENFORCE_NO_NATIVE = 0;
  buildPhase = ''
    cp ${./native-rx.c} native-rx.c
    cp ${./rx-engine.h} rx-engine.h
    cp ${./native-abort.c} native-abort.c
    cp ${./native-checksum.c} native-checksum.c
    cp ${./native-args.c} native-args.c
    cp ${./native-loss.c} native-loss.c
    cp ${./native-sack.c} native-sack.c
    cp ${./native-window.c} native-window.c
    for test in native-rx native-abort native-checksum native-args native-loss native-sack native-window; do
      $CC -pipe -rdynamic -Wall -Wextra -Werror -Wno-unused-function \
        $(pkg-config --cflags iip) -I${iip.dpdk.src}/drivers/net/virtio \
        -DIOSUB_MAIN_C=iip-dpdk/main.c \
        $test.c -o $test $(pkg-config --libs iip) -lnuma
    done
  '';
  installPhase = ''
    for test in native-rx native-abort native-checksum native-args native-loss native-sack native-window; do
      install -Dm755 $test $out/bin/$test
    done
  '';
}
