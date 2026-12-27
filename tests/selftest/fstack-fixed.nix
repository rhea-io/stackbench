{ pkgs, measuredPrograms }:
let
  inherit (measuredPrograms.masstree) fstack fstack-fixed;
  # Both adapters must select the same archive for every application.
  matches = variants: variants.fstack.backendLibs.drvPath == fstack.backendLibs.drvPath
    && variants.fstack-fixed.backendLibs.drvPath == fstack-fixed.backendLibs.drvPath;
in
assert pkgs.lib.assertMsg (builtins.all matches (builtins.attrValues measuredPrograms))
  "F-Stack: applications disagree on the ordinary or fixed library";
pkgs.runCommand "fstack-fixed" { nativeBuildInputs = [ pkgs.binutils ]; } ''
  nm --defined-only ${fstack.backendLibs}/lib/libfstack.a > ordinary
  nm --defined-only ${fstack-fixed.backendLibs}/lib/libfstack.a > fixed
  if grep -w ff_os_errno_value ordinary; then
    echo "The ordinary library includes the SO_ERROR repair" >&2
    exit 1
  fi
  grep -w ff_os_errno_value fixed || { echo "The fixed library lacks the SO_ERROR repair" >&2; exit 1; }
  touch $out
''
