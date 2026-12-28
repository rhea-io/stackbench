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
  # The repair in FreeBSD's TCP adds no symbol; the sources are the same, so only the switch changes the machine code.
  (cd ${fstack.backendLibs}/lib; objdump -d libfstack.a) > ordinary
  (cd ${fstack-fixed.backendLibs}/lib; objdump -d libfstack.a) > fixed
  if cmp -s ordinary fixed; then
    echo "The fixed library was built without the repairs" >&2
    exit 1
  fi
  touch $out
''
