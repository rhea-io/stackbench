{ pkgs, measuredPrograms }:
let
  inherit (measuredPrograms.masstree) mtcp mtcp-fixed;
  # Both adapters must select the same archive for every application.
  matches = variants: variants.mtcp.backendLibs.drvPath == mtcp.backendLibs.drvPath
    && variants.mtcp-fixed.backendLibs.drvPath == mtcp-fixed.backendLibs.drvPath;
in
assert pkgs.lib.assertMsg (builtins.all matches (builtins.attrValues measuredPrograms))
  "mTCP: applications disagree on the ordinary or fixed library";
pkgs.runCommand "mtcp-fixed" { nativeBuildInputs = [ pkgs.binutils ]; } ''
  # The repairs add no symbol; the sources are the same, so only the switch changes the machine code.
  (cd ${mtcp.backendLibs}/lib; objdump -d libmtcp.a) > ordinary
  (cd ${mtcp-fixed.backendLibs}/lib; objdump -d libmtcp.a) > fixed
  if cmp -s ordinary fixed; then
    echo "The fixed library was built without the repairs" >&2
    exit 1
  fi
  touch $out
''
