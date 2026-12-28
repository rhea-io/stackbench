{ pkgs, measuredPrograms }:
let
  inherit (measuredPrograms.masstree) fstack fstack-fixed;
  # Both adapters must select the same archive for every application.
  matches = variants: variants.fstack.backendLibs.drvPath == fstack.backendLibs.drvPath
    && variants.fstack-fixed.backendLibs.drvPath == fstack-fixed.backendLibs.drvPath;
in
assert pkgs.lib.assertMsg (builtins.all matches (builtins.attrValues measuredPrograms))
  "F-Stack: applications disagree on the ordinary or fixed library";
pkgs.runCommand "fstack-fixed" { } "touch $out"
