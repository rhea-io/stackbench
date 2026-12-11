# The provenance gate in the Nix sandbox: tests/provenance's tests over this directory and exactly the repository
# files its specs, justifications and pins name (a glob's whole directory), on both host Pythons.
{ pkgs }:
let
  inherit (pkgs) lib;
  root = ../..;
  # Every "file" a reader, cite or pin names, at any depth.
  files = v:
    if builtins.isAttrs v then lib.optional (v ? file) v.file ++ lib.concatMap files (builtins.attrValues v)
    else if builtins.isList v then lib.concatMap files v
    else [ ];
  specs = map (name: ./spec + "/${name}") (builtins.attrNames (builtins.readDir ./spec));
  named = lib.unique (lib.concatMap (p: files (lib.importJSON p)) ([ ./justifications.json ] ++ specs));
  src = lib.fileset.toSource {
    inherit root;
    fileset = lib.fileset.unions ([ ./. ] ++ map (p: root + "/${if lib.hasInfix "*" p then dirOf p else p}") named);
  };
in
pkgs.runCommand "stackbench-tests-provenance" { nativeBuildInputs = [ pkgs.python310 pkgs.python3 ]; } ''
  cp -r ${src} work
  chmod -R u+w work
  cd work/tests/provenance
  # By store path: both packages put a python3 on PATH.
  for python in ${pkgs.python310}/bin/python3.10 ${pkgs.python3}/bin/python3; do
    echo "provenance: $($python --version)"
    $python -B -m unittest discover -s . -t . -v
  done
  touch $out
''
