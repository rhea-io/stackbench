# The provenance gate in the Nix sandbox: tests/provenance's tests over this directory and exactly the repository
# files its specs, justifications and pins name (a glob's whole directory), on both host Pythons, after the DPDK
# gate (dpdk-gate.nix) and the hardening gate (hardening-gate.nix) over the official benchmarks' closures, whose
# reports it prints.
{ pkgs, benchmarks }:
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
  # The official SPDK and masstree (Ch.3) benchmarks.
  official = {
    spdk = [ "ntcp" "ix" "linux" "mtcp" "iip" "gvisor" "seastar" ];
    masstree = [ "ntcp" "linux" "ix" "mtcp" "iip" "gvisor" "seastar" "tas" "caladan" "demikernel" "vpp" "fstack" ];
  };
  drvs = lib.listToAttrs (lib.concatLists (lib.mapAttrsToList
    (bench: stacks: map (stack: lib.nameValuePair "${bench}.${stack}" benchmarks.${bench}.${stack}) stacks)
    official));
  # Not a benchmark of the table, but held to the same build rule.
  held = drvs // { "masstree.rdma" = benchmarks.masstree.rdma; };
  dpdkGate = import ./dpdk-gate.nix {
    inherit pkgs;
    drvs = held;
    expectedFailures = lib.importJSON ./dpdk_expected_failures.json;
  };
  hardeningGate = import ./hardening-gate.nix {
    inherit pkgs;
    drvs = held;
    sourceRoots = [ root ];
    expectedFailures = lib.importJSON ./hardening_expected_failures.json;
  };
in
pkgs.runCommand "stackbench-tests-provenance" { nativeBuildInputs = [ pkgs.python310 pkgs.python3 ]; passthru = { inherit dpdkGate hardeningGate; }; } ''
  cat ${dpdkGate}
  cat ${hardeningGate}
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
