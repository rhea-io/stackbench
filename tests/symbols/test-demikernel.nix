# nix eval --impure '.#legacyPackages.x86_64-linux' --apply 'import ./tests/symbols/test-demikernel.nix'
packages:
let
  check = graft: tree:
    let
      symbols = tree.benchmarks-symbols.masstree.demikernel;
      ordinary = symbols.tests.text-identity;
      numbered = symbols.layouts."1".tests.text-identity;
      linkInputs = library: dpdk:
        let ipsec = builtins.filter (p: (p.pname or null) == "intel-ipsec-mb") dpdk.propagatedBuildInputs; in
        assert library.dpdk == dpdk && builtins.length ipsec == 1;
        map toString ([ library dpdk ] ++ ipsec);
      packaged = { measuredStack, twinStack, debugBuild, twinDpdk, ... }:
        let
          inputs = builtins.getContext twinStack.buildCommand;
          uses = package: builtins.hasAttr (builtins.unsafeDiscardStringContext package.drvPath) inputs;
        in
        assert debugBuild != measuredStack && debugBuild != twinStack;
        assert uses debugBuild && uses twinDpdk && uses measuredStack == graft;
        assert (builtins.match ".*--add-section.*" twinStack.buildCommand != null) == graft;
        true;
    in
    assert ordinary.donorInputs == builtins.toJSON [
      (linkInputs ordinary.measuredStack ordinary.measuredDpdk)
      (linkInputs ordinary.debugBuild ordinary.twinDpdk)
    ];
    assert !(numbered ? donorInputs);
    assert ordinary.debugBuild.RUSTFLAGS == ordinary.measuredStack.RUSTFLAGS;
    assert (ordinary.debugBuild ? RUSTC_WRAPPER) == graft;
    assert numbered.debugBuild != ordinary.debugBuild && numbered.twinDpdk != ordinary.twinDpdk;
    assert (builtins.match ".*-demikernel-donor-kit .*" numbered.debugBuild.buildCommand != null) == graft;
    packaged ordinary && packaged numbered;
in
assert check false packages.buildTypes.relwithdebinfo;
assert check false packages.clang.relwithdebinfo;
assert check true packages.buildTypes.release;
assert check true packages.clang.release;
true
