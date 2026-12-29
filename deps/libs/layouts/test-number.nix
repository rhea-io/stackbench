# Evaluate with the pinned nixpkgs lib. Exercise layout's own link commands without building any derivations.
{ lib }:
let
  layouts = import ./. {
    pkgs = {
      inherit lib;
      python3 = "/python";
      runCommandCC = name: _: buildCommand: { inherit buildCommand; outPath = "/linked/${name}"; };
    };
  };
  package = name: {
    inherit name;
    type = "derivation";
    drvPath = "/${name}.drv";
    outPath = "/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-${name}";
    stdenv.cc.nixSupport.cc-cflags = [ "-march=broadwell" ];
    layoutKit = "/kit";
  };
  app = side: number: stack:
    let
      unshifted = package side // {
        backendLibs = stack;
        buildInputs = [ (package "jemalloc") (package "dpdk" // { mesonFlags = [ "-Ddefault_library=static" ]; }) ];
      };
      shift = layouts.layout number "mtd" unshifted;
    in
    shift unshifted // { inherit shift unshifted; };
  both = key: measured: debug: stack:
    layouts.hasLayout key (app "measured" measured stack) && layouts.hasLayout key (app "debug" debug stack);
  native = package "stack";
  go = number: native // {
    shifted = _: {
      outPath = "/shifted";
      buildPhase = "go build -toolexec=/nix/store/hash-go-shift-layout-${toString number} -o libgvisor_netstack.so ./bridge";
    };
  };
  donor = number: native // {
    debugBuild = package "donor";
    shifted = _: { outPath = "/grafted"; debugBuild = app "donor" number native; };
  };
in
assert both "1" 1 1 native;
assert !(both "1" 10 10 native);
# Layouts 5 and 21 both start Broadwell's Linux mtd with 2,800 bytes of filler.
assert !(both "5" 21 21 native);
assert !(both "1" 1 2 native);
assert !(both "1" 0 0 native);
assert both "60" 60 60 (go 60);
assert !(both "60" 60 60 (go 1));
assert !(both "60" 60 60 (native // { shifted = _: native; }));
assert both "2" 2 2 (donor 2);
assert !(both "2" 2 2 (donor 1));
true
