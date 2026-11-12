# build_type: the type of searchd and every socket-mux build (libs.buildType).
{ pkgs, libs, evalsync, socket-mux, build_type ? "Release" }:

let
  lib = pkgs.lib;

  # Sub-files, each a function of exactly the arguments passed here.
  stock = import ./stock.nix { inherit pkgs lib libs build_type; };
  variant = import ./variant.nix { inherit pkgs lib libs socket-mux stock build_type; };

  implementedBackends = import ./backends.nix;

  makeManticore = { backend ? "linux" }:
    assert lib.assertMsg (builtins.elem backend implementedBackends)
      "Manticore: the ${backend} backend is not supported (supported: ${lib.concatStringsSep ", " implementedBackends})";
    variant.makeVariant { inherit backend; };

  linux = makeManticore { };
in
lib.genAttrs implementedBackends (backend: makeManticore { inherit backend; })
  // {
  inherit linux;
  default = linux;
  stock = stock.stock;
  tests = stock.tests // variant.tests;
  make = makeManticore;
}
