# build_type: the type of every socket-mux, owner-core and engine build (libs.buildType);
# the Bazel core keeps its own flags.
{ pkgs, libs, evalsync, socket-mux, build_type ? "Release" }:

let
  lib = pkgs.lib;

  # Sub-files, each a function of exactly the arguments passed here.
  core = import ./core.nix { inherit pkgs lib libs; };
  model = import ./model.nix { inherit pkgs lib; };
  client = import ./client.nix { inherit pkgs lib; };
  engine = import ./engine.nix { inherit pkgs lib libs socket-mux build_type; };
  conformance = import ./conformance.nix { inherit pkgs lib libs socket-mux engine; };
  variant = import ./variant.nix { inherit pkgs lib libs core engine model client build_type; };

  implementedBackends = import ./backends.nix;

  makeTensorflowServing = { backend ? "linux" }:
    assert lib.assertMsg (builtins.elem backend implementedBackends)
      "TensorFlow Serving: the ${backend} backend is not supported yet (supported: ${lib.concatStringsSep ", " implementedBackends})";
    variant.makeVariant { inherit backend; };

  linux = makeTensorflowServing { };
in
lib.genAttrs implementedBackends (backend: makeTensorflowServing { inherit backend; })
  // {
  inherit linux;
  default = linux;
  # The stock binary: the Bazel core alone.
  stock = core.stock // {
    stackbenchVariantBuild = libs.buildType.variant {
      inherit build_type;
      layers.app = libs.buildType.recordOf core.stock;
    };
  };
  model = model.model;
  client = client.client;
  tests = core.tests // model.tests // client.tests // engine.tests // conformance.tests // variant.tests;
  make = makeTensorflowServing;
}
