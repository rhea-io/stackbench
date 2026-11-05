{ pkgs, libs, evalsync, socket-mux }:

let
  lib = pkgs.lib;

  # Sub-files, each a function of exactly the arguments passed here.
  core = import ./core.nix { inherit pkgs lib; };
  model = import ./model.nix { inherit pkgs lib; };
  client = import ./client.nix { inherit pkgs lib; };
  engine = import ./engine.nix { inherit pkgs lib libs socket-mux; };
  conformance = import ./conformance.nix { inherit pkgs lib libs socket-mux engine; };
  variant = import ./variant.nix { inherit pkgs lib core engine model client; };
  live = import ./live.nix { inherit pkgs lib libs evalsync socket-mux core engine model client variant implementedBackends makeTensorflowServing; };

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
  stock = core.stock;
  model = model.model;
  client = client.client;
  tests = core.tests // model.tests // client.tests // engine.tests // conformance.tests // variant.tests // live.tests;
  make = makeTensorflowServing;
}
