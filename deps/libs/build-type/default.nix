{ pkgs }:

# The build types of the run's one switch (tests/run.py --build-type) and the build
# records of the layers that build them. Visible layer flags describe the layer's debug:
# - Release (release): -O3, no layer debug flag;
# - RelWithDebInfo (relwithdebinfo): -O2 with debug info, kept in the layer's output;
# Debug (-O0 with debug info) is for builds by hand only; a layer whose own build fixes
# its flags records them instead. Native's compiler wrapper adds full debug in addition.
#
# A layer's record (its passthru.stackbenchBuild):
#   { build_type = "release" | "relwithdebinfo" | "debug" | null;  # null: the layer's flags are its own
#     opt = "-O3"; debug = false; source = "how the layer gets them";
#     checked = true | false; }  # true: the build failed unless its compile commands had these flags
let
  lib = pkgs.lib;
  types = {
    Release = { name = "release"; opt = "-O3"; debug = false; };
    RelWithDebInfo = { name = "relwithdebinfo"; opt = "-O2"; debug = true; };
    Debug = { name = "debug"; opt = "-O0"; debug = true; };
  };
  of = build_type: types.${build_type} or (throw "unknown build_type ${build_type} (one of ${lib.concatStringsSep ", " (builtins.attrNames types)})");
in
rec {
  # The run's names of the build types its switch selects.
  switch = { release = "Release"; relwithdebinfo = "RelWithDebInfo"; };

  name = build_type: (of build_type).name;
  opt = build_type: (of build_type).opt;
  debug = build_type: (of build_type).debug;
  # The compiler flags of the type, for a build without CMake's own.
  cflags = build_type: opt build_type + lib.optionalString (debug build_type) " -g";

  # The record of a layer that follows the switch; profiling builds add debug info.
  follows = { build_type, source, profiling ? false, checked ? false }: {
    build_type = name build_type;
    opt = opt build_type;
    debug = debug build_type || profiling;
    inherit source checked;
  };

  # The record of a layer whose own build fixes its flags.
  fixed = { opt, debug, source, checked ? false }: { build_type = null; inherit opt debug source checked; };

  # The record of a layer's derivation; one without is an error.
  recordOf = drv: drv.stackbenchBuild or (throw "${drv.name or "a layer"} has no build record (passthru.stackbenchBuild)");

  # A variant's record (its passthru.stackbenchVariantBuild): the type it was built
  # for and the records of its layers { app, socket_mux, stack_executor, libevent_mux,
  # shim, stack, dpdk, ... }; a null layer is one the variant does not have.
  variant = { build_type, layers }: {
    requested = name build_type;
    layers = lib.filterAttrs (_: layer: layer != null) layers;
  };

  # A shell command failing the build unless every compile of `files` (compile
  # commands JSON, relative to the current directory) uses the record's flags;
  # `exclude` are regular expressions of sources left out.
  check = { record, files ? [ "compile_commands.json" ], exclude ? [ ] }:
    lib.concatStringsSep " " ([
      "${pkgs.python3}/bin/python3"
      "-I"
      "${./check-compile-commands.py}"
      # One argument: a separate "-O3" would be read as an option.
      (lib.escapeShellArg "--opt=${record.opt}")
      "--debug"
      (if record.debug then "yes" else "no")
    ]
    ++ map (e: "--exclude ${lib.escapeShellArg e}") exclude
    ++ files);
}
