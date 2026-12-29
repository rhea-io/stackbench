# build_type: the type of every build of this set without one of its own (libs.buildType).
{ pkgs, libs, evalsync, socket-mux, build_type ? "Release" }:

let
  defaultBuildType = build_type;

  makeH2O =
    { profiling ? false
    , tracepoint ? false
    , sanitizer ? ""
    , build_type ? defaultBuildType
    , backend ? "linux"
    , compiler ? libs.compiler
    , local_dev ? false
    }:
    let
      selectedStdenv = libs.selectStdenv {
        inherit compiler profiling build_type sanitizer;
      };
      socketMuxPkg = socket-mux.makeSocketMux {
        inherit profiling tracepoint sanitizer build_type backend compiler local_dev;
        # H2O links jemalloc; keep Seastar's allocator private to Seastar
        # and its adapter (as Knot, HAProxy, ClickHouse and Manticore do).
        seastarPrivateAllocator = backend == "seastar"
          && sanitizer == ""
          && builtins.elem build_type [ "Release" "RelWithDebInfo" ];
      };
      # Clang 19's line tables change SimplifyCFG's loop backedge in
      # decode_client_hello. Match the twin for picotls.c alone and strip
      # the line tables from the measured Release binary.
      picotlsLines = compiler == "clang" && build_type == "Release" && !libs.native.debugInfo
        && !profiling && sanitizer == "";
      picotlsFlags = pkgs.writeText "h2o-picotls.cmake" ''
        set_property(SOURCE deps/picotls/lib/picotls.c APPEND PROPERTY COMPILE_OPTIONS -gline-tables-only)
      '';
      picotlsSource = "/deps/picotls/lib/picotls[.]c$";
      record = libs.buildType.follows {
        checked = !profiling;
        inherit build_type profiling;
        source = "CMAKE_BUILD_TYPE=${build_type}, benchmarks/h2o CMakeLists.txt's flags of the type"
          + pkgs.lib.optionalString picotlsLines ", picotls.c with -gline-tables-only, stripped";
      };
      # The DPDK the stack itself was built with, as HAProxy, Knot and Manticore
      # select it: older stacks expose it as an input rather than passthru.
      nativeDpdkInputs = pkgs.lib.unique (pkgs.lib.filter
        (dep: pkgs.lib.isDerivation dep && pkgs.lib.getName dep == pkgs.lib.getName socketMuxPkg.custom_dpdk)
        ((socketMuxPkg.backendLibs.buildInputs or [ ]) ++ (socketMuxPkg.backendLibs.propagatedBuildInputs or [ ])));
      custom_dpdk =
        if socketMuxPkg.backendLibs ? dpdk then socketMuxPkg.backendLibs.dpdk
        else if nativeDpdkInputs == [ ] then socketMuxPkg.custom_dpdk
        else assert builtins.length nativeDpdkInputs == 1; builtins.head nativeDpdkInputs;
    in
    selectedStdenv.mkDerivation {
      pname = "h2o-${backend}";
      version = "0.0.1";
      src = libs.sourceOf ./.;
      # IX's ELF layout does not survive post-link strip. Discard its
      # measured picotls line tables at link time instead.
      dontStrip = backend == "ix" || record.debug;
      stackbenchBackend = backend;
      socketMuxPkgs = socketMuxPkg;
      NIX_ENFORCE_NO_NATIVE = 0;

      # The stack's runtime libraries and DPDK, which the guest needs beside h2o
      # (daemons, plugins, PMDs), as HAProxy, Knot and Manticore expose them.
      passthru = {
        inherit backend custom_dpdk;
        inherit (socketMuxPkg) backendLibs;
        stackbenchBuild = record;
        stackbenchVariantBuild = libs.buildType.variant {
          inherit build_type;
          layers = socketMuxPkg.stackbenchLayers // {
            app = record;
            dpdk = libs.buildType.recordOf custom_dpdk;
          };
        };
      };

      buildInputs = [ socketMuxPkg evalsync.combined pkgs.openssl pkgs.zlib pkgs.jemalloc ];
      propagatedBuildInputs = [ socketMuxPkg ];
      nativeBuildInputs = with pkgs; [ pkg-config perl bash cmake ninja ];

      cmakeFlags = [
        "-DCMAKE_BUILD_TYPE=${build_type}"
        "-DCMAKE_EXPORT_COMPILE_COMMANDS=ON"
        "-DPROFILING=${if profiling then "ON" else "OFF"}"
        "-DSANITIZER=${sanitizer}"
        "-DWITH_DTRACE=OFF"
        "-DWITH_MRUBY=OFF"
        "-DWITH_FUSION=OFF"
        "-DWITH_KTLS=OFF"
      ] ++ pkgs.lib.optional picotlsLines "-DCMAKE_PROJECT_INCLUDE=${picotlsFlags}"
        ++ pkgs.lib.optional (picotlsLines && backend == "ix") "-DCMAKE_EXE_LINKER_FLAGS=-Wl,--strip-debug";

      postBuild = pkgs.lib.optionalString (!profiling) ''
        ${libs.buildType.check { inherit record; exclude = pkgs.lib.optional picotlsLines picotlsSource; }}
      '' + pkgs.lib.optionalString picotlsLines ''
        ${libs.buildType.check {
          record = record // { debug = true; };
          exclude = [ "^(?!.*${picotlsSource})" ];
        }}
      '';

      postInstall = pkgs.lib.optionalString local_dev ''
        mkdir -p $out/share/h2o/build
        cp -r . $out/share/h2o/build/
        if [ -d "${socketMuxPkg}/share" ]; then
          cp -r ${socketMuxPkg}/share/* $out/share/
        fi
      '';
    };
in
{
  inherit makeH2O;
  # Upstream H2O on kernel sockets, the reference of the variants.
  stock = import ./stock.nix { inherit pkgs libs build_type; inherit (pkgs) lib; };
  default = makeH2O { };
  linux = makeH2O { backend = "linux"; };
  gvisor = makeH2O { backend = "gvisor"; };
  caladan = makeH2O { backend = "caladan"; };
  seastar = makeH2O { backend = "seastar"; };
  vpp = makeH2O { backend = "vpp"; };
  iip = makeH2O { backend = "iip"; };
  fstack = makeH2O { backend = "fstack"; };
  demikernel = makeH2O { backend = "demikernel"; };
  ix = makeH2O { backend = "ix"; };
  mtcp = makeH2O { backend = "mtcp"; };
  tas = makeH2O { backend = "tas"; };
  ntcp = makeH2O { backend = "ntcp"; };
  lyco = makeH2O { backend = "lyco"; };
}
