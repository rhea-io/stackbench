{ pkgs, libs, evalsync, socket-mux }:

let
  makeH2O =
    { profiling ? false
    , tracepoint ? false
    , sanitizer ? ""
    , build_type ? "RelWithDebInfo"
    , backend ? "linux"
    , compiler ? "gcc"
    , local_dev ? false
    }:
    let
      selectedStdenv = libs.selectStdenv {
        inherit compiler profiling build_type sanitizer;
      };
      socketMuxPkg = socket-mux.makeSocketMux {
        inherit profiling tracepoint sanitizer build_type backend compiler local_dev;
      };
      inlineDebugInfo = backend == "ix" || pkgs.lib.toLower build_type == "debug" || profiling;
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
      src = pkgs.lib.cleanSource ./.;
      dontStrip = inlineDebugInfo;
      separateDebugInfo = !inlineDebugInfo;
      stackbenchBackend = backend;
      socketMuxPkgs = socketMuxPkg;
      NIX_ENFORCE_NO_NATIVE = 0;

      # The stack's runtime libraries and DPDK, which the guest needs beside h2o
      # (daemons, plugins, PMDs), as HAProxy, Knot and Manticore expose them.
      passthru = {
        inherit backend custom_dpdk;
        inherit (socketMuxPkg) backendLibs;
      };

      buildInputs = [ socketMuxPkg evalsync.combined pkgs.openssl pkgs.zlib pkgs.jemalloc ];
      propagatedBuildInputs = [ socketMuxPkg ];
      nativeBuildInputs = with pkgs; [ pkg-config perl bash cmake ninja ];

      cmakeFlags = [
        "-DCMAKE_BUILD_TYPE=${build_type}"
        "-DPROFILING=${if profiling then "ON" else "OFF"}"
        "-DSANITIZER=${sanitizer}"
        "-DWITH_DTRACE=OFF"
        "-DWITH_MRUBY=OFF"
        "-DWITH_FUSION=OFF"
        "-DWITH_KTLS=OFF"
      ];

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
