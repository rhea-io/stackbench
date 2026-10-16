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
  lyco = makeH2O { backend = "lyco"; };
}
