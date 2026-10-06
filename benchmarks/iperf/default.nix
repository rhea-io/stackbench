{ pkgs, libs, evalsync, socket-mux }:

let
  zlib' = pkgs.zlib.overrideAttrs (oldAttrs: {
    src = pkgs.fetchFromGitHub {
      owner = "cloudflare";
      repo = "zlib";
      rev = "872e5fb3cf88bb281e19a8327b3ea0889cc34773";
      sha256 = "sha256-PMhgsctJKHKZSSVsA2/AL8/pk0cWw2zEq3vsWe9ij0s=";
    };
    version = "2025.04";
  });

  script = pkgs.writeText "piperf" (builtins.readFile ./piperf.sh);

  makeIperf =
    { profiling ? false
    , tracepoint ? false
    , sanitizer ? ""
    , build_type ? "RelWithDebInfo"
    , backend ? "linux"
    , compiler ? "gcc"
    , local_dev ? false
    }:
    let
      profilingArgs = if profiling then "-DPROFILING=ON" else "";
      tracepointArgs = if tracepoint then "-DTRACEPOINT=ON" else "";
      sanitizerArgs = if sanitizer != "" then "-DSANITIZER=${sanitizer}" else "";

      selectedStdenv = libs.selectStdenv {
        inherit compiler profiling build_type sanitizer;
      };

      socketMuxPkg = socket-mux.makeSocketMux {
        inherit tracepoint sanitizer build_type backend compiler profiling local_dev;
      };
    in
    selectedStdenv.mkDerivation {
      pname = "iperf3-${backend}";
      version = "3.9";

      src = pkgs.lib.cleanSource ./.;

      dontStrip = if backend == "ix" || pkgs.lib.strings.toLower build_type == "debug" || profiling then true else false;

      stackbenchBackend = backend;

      NIX_ENFORCE_NO_NATIVE = 0;

      buildInputs = with pkgs; [
        zlib'
        evalsync.combined
        socketMuxPkg
        liburing
        lttng-ust
        openssl
        protobuf
      ];

      propagatedBuildInputs = [
        zlib'
        evalsync.combined
        socketMuxPkg
        pkgs.util-linux
      ];

      nativeBuildInputs = with pkgs; [
        pkg-config
        bash
        cmake
        ninja
      ];

      configurePhase = ''
        cmake -S . -B build -G Ninja \
          -DCMAKE_BUILD_TYPE=${build_type} \
          ${profilingArgs} \
          ${tracepointArgs} \
          ${sanitizerArgs} \
          -DCMAKE_INSTALL_PREFIX=$out
      '';

      buildPhase = ''
        cmake --build build -j$NIX_BUILD_CORES
      '';

      installPhase = ''
        cmake --install build
        cp ${script} $out/bin/piperf
        chmod +x $out/bin/piperf
      '' + pkgs.lib.optionalString local_dev ''
        mkdir -p $out/share/iperf
        cp -r build $out/share/iperf/build
        if [ -d "${socketMuxPkg}/share" ]; then
          cp -r ${socketMuxPkg}/share/* $out/share/
        fi
      '';
    };
in
{
  inherit makeIperf;
  default = makeIperf { };
  ix = makeIperf { backend = "ix"; };
  mtcp = makeIperf { backend = "mtcp"; };
  tas = makeIperf { backend = "tas"; };
  caladan = makeIperf { backend = "caladan"; };
  linux = makeIperf { backend = "linux"; };
}
