{ pkgs, libs, evalsync, socket-mux }:

let
  makeMasstree =
    { profiling ? false
    , tracepoint ? false
    , sanitizer ? ""
    , build_type ? "RelWithDebInfo"
    , backend ? "linux"
    , compiler ? "gcc"
    }:
    let
      profilingArgs = if profiling then "-DPROFILING=ON" else "";
      tracepointArgs = if tracepoint then "-DTRACEPOINT=ON" else "";
      sanitizerArgs = if sanitizer != "" then "-DSANITIZER=${sanitizer}" else "";

      selectedStdenv = libs.selectStdenv {
        inherit compiler profiling build_type sanitizer;
      };

      jemalloc' = pkgs.jemalloc.overrideAttrs (old: {
        stdenv = selectedStdenv;
        preConfigure = (old.preConfigure or "") + ''
          export CFLAGS="-O2 -g -gdwarf -fno-omit-frame-pointer -fno-optimize-sibling-calls -fno-shrink-wrap"
        '';
        dontStrip = true;
        doCheck = false;
      });

      socketMuxPkg = socket-mux.makeSocketMux {
        inherit tracepoint sanitizer build_type backend compiler profiling;
      };
    in
    selectedStdenv.mkDerivation {
      pname = "masstree-${backend}";
      version = "0.0.1";

      src = pkgs.lib.cleanSource ./.;

      dontStrip = if backend == "ix" || pkgs.lib.strings.toLower build_type == "debug" || profiling then true else false;

      stackbenchBackend = backend;

      socketMuxPkgs = socketMuxPkg;

      NIX_ENFORCE_NO_NATIVE = 0;

      buildInputs = [
        socketMuxPkg
        pkgs.lttng-ust
        jemalloc'
        evalsync.combined
        pkgs.gperftools
        pkgs.liburing
      ];

      propagatedBuildInputs = [ socketMuxPkg ];

      nativeBuildInputs = with pkgs; [
        pkg-config
        bash
        cmake
        ninja
      ];

      configurePhase = ''
        cmake -S . -B build_nix -G Ninja -DCMAKE_BUILD_TYPE=${build_type} ${profilingArgs} ${tracepointArgs} ${sanitizerArgs} -DCMAKE_INSTALL_PREFIX=$out -DNIX_BUILD=ON
      '';

      buildPhase = ''
        cmake --build build_nix -j
      '';

      installPhase = ''
        cmake --install build_nix
      '';
    };
in
{
  inherit makeMasstree;
  default = makeMasstree { };
  ix = makeMasstree { backend = "ix"; };
  mtcp = makeMasstree { backend = "mtcp"; };
  tas = makeMasstree { backend = "tas"; };
  linux = makeMasstree { backend = "linux"; };
  lyco = makeMasstree { backend = "lyco"; };
}
