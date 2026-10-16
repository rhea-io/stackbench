{ pkgs, libs, evalsync, socket-mux }:

let
  makeMasstree =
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
      inlineDebugInfo = backend == "ix" || pkgs.lib.strings.toLower build_type == "debug" || profiling;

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
        inherit tracepoint sanitizer build_type backend compiler profiling local_dev;
      };
    in
    selectedStdenv.mkDerivation {
      pname = "masstree-${backend}";
      version = "0.0.1";

      src = pkgs.lib.cleanSource ./.;

      dontStrip = inlineDebugInfo;
      separateDebugInfo = !inlineDebugInfo;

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
        cmake -S . -B build -G Ninja -DCMAKE_BUILD_TYPE=${build_type} ${profilingArgs} ${tracepointArgs} ${sanitizerArgs} -DCMAKE_INSTALL_PREFIX=$out
      '';

      buildPhase = ''
        cmake --build build -j$NIX_BUILD_CORES
      '';

      installPhase = ''
        cmake --install build
      '' + pkgs.lib.optionalString local_dev ''
        mkdir -p $out/share/masstree
        cp -r build $out/share/masstree/build
        # Copy socket-mux build artifacts if available
        if [ -d "${socketMuxPkg}/share" ]; then
          cp -r ${socketMuxPkg}/share/* $out/share/
        fi
      '';
    };
in
{
  inherit makeMasstree;
  default = makeMasstree { };
  ix = makeMasstree { backend = "ix"; };
  caladan = makeMasstree { backend = "caladan"; };
  seastar = makeMasstree { backend = "seastar"; };
  vpp = makeMasstree { backend = "vpp"; };
  iip = makeMasstree { backend = "iip"; };
  fstack = makeMasstree { backend = "fstack"; };
  demikernel = makeMasstree { backend = "demikernel"; };
  mtcp = makeMasstree { backend = "mtcp"; };
  tas = makeMasstree { backend = "tas"; };
  linux = makeMasstree { backend = "linux"; };
  gvisor = makeMasstree { backend = "gvisor"; };
  lyco = makeMasstree { backend = "lyco"; };
  epoll_uring = makeMasstree { backend = "epoll_uring"; };
}
