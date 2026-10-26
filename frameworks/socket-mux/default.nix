{ pkgs, libs, ix, mtcp, tas, caladan, seastar, stack-executor, vpp ? null, iip ? null, fstack ? null, demikernel ? null, gvisor ? null }:

let
  makeSocketMuxLib =
    { profiling ? false
    , tracepoint ? false
    , sanitizer ? ""
    , build_type ? "RelWithDebInfo"
    , backend ? "linux"
    , compiler ? "gcc"
    , local_dev ? false
    , seastarPrivateAllocator ? false
    }:
      assert pkgs.lib.assertMsg (!seastarPrivateAllocator || backend == "seastar")
        "Private Seastar allocator is only available for the Seastar backend";
      let
        executor = stack-executor.makeStackExecutor {
          inherit backend profiling build_type local_dev sanitizer compiler seastarPrivateAllocator;
        };

        custom_dpdk = if backend == "vpp" || backend == "fstack" || backend == "demikernel" then backendLibs.dpdk else
        libs.makeDPDK {
          inherit profiling build_type compiler sanitizer;
        };

        profilingArgs = if profiling then "-DPROFILING=ON" else "";
        tracepointArgs = if tracepoint then "-DTRACEPOINT=ON" else "";
        sanitizerArgs = if sanitizer != "" then "-DSANITIZER=${sanitizer}" else "";

        selectedStdenv = libs.selectStdenv {
          inherit compiler profiling build_type sanitizer;
        };

        backendLibs =
          if backend == "gvisor" then
            assert gvisor != null;
            gvisor.makeGvisor { inherit profiling sanitizer build_type compiler; }
          else if backend == "demikernel" then
            assert demikernel != null;
            demikernel.makeDemikernel { inherit profiling sanitizer build_type compiler; }
          else if backend == "fstack" then
            assert fstack != null;
            fstack.makeFStack { inherit profiling sanitizer build_type compiler; }
          else if backend == "iip" then
            assert iip != null;
            iip.makeIIP { inherit profiling sanitizer build_type compiler; }
          else if backend == "vpp" then
            assert vpp != null;
            vpp.makeVPP { inherit profiling sanitizer build_type compiler; }
          else if backend == "seastar" then
            seastar.makeSeastar
              {
                inherit profiling sanitizer build_type compiler;
                privateAllocator = seastarPrivateAllocator;
              }
          else if backend == "caladan" then
            caladan.makeCaladan { inherit profiling sanitizer build_type compiler; }
          else if backend == "ix" then
            ix.makeIX { inherit profiling tracepoint sanitizer build_type compiler; }
          else if backend == "mtcp" then
            mtcp.makeMTCP { inherit profiling tracepoint sanitizer build_type compiler; }
          else if backend == "tas" then
            tas.makeTAS { inherit profiling tracepoint sanitizer build_type compiler; }
          else
            "";
      in
      selectedStdenv.mkDerivation rec {
        pname = "socket-mux-${backend}";
        version = "0.0.1";

        src = pkgs.lib.cleanSource ./.;

        dontStrip = if backend == "ix" || pkgs.lib.strings.toLower build_type == "debug" then true else false;
        # Keep DWARF in the static archive; the binaries that link it split it into their own debug output.
        stripDebugList = [ "bin" ];

        NIX_ENFORCE_NO_NATIVE = 0;

        inherit backendLibs;

        stackbench_backend = backend;
        passthru.requiresWorkerExecution = executor.requiresWorkerExecution;

        buildInputs = [
          backendLibs
          pkgs.libpcap
        ] ++ pkgs.lib.optional (backend == "epoll_uring") pkgs.liburing;

        inherit custom_dpdk;

        propagatedBuildInputs = [
          executor
          pkgs.lttng-ust
          backendLibs
        ] ++ pkgs.lib.optional (backend == "gvisor" || backend == "vpp" || backend == "linux" || backend == "lyco" || backend == "epoll_uring" || backend == "caladan" || backend == "seastar") [ custom_dpdk ]
        ++ pkgs.lib.optional (backend == "iip") pkgs.numactl
        ++ pkgs.lib.optional profiling [ pkgs.likwid ]
        ++ pkgs.lib.optional (backend == "epoll_uring") pkgs.liburing;

        nativeBuildInputs = [
          pkgs.bash
          pkgs.cmake
          pkgs.ninja
          pkgs.pkg-config
        ];

        configurePhase = ''
          cmake -S . -B build -G Ninja -DCMAKE_BUILD_TYPE=${build_type} ${profilingArgs} ${tracepointArgs} ${sanitizerArgs} -DCMAKE_INSTALL_PREFIX=$out -DBACKEND=${backend} -DStackExecutor_DIR=${executor}/lib/cmake/StackExecutor
        '';

        buildPhase = ''
          cmake --build build -j$NIX_BUILD_CORES
        '';

        postInstall = pkgs.lib.optionalString seastarPrivateAllocator ''
          for archive in "$out"/lib*/libsocket_mux.a; do
            test -f "$archive" || continue
            ${pkgs.binutils}/bin/objcopy --redefine-syms=${backendLibs.nativeAllocatorSymbols} "$archive"
          done
        '';

        installPhase = ''
          runHook preInstall
          cmake --install build
        '' + pkgs.lib.optionalString local_dev ''
          mkdir -p $out/share/socket-mux
          cp -r build $out/share/socket-mux/build
        '' + ''
          runHook postInstall
        '';
      };

  makeSocketMux =
    { profiling ? false
    , tracepoint ? false
    , sanitizer ? ""
    , build_type ? "RelWithDebInfo"
    , backend ? "linux"
    , compiler ? "gcc"
    , local_dev ? false
    , seastarPrivateAllocator ? false
    }:
    let
      socketMuxLib = makeSocketMuxLib {
        inherit profiling tracepoint sanitizer build_type backend compiler local_dev seastarPrivateAllocator;
      };
    in
    pkgs.symlinkJoin {
      name = "socket-mux-${backend}";
      paths = [
        socketMuxLib
        socketMuxLib.backendLibs
      ];
      inherit (socketMuxLib) backendLibs custom_dpdk requiresWorkerExecution;
    };
in
{
  inherit makeSocketMux;
  default = makeSocketMux { };
  gvisor = makeSocketMux { backend = "gvisor"; };
  ix = makeSocketMux { backend = "ix"; };
  mtcp = makeSocketMux { backend = "mtcp"; };
  tas = makeSocketMux { backend = "tas"; };
  vpp = makeSocketMux { backend = "vpp"; };
  iip = makeSocketMux { backend = "iip"; };
  demikernel = makeSocketMux { backend = "demikernel"; };
  fstack = makeSocketMux { backend = "fstack"; };
  linux = makeSocketMux { backend = "linux"; };
  lyco = makeSocketMux { backend = "lyco"; };
  seastar = makeSocketMux { backend = "seastar"; };
  caladan = makeSocketMux { backend = "caladan"; };
  epoll_uring = makeSocketMux { backend = "epoll_uring"; };
}
