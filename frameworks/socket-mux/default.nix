# build_type: the type of every build of this set without one of its own (libs.buildType).
{ pkgs, libs, ix, mtcp, tas, caladan, seastar, stack-executor, vpp ? null, iip ? null, fstack ? null, demikernel ? null, gvisor ? null, ntcp ? null, rdma ? null, build_type ? "Release" }:

let
  defaultBuildType = build_type;

  # Each backend's own adapter sources; the other src files are common.
  adapters = {
    caladan = [ ./src/caladan.c ./src/caladan_events.h ./src/caladan_status.h ];
    demikernel = [ ./src/demikernel.c ];
    epoll_uring = [ ./src/epoll_uring.c ];
    fstack = [ ./src/fstack.c ];
    gvisor = [ ./src/gvisor.c ];
    iip = [ ./src/iip.c ];
    ix = [ ./src/ix.c ./src/backend_context.c ];
    linux = [ ./src/linux.c ];
    lyco = [ ./src/lyco.c ];
    mtcp = [ ./src/mtcp.c ./src/backend_context.c ];
    ntcp = [ ./src/ntcp.c ];
    rdma = [ ./src/rdma.c ];
    seastar = [ ./src/seastar.cc ];
    tas = [ ./src/tas.c ];
    vpp = [ ./src/vpp.c ];
  };
  # A backend's build reads the common files and its own adapter only: an edit
  # to another backend's adapter, to the tests or to the README moves none of
  # its consumers.
  backendSource = backend:
    let fs = pkgs.lib.fileset; in
    fs.toSource {
      root = ./.;
      fileset = fs.unions ([
        ./CMakeLists.txt
        ./cmake
        (fs.difference ./src (fs.unions (pkgs.lib.concatLists (pkgs.lib.attrValues adapters))))
      ] ++ adapters.${backend});
    };

  makeSocketMuxLib =
    { profiling ? false
    , tracepoint ? false
    , latency_trace ? false
    , sanitizer ? ""
    , build_type ? defaultBuildType
    , backend ? "linux"
    , compiler ? "gcc"
    , local_dev ? false
    , seastarPrivateAllocator ? false
      # ntcp's loopback link ("io": "loopback-pair"), which tests.loopback runs on.
    , ntcp_rx_poll_window ? false
    , ntcp_loopback ? true
      # ntcp's latency recorder (stacks/ntcp makeNtcp's latency_record).
    , ntcp_latency_record ? false
      # -fPIC archives (this one and the executor's), for consumers that link
      # a PIE with another compiler than this one.
    , pic ? false
      # IX's TCP_FIN_WAIT_TIMEOUT in milliseconds (stacks/ix makeIX's
      # tcp_fin_wait_timeout_ms); null: IX's own.
    , ix_tcp_fin_wait_timeout_ms ? null
    }:
      assert pkgs.lib.assertMsg (!seastarPrivateAllocator || backend == "seastar")
        "Private Seastar allocator is only available for the Seastar backend";
      assert pkgs.lib.assertMsg (ix_tcp_fin_wait_timeout_ms == null || backend == "ix")
        "ix_tcp_fin_wait_timeout_ms requires the ix backend";
      assert pkgs.lib.assertMsg (ntcp_loopback || backend == "ntcp")
        "ntcp_loopback is only for the ntcp backend";
      assert pkgs.lib.assertMsg (!ntcp_rx_poll_window || backend == "ntcp")
        "ntcp_rx_poll_window requires the ntcp backend";
      assert pkgs.lib.assertMsg (!ntcp_latency_record || backend == "ntcp")
        "ntcp_latency_record requires the ntcp backend";
      assert pkgs.lib.assertMsg (!latency_trace || backend != "rdma")
        "the rdma backend has no latency trace";
      let
        executor = stack-executor.makeStackExecutor ({
          inherit backend profiling build_type local_dev sanitizer compiler seastarPrivateAllocator;
        } // pkgs.lib.optionalAttrs latency_trace { inherit latency_trace; }
        // pkgs.lib.optionalAttrs pic { inherit pic; });

        custom_dpdk =
          if backend == "rdma" then null
          else if pkgs.lib.isDerivation backendLibs && backendLibs ? dpdk then backendLibs.dpdk
          else
            libs.makeDPDK ({
              inherit profiling build_type compiler sanitizer;
            } // pkgs.lib.optionalAttrs (latency_trace && backend != "linux" && backend != "lyco" && backend != "epoll_uring" && backend != "gvisor") {
              inherit latency_trace;
            });

        profilingArgs = if profiling then "-DPROFILING=ON" else "";
        tracepointArgs = if tracepoint then "-DTRACEPOINT=ON" else "";
        latencyTraceArgs = if latency_trace then "-DMUX_LATENCY_TRACE=ON" else "";
        # These occupy three CPUs: their polling threads count their useful time (deps/useful-cpu).
        usefulCpuArgs = pkgs.lib.optionalString (builtins.elem backend [ "tas" "caladan" "vpp" ])
          " -DCMAKE_C_FLAGS='-DSTACKBENCH_USEFUL_CPU -I${../../deps/useful-cpu}'";
        picArgs = pkgs.lib.optionalString pic " -DCMAKE_POSITION_INDEPENDENT_CODE=ON";
        sanitizerArgs = if sanitizer != "" then "-DSANITIZER=${sanitizer}" else "";

        selectedStdenv = libs.selectStdenv {
          inherit compiler profiling build_type sanitizer;
        };

        backendLibs =
          if backend == "ntcp" then
            assert ntcp != null;
            ntcp.makeNtcp ({ inherit profiling sanitizer build_type compiler; }
              // pkgs.lib.optionalAttrs latency_trace { inherit latency_trace; }
              // pkgs.lib.optionalAttrs ntcp_rx_poll_window { rx_poll_window = true; }
              // pkgs.lib.optionalAttrs ntcp_latency_record { latency_record = true; }
              // pkgs.lib.optionalAttrs (!ntcp_loopback) { loopback = false; })
          else if backend == "rdma" then
            assert rdma != null;
            rdma.makeRdma { inherit profiling sanitizer build_type compiler; }
          else if backend == "gvisor" then
            assert gvisor != null;
            gvisor.makeGvisor { inherit profiling sanitizer build_type compiler; }
          else if backend == "demikernel" then
            assert demikernel != null;
            demikernel.makeDemikernel ({ inherit profiling sanitizer build_type compiler; }
              // pkgs.lib.optionalAttrs latency_trace { inherit latency_trace; })
          else if backend == "fstack" then
            assert fstack != null;
            fstack.makeFStack ({ inherit profiling sanitizer build_type compiler; }
              // pkgs.lib.optionalAttrs latency_trace { inherit latency_trace; })
          else if backend == "iip" then
            assert iip != null;
            iip.makeIIP ({ inherit profiling sanitizer build_type compiler; }
              // pkgs.lib.optionalAttrs latency_trace { inherit latency_trace; })
          else if backend == "vpp" then
            assert vpp != null;
            vpp.makeVPP ({ inherit profiling sanitizer build_type compiler; }
              // pkgs.lib.optionalAttrs latency_trace { inherit latency_trace; })
          else if backend == "seastar" then
            seastar.makeSeastar
              ({
                inherit profiling sanitizer build_type compiler;
                privateAllocator = seastarPrivateAllocator;
              } // pkgs.lib.optionalAttrs latency_trace { inherit latency_trace; })
          else if backend == "caladan" then
            caladan.makeCaladan
              ({ inherit profiling sanitizer build_type compiler; }
                // pkgs.lib.optionalAttrs latency_trace { inherit latency_trace; })
          else if backend == "ix" then
            ix.makeIX
              ({ inherit profiling tracepoint sanitizer build_type compiler; }
                // pkgs.lib.optionalAttrs latency_trace { inherit latency_trace; }
                // pkgs.lib.optionalAttrs (ix_tcp_fin_wait_timeout_ms != null) {
                tcp_fin_wait_timeout_ms = ix_tcp_fin_wait_timeout_ms;
              })
          else if backend == "mtcp" then
            mtcp.makeMTCP
              ({ inherit profiling tracepoint sanitizer build_type compiler; }
                // pkgs.lib.optionalAttrs latency_trace { inherit latency_trace; })
          else if backend == "tas" then
            tas.makeTAS
              ({ inherit profiling tracepoint sanitizer build_type compiler; }
                // pkgs.lib.optionalAttrs latency_trace { inherit latency_trace; })
          else
            "";

        record = libs.buildType.follows {
          checked = !profiling;
          inherit build_type profiling;
          source = "CMAKE_BUILD_TYPE=${build_type}, CMake's flags of the type (frameworks/socket-mux)";
        };
        # The stack layers the package links: ntcp's or rdma's shim, or the stack's own library.
        isShim = builtins.elem backend [ "ntcp" "rdma" ];
        stackLayers = {
          stack_executor = libs.buildType.recordOf executor;
          shim = if isShim then libs.buildType.recordOf backendLibs else null;
          stack = if backendLibs == "" || isShim then null else libs.buildType.recordOf backendLibs;
        };
      in
      selectedStdenv.mkDerivation rec {
        pname = "socket-mux-${backend}${pkgs.lib.optionalString pic "-pic"}";
        version = "0.0.1";

        src = backendSource backend;

        dontStrip = backend == "ix" || record.debug;
        # Keep DWARF in the static archive; the binaries that link it split it into their own debug output.
        stripDebugList = [ "bin" ];

        NIX_ENFORCE_NO_NATIVE = 0;

        inherit backendLibs;

        stackbench_backend = backend;
        passthru = {
          inherit (executor) requiresWorkerExecution;
          stackbenchBuild = record;
          stackbenchLayers = stackLayers // { socket_mux = record; };
        };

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
          cmake -S . -B build -G Ninja -DCMAKE_BUILD_TYPE=${build_type} ${profilingArgs} ${tracepointArgs} ${latencyTraceArgs} ${sanitizerArgs} -DCMAKE_INSTALL_PREFIX=$out -DBACKEND=${backend} -DStackExecutor_DIR=${executor}/lib/cmake/StackExecutor${usefulCpuArgs}${picArgs}
        '';

        buildPhase = ''
          cmake --build build -j$NIX_BUILD_CORES
        '' + pkgs.lib.optionalString (!profiling) ''
          ${libs.buildType.check { inherit record; files = [ "build/compile_commands.json" ]; }}
        '';

        postInstall = pkgs.lib.optionalString seastarPrivateAllocator ''
          for archive in "$out"/lib*/libsocket_mux.a; do
            test -f "$archive" || continue
            ${pkgs.binutils}/bin/objcopy --redefine-syms=${backendLibs.nativeAllocatorSymbols} "$archive"
          done
        '' + pkgs.lib.optionalString pic ''
          # A PIE cannot hold 32-bit absolute relocations.
          for archive in "$out"/lib*/libsocket_mux.a; do
            ${pkgs.binutils}/bin/readelf -rW "$archive" > relocations.txt
            if grep -m 5 -E 'R_X86_64_32S? ' relocations.txt; then
              echo "$archive is not PIC" >&2
              exit 1
            fi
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
    , latency_trace ? false
    , sanitizer ? ""
    , build_type ? defaultBuildType
    , backend ? "linux"
    , compiler ? "gcc"
    , local_dev ? false
    , seastarPrivateAllocator ? false
    , ntcp_rx_poll_window ? false
    , ntcp_loopback ? true
    , ntcp_latency_record ? false
    , pic ? false
    , ix_tcp_fin_wait_timeout_ms ? null
    }:
    let
      socketMuxLib = makeSocketMuxLib {
        inherit profiling tracepoint latency_trace sanitizer build_type backend compiler local_dev seastarPrivateAllocator ntcp_loopback ntcp_rx_poll_window ntcp_latency_record pic ix_tcp_fin_wait_timeout_ms;
      };
    in
    let
      joined = pkgs.symlinkJoin {
        name = "socket-mux-${backend}${pkgs.lib.optionalString pic "-pic"}";
        paths = [
          socketMuxLib
          socketMuxLib.backendLibs
        ];
        inherit (socketMuxLib) backendLibs custom_dpdk requiresWorkerExecution;
        passthru = {
          inherit (socketMuxLib) stackbenchBuild stackbenchLayers;
        } // pkgs.lib.optionalAttrs (backend == "seastar") {
          # nix build .#frameworks.socket-mux.seastar.tests.pdu-wire
          tests.pdu-wire = seastarPduWire {
            mux = joined;
            stdenv = libs.selectStdenv { inherit compiler profiling build_type sanitizer; };
            inherit build_type;
          };
        } // pkgs.lib.optionalAttrs (backend == "gvisor") {
          # nix build .#frameworks.socket-mux.gvisor.tests.poll-veth
          tests.poll-veth = gvisorPollVeth {
            mux = joined;
            stdenv = libs.selectStdenv { inherit compiler profiling build_type sanitizer; };
            inherit build_type;
          };
        } // pkgs.lib.optionalAttrs (backend == "ntcp" && ntcp_loopback) {
          # nix build .#frameworks.socket-mux.ntcp.tests.loopback
          tests.loopback = ntcpLoopback {
            mux = joined;
            stdenv = libs.selectStdenv { inherit compiler profiling build_type sanitizer; };
            inherit build_type;
          };
        } // pkgs.lib.optionalAttrs (backend == "rdma") {
          # nix build .#frameworks.socket-mux.rdma.tests.vm
          tests.vm = rdmaVm {
            mux = joined;
            stdenv = libs.selectStdenv { inherit compiler profiling build_type sanitizer; };
            inherit build_type;
          };
        } // pkgs.lib.optionalAttrs (backend == "tas") {
          # nix build .#frameworks.socket-mux.tas.tests.main-lcore
          tests.main-lcore = tasMainLcore {
            mux = joined;
            stdenv = libs.selectStdenv { inherit compiler profiling build_type sanitizer; };
            inherit build_type;
          };
        };
      };
    in
    joined;

  # One NVMe/TCP PDU through the seastar adapter onto stacks/seastar's
  # in-process port (no NIC, no hugepages). Run its
  # bin/run-seastar-pdu-wire-tests on a host: EAL needs /sys.
  seastarPduWire = { mux, stdenv, build_type }:
    stdenv.mkDerivation {
      pname = "socket-mux-seastar-pdu-wire";
      version = "0.0.1";
      src = libs.sourceOf ./.;
      nativeBuildInputs = [ pkgs.cmake pkgs.ninja pkgs.pkg-config ];
      buildInputs = [ mux ];
      NIX_ENFORCE_NO_NATIVE = 0;
      hardeningDisable = [ "all" ];
      cmakeDir = "../tests";
      cmakeBuildType = build_type;
      cmakeFlags = [
        "-DFAKE_PORT_DIR=${mux.backendLibs.fakePort}"
        "-DDPDK_SOURCE=${mux.backendLibs.dpdk.src}"
      ];
      postInstall = ''
        install -m 755 ../tests/seastar-pdu-wire.sh $out/bin/run-seastar-pdu-wire-tests
      '';
    };

  # An owner that polls the gvisor adapter with timeout 0, and what a connection's
  # buffers hold, against the kernel's TCP over a veth pair (no NIC, no root). Run its
  # bin/run-gvisor-poll-veth-tests OWNER_CPU PEER_CPU on a host.
  gvisorPollVeth = { mux, stdenv, build_type }:
    stdenv.mkDerivation {
      pname = "socket-mux-gvisor-poll-veth";
      version = "0.0.1";
      src = libs.sourceOf ./.;
      nativeBuildInputs = [ pkgs.cmake pkgs.makeWrapper pkgs.ninja pkgs.pkg-config ];
      buildInputs = [ mux ];
      NIX_ENFORCE_NO_NATIVE = 0;
      cmakeDir = "../tests";
      cmakeBuildType = build_type;
      postInstall = ''
        install -m 755 ../tests/gvisor-poll-veth.sh $out/bin/run-gvisor-poll-veth-tests
        wrapProgram $out/bin/run-gvisor-poll-veth-tests --prefix PATH : ${pkgs.lib.makeBinPath [ pkgs.bash pkgs.coreutils pkgs.ethtool pkgs.iproute2 pkgs.util-linux ]}
      '';
    };

  # The mux_* API end to end between two ntcp owners of one process, joined
  # by the shim's in-process datagram link ("io": "loopback-pair"): no DPDK
  # initialization, no hardware.
  ntcpLoopback = { mux, stdenv, build_type }:
    stdenv.mkDerivation {
      pname = "socket-mux-ntcp-loopback";
      version = "0.0.1";
      src = libs.sourceOf ./.;
      nativeBuildInputs = [ pkgs.cmake pkgs.ninja pkgs.pkg-config ];
      buildInputs = [ mux ];
      NIX_ENFORCE_NO_NATIVE = 0;
      cmakeDir = "../tests";
      cmakeBuildType = build_type;
      doCheck = true;
      checkPhase = ''
        runHook preCheck
        ctest --output-on-failure --no-tests=error --verbose --output-log ctest.log
        # One DPDK, the shim's static 26.03, its drivers whole-archived.
        if readelf -d ntcp_loopback | grep -E 'NEEDED.*librte_'; then
          echo "ntcp_loopback needs a DPDK shared object" >&2
          exit 1
        fi
        nm ntcp_loopback > ntcp_loopback.symbols
        grep -q ' T mlx5_' ntcp_loopback.symbols || { echo "ntcp_loopback has no mlx5 PMD" >&2; exit 1; }
        # (the program asserts rte_version() itself: DPDK 26.03 builds it at run time)
        runHook postCheck
      '';
      installPhase = ''
        runHook preInstall
        install -Dm644 ctest.log "$out/share/socket-mux/ntcp-loopback/ctest.log"
        runHook postInstall
      '';
    };

  # The mux_* API as a server on software RDMA in a VM (stacks/rdma tests/vm), against xylem-rdma's
  # client side: no RDMA device, no root.
  rdmaVm = { mux, stdenv, build_type }:
    stdenv.mkDerivation {
      pname = "socket-mux-rdma-vm";
      version = "0.0.1";
      src = libs.sourceOf ./.;
      nativeBuildInputs = [ pkgs.cmake pkgs.ninja pkgs.pkg-config ];
      buildInputs = [ mux ];
      NIX_ENFORCE_NO_NATIVE = 0;
      cmakeDir = "../tests";
      cmakeBuildType = build_type;
      doCheck = true;
      checkPhase = ''
        runHook preCheck
        mkdir vm
        cp rdma_server ../tests/rdma-vm.sh ${mux.backendLibs.peer}/bin/peer vm/
        ${mux.backendLibs.vm}/bin/rdma-vm vm rdma-vm.sh || { tail -n 50 vm/*.log; exit 1; }
        runHook postCheck
      '';
      installPhase = ''
        runHook preInstall
        install -Dm644 -t "$out/share/socket-mux/rdma-vm" vm/*.log
        runHook postInstall
      '';
    };

  # SIMULATED: the caller's affinity after TAS init, on SPDK's direct mux_init
  # and on the executor's path, against EAL doubles (no TAS, no DPDK, no NIC).
  # bin/tas_main_lcore_simulated reruns a case on a host's CPUs.
  tasMainLcore = { mux, stdenv, build_type }:
    stdenv.mkDerivation {
      pname = "socket-mux-tas-main-lcore";
      version = "0.0.1";
      src = libs.sourceOf ./.;
      nativeBuildInputs = [ pkgs.cmake pkgs.ninja pkgs.pkg-config ];
      buildInputs = [ mux ];
      NIX_ENFORCE_NO_NATIVE = 0;
      cmakeDir = "../tests";
      cmakeBuildType = build_type;
      doCheck = true;
      checkPhase = ''
        runHook preCheck
        ctest --output-on-failure --no-tests=error --verbose --output-log ctest.log
        runHook postCheck
      '';
      postInstall = ''
        install -Dm644 ctest.log "$out/share/socket-mux/tas-main-lcore/ctest.log"
      '';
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
  ntcp = makeSocketMux { backend = "ntcp"; };
  rdma = makeSocketMux { backend = "rdma"; };
  fstack = makeSocketMux { backend = "fstack"; };
  linux = makeSocketMux { backend = "linux"; };
  lyco = makeSocketMux { backend = "lyco"; };
  seastar = makeSocketMux { backend = "seastar"; };
  caladan = makeSocketMux { backend = "caladan"; };
  epoll_uring = makeSocketMux { backend = "epoll_uring"; };
}
