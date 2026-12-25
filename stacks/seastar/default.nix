{ pkgs, libs }:
let
  makeSeastar =
    { build_type ? "RelWithDebInfo"
    , compiler ? "gcc"
    , profiling ? false
    , sanitizer ? ""
    , privateAllocator ? false
    , latency_trace ? false
      # Record what kept a shard from polling its port, printed at the end (rx_diag.hh).
    , rx_diag ? false
    }:
      assert pkgs.lib.assertMsg
        (!privateAllocator ||
          (sanitizer == "" && builtins.elem build_type [ "Release" "RelWithDebInfo" ]))
        "Seastar: private allocator requires a native release build";
      assert pkgs.lib.assertMsg (builtins.elem compiler [ "gcc" "clang" ])
        "Seastar: compiler must be gcc or clang";
      assert pkgs.lib.assertMsg (builtins.elem sanitizer [ "" "address" ])
        "Seastar: supported sanitizer is address (upstream also enables UBSan)";
      let
        stdenv = libs.selectStdenv { inherit compiler profiling sanitizer build_type; };
        dpdk = libs.makeDPDK { inherit compiler profiling sanitizer build_type latency_trace; };
      in
      stdenv.mkDerivation (finalAttrs: {
        pname = "seastar";
        version = "0-unstable-282fa2a";
        # Vendored scylladb/seastar (upstream.json), local fixes applied.
        src = pkgs.lib.cleanSource ./.;
        nativeBuildInputs = with pkgs; [ cmake ninja pkg-config ragel python3 ];
        buildInputs = [ pkgs.xfsprogs ];
        # The installed CMake config discovers these even for shared consumers.
        propagatedBuildInputs = with pkgs; [
          dpdk
          boost
          c-ares
          fmt
          lz4
          gnutls
          openssl
          liburing
          hwloc
          lksctp-tools
          yaml-cpp
          protobuf
        ];
        cmakeBuildType = build_type;
        cmakeFlags = [
          "-DCMAKE_CXX_STANDARD=23"
          "-DBUILD_SHARED_LIBS=ON"
          "-DSeastar_DPDK=ON"
          "-DSeastar_DPDK_SHARED=ON"
          "-DSeastar_APPS=OFF"
          "-DSeastar_DEMOS=OFF"
          "-DSeastar_DOCS=OFF"
          "-DSeastar_LTTNG=OFF"
          "-DSeastar_TESTING=OFF"
          "-DSeastar_INSTALL=ON"
          "-DSeastar_PRIVATE_ALLOCATOR=${if privateAllocator then "ON" else "OFF"}"
          "-DSeastar_SANITIZE=${if sanitizer == "" then "OFF" else "ON"}"
        ] ++ pkgs.lib.optional rx_diag "-DSeastar_RX_DIAG=ON"
        ++ pkgs.lib.optional profiling
          "-DSeastar_CXX_FLAGS=-fno-omit-frame-pointer;-fno-optimize-sibling-calls";
        # Native DPDK and Seastar's allocator follow upstream benchmark settings.
        NIX_ENFORCE_NO_NATIVE = 0;
        hardeningDisable = [ "all" ];
        # Debug info of the debug-info types stays in the library.
        dontStrip = profiling || libs.buildType.debug build_type;
        doCheck = false; # Native execution requires configured hugepages and NICs.
        passthru = {
          inherit dpdk;
          cxxStandard = 23;
          nativeAllocatorSymbols = ./native-allocator-symbols.map;
          stackbenchBuild = libs.buildType.follows {
            inherit build_type profiling;
            source = "CMAKE_BUILD_TYPE=${build_type}, CMake's flags of the type (Seastar's own flags are for its Dev, Sanitize and Fuzz types)";
          };
          # Run its bin/run-dpdk-mtu-tests, bin/run-dpdk-rx-memory-tests,
          # bin/run-dpdk-tcp-buffers-tests and bin/run-dpdk-tcp-loss-tests on a
          # host: EAL needs /sys.
          tests.dpdk-mtu = makeMtuTest { inherit stdenv; seastar = finalAttrs.finalPackage; };
          # The in-process port (fake_port.c) and mlx5 device stubs (fake_mlx5.c),
          # for tests of layers above the stack.
          fakePort = ./tests/dpdk-mtu;
        };
        meta = {
          description = "Seastar native reactor and TCP/IP stack using shared DPDK";
          homepage = "https://seastar.io";
          license = pkgs.lib.licenses.asl20;
          platforms = [ "x86_64-linux" ];
        };
      });

  # --mtu, the receive buffers' memory, the TCP connection's 32 MiB buffers and
  # its recovery from loss end to end: the native stack on an in-process DPDK port, no NIC and no
  # hugepages (tests/dpdk-mtu).
  makeMtuTest = { stdenv, seastar }:
    stdenv.mkDerivation {
      pname = "seastar-dpdk-mtu-test";
      inherit (seastar) version;
      src = ./tests/dpdk-mtu;
      nativeBuildInputs = with pkgs; [ cmake ninja pkg-config ];
      buildInputs = [ seastar ];
      cmakeFlags = [ "-DDPDK_SOURCE=${seastar.dpdk.src}" ];
      # Seastar's compile flags carry -march=native.
      NIX_ENFORCE_NO_NATIVE = 0;
      hardeningDisable = [ "all" ];
      postInstall = ''
        install -m 755 ../run.sh $out/bin/run-dpdk-mtu-tests
        install -m 755 ../run-rx-memory.sh $out/bin/run-dpdk-rx-memory-tests
        install -m 755 ../run-tcp-buffers.sh $out/bin/run-dpdk-tcp-buffers-tests
        install -m 755 ../run-tcp-loss.sh $out/bin/run-dpdk-tcp-loss-tests
      '';
    };
in
{
  inherit makeSeastar;
  default = makeSeastar { };
}
