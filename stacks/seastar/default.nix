{ pkgs, libs }:
let
  makeSeastar =
    { build_type ? "RelWithDebInfo"
    , compiler ? "gcc"
    , profiling ? false
    , sanitizer ? ""
    , privateAllocator ? false
    , latency_trace ? false
    , fixed ? false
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
        # latency_trace has no part here: DPDK's trace patch is for 25.07.
        dpdk = libs.makeDPDK { version = "26.03"; inherit compiler profiling sanitizer build_type; };
      in
      stdenv.mkDerivation {
        pname = "seastar${pkgs.lib.optionalString fixed "-fixed"}";
        version = "0-unstable-7cbf032d";
        # Vendored scylladb/seastar (upstream.json).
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
          "-DNETSTACKBENCH_FIXED=${if fixed then "ON" else "OFF"}"
          "-DSeastar_SANITIZE=${if sanitizer == "" then "OFF" else "ON"}"
        ] ++ pkgs.lib.optional profiling
          "-DSeastar_CXX_FLAGS=-fno-omit-frame-pointer;-fno-optimize-sibling-calls";
        # Native DPDK and Seastar's allocator follow upstream benchmark settings.
        NIX_ENFORCE_NO_NATIVE = 0;
        hardeningDisable = [ "all" ];
        # Debug info of the debug-info types stays in the library.
        dontStrip = profiling || libs.buildType.debug build_type;
        doCheck = false; # Native execution requires configured hugepages and NICs.
        passthru = {
          inherit dpdk fixed;
          cxxStandard = 23;
          nativeAllocatorSymbols = ./native-allocator-symbols.map;
          stackbenchBuild = libs.buildType.follows {
            inherit build_type profiling;
            source = "CMAKE_BUILD_TYPE=${build_type}, CMake's flags of the type (Seastar's own flags are for its Dev, Sanitize and Fuzz types)";
          };
        };
        meta = {
          description = "Seastar native reactor and TCP/IP stack using shared DPDK";
          homepage = "https://seastar.io";
          license = pkgs.lib.licenses.asl20;
          platforms = [ "x86_64-linux" ];
        };
      };
in
{
  inherit makeSeastar;
  default = makeSeastar { };
  fixed = makeSeastar { fixed = true; };
}
