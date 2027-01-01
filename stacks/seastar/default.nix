{ pkgs, libs }:
let
  makeSeastar =
    { build_type ? "RelWithDebInfo"
    , compiler ? "gcc"
    , profiling ? false
    , sanitizer ? ""
    , privateAllocator ? false
    , fixed ? false
      # Stamp each receive burst (frameworks/record). The program that links the library defines the cursor.
    , poll_record ? false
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
        dpdk = libs.makeDPDK { version = "26.03"; inherit compiler profiling sanitizer build_type; };
        cxxFlags = pkgs.lib.optionals profiling [ "-fno-omit-frame-pointer" "-fno-optimize-sibling-calls" ]
          ++ pkgs.lib.optionals poll_record [ "-DSB_RECORD" "-I${../../frameworks/record}" ];
      in
      stdenv.mkDerivation (finalAttrs: {
        pname = "seastar${pkgs.lib.optionalString fixed "-fixed"}";
        version = "0-unstable-7cbf032d";
        # Vendored scylladb/seastar (upstream.json).
        src = libs.sourceOf ./.;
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
        ] ++ pkgs.lib.optional (cxxFlags != [ ])
          "-DSeastar_CXX_FLAGS=${pkgs.lib.concatStringsSep ";" cxxFlags}";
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
          # Our two tests of the repairs, compiled as this library and linked to it: simulated, without hugepages, a
          # network card or /sys. On the original each must fail with its own message.
          # nix build .#stacks.seastar.{default,fixed}.tests.simulated
          tests.simulated = stdenv.mkDerivation {
            pname = "${finalAttrs.pname}-simulated-tests";
            inherit (finalAttrs) version;
            src = pkgs.lib.fileset.toSource {
              root = ./tests/unit;
              fileset = pkgs.lib.fileset.unions [ ./tests/unit/stackbench_mlx5_test.cc ./tests/unit/stackbench_tcp_test.cc ];
            };
            nativeBuildInputs = [ pkgs.pkg-config ];
            buildInputs = [ finalAttrs.finalPackage ];
            # Seastar's seastar.pc puts the prefix before Nix's libdir, which has it already.
            PKG_CONFIG_SEASTAR_LIBDIR = "${finalAttrs.finalPackage}/lib";
            NIX_ENFORCE_NO_NATIVE = 0;
            hardeningDisable = [ "all" ];
            # The tests instantiate Seastar templates too. Use its private allocator as the adapters do.
            buildPhase = if privateAllocator then ''
              for t in mlx5 tcp; do
                $CXX -std=c++23 ${libs.buildType.cflags build_type} -DNDEBUG -w -c -o $t.o stackbench_''${t}_test.cc $(pkg-config --cflags seastar libdpdk)
                ${pkgs.binutils}/bin/objcopy --redefine-syms=${finalAttrs.finalPackage.nativeAllocatorSymbols} $t.o
                $CXX ${libs.buildType.cflags build_type} -rdynamic -o $t $t.o $(pkg-config --libs seastar libdpdk) -ldl
              done
            '' else ''
              for t in mlx5 tcp; do
                $CXX -std=c++23 ${libs.buildType.cflags build_type} -DNDEBUG -w -rdynamic -o $t stackbench_''${t}_test.cc $(pkg-config --cflags --libs seastar libdpdk) -ldl
              done
            '';
            doCheck = true;
            checkPhase = ''
              mkdir hugepages
              mlx5="./mlx5 --reactor-backend linux-aio --network-stack native --dpdk-pmd --smp 1 --memory 512M
                --hugepages $PWD/hugepages --lro off --mtu 1500"
            '' + (if fixed then ''
              $mlx5 2>&1 | tee mlx5.log
              ./tcp 2>&1 | tee tcp.log
            '' else ''
              for t in "$mlx5" ./tcp; do
                log=$(echo $t | cut -d" " -f1).log
                if $t > $log 2>&1; then echo "$t passes on the original" >&2; exit 1; fi
                grep 'FAIL: ' $log
              done
            '');
            installPhase = "install -Dm644 *.log -t $out";
          };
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
      });
in
{
  inherit makeSeastar;
  default = makeSeastar { };
  fixed = makeSeastar { fixed = true; };
}
