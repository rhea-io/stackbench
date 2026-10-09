{ pkgs, libs }:
let
  makeSeastar =
    { build_type ? "RelWithDebInfo"
    , compiler ? "gcc"
    , profiling ? false
    , sanitizer ? ""
    }:
      assert pkgs.lib.assertMsg (builtins.elem compiler [ "gcc" "clang" ])
        "Seastar: compiler must be gcc or clang";
      assert pkgs.lib.assertMsg (builtins.elem sanitizer [ "" "address" ])
        "Seastar: supported sanitizer is address (upstream also enables UBSan)";
      let
        stdenv = libs.selectStdenv { inherit compiler profiling sanitizer build_type; };
        dpdk = libs.makeDPDK { inherit compiler profiling sanitizer build_type; };
      in
      stdenv.mkDerivation {
        pname = "seastar";
        version = "0-unstable-282fa2a";
        src = pkgs.fetchFromGitHub {
          owner = "scylladb";
          repo = "seastar";
          rev = "282fa2a0ff0048f690bd767dca210715fedd71f0";
          hash = "sha256-nFJe1hrWoJQy+gSbQKXgMmECQUo7LsFKAfwYTUSpkpY=";
        };
        patches = [
          ./patches/external-shared-dpdk.patch
          ./patches/native-close.patch
          ./patches/epoll-timer-eintr.patch
          ./patches/dpdk-start-before-barrier.patch
          ./patches/partial-rx-checksum.patch
          ./patches/tso-checksum-capabilities.patch
          ./patches/rx-owned-headroom.patch
          ./patches/rss-hash-report.patch
        ];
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
          "-DSeastar_SANITIZE=${if sanitizer == "" then "OFF" else "ON"}"
        ] ++ pkgs.lib.optional profiling
          "-DSeastar_CXX_FLAGS=-fno-omit-frame-pointer;-fno-optimize-sibling-calls";
        # Native DPDK and Seastar's allocator follow upstream benchmark settings.
        NIX_ENFORCE_NO_NATIVE = 0;
        hardeningDisable = [ "all" ];
        dontStrip = profiling || pkgs.lib.toLower build_type == "debug";
        doCheck = false; # Native execution requires configured hugepages and NICs.
        passthru = { inherit dpdk; cxxStandard = 23; };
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
}
