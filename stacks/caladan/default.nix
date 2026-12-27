# Copyright (c) 2025-2026 Minhu Wang. SPDX-License-Identifier: MIT
{ pkgs, libs }:
let
  makeCaladan =
    { build_type ? "RelWithDebInfo"
    , compiler ? "gcc"
    , profiling ? false
    , sanitizer ? ""
    , directpath ? false
    , ias ? true
    , pmu ? false
    , spdk ? false
    , hw_timestamp ? false
    , uintr ? false
    , build_tests ? true
    }:
      assert pkgs.lib.assertMsg (!directpath && ias && !spdk && !hw_timestamp)
        "Caladan: native IAS is required; DirectPath, SPDK and hardware timestamps are excluded";
      let
        stdenv = libs.selectStdenv { inherit compiler profiling sanitizer build_type; };
        dpdk = libs.makeDPDK { inherit compiler profiling sanitizer build_type; };
        # Upstream .gitmodules points deps/pcm to opcm/pcm; match its gitlink.
        pcm = stdenv.mkDerivation {
          pname = "caladan-pcm";
          version = "0-unstable-5cb70ff";
          src = pkgs.fetchFromGitHub {
            owner = "opcm";
            repo = "pcm";
            rev = "5cb70ffdb6ef6bb5e614a916812526a8104e377a";
            hash = "sha256-U6V3LX+JlVL9MRFBP3xpYwPQ6Y7pnJ4F/7dpKG3Eyuw=";
          };
          patches = [ ./build/patches/pcm/0001-PCM-for-Caladan.patch ];
          nativeBuildInputs = [ pkgs.cmake pkgs.ninja ];
          cmakeBuildType = build_type;
          cmakeFlags = [ "-DPCM_BUILD_EXECUTABLES=OFF" "-DPCM_NO_ASAN=ON" ];
          buildPhase = ''
            runHook preBuild
            cmake --build . --target PCM_STATIC --parallel "$NIX_BUILD_CORES"
            runHook postBuild
          '';
          installPhase = ''
            runHook preInstall
            install -Dm644 src/libpcm.a "$out/lib/libpcm.a"
            install -Dm644 ../LICENSE "$out/share/licenses/pcm/LICENSE"
            runHook postInstall
          '';
        };
      in
      stdenv.mkDerivation {
        pname = "caladan";
        version = "0-unstable-bdb4dde";
        src = pkgs.lib.cleanSource ./.;
        nativeBuildInputs = with pkgs; [ cmake ninja pkg-config ];
        buildInputs = [ dpdk ] ++ pkgs.lib.optional pmu pcm;
        propagatedBuildInputs = [ pkgs.numactl ];
        cmakeBuildType = build_type;
        cmakeFlags = [
          "-DCONFIG_IAS=ON"
          "-DCONFIG_PMU=${if pmu then "ON" else "OFF"}"
          "-DCONFIG_NO_UINTR=${if uintr then "OFF" else "ON"}"
          "-DCALADAN_BUILD_TESTS=${if build_tests then "ON" else "OFF"}"
        ] ++ pkgs.lib.optional pmu "-DPCM_LIBRARY=${pcm}/lib/libpcm.a";
        # Upstream uses custom stacks, GS state and assembly; match its unhardened build.
        hardeningDisable = [ "all" ];
        # Debug info of the debug-info types stays in the archives.
        dontStrip = profiling || libs.buildType.debug build_type;
        # Tests need a configured host (hugepages, ksched and/or an IOKernel).
        doCheck = false;
        passthru.stackbenchBuild = libs.buildType.follows {
          inherit build_type profiling;
          source = "CMAKE_BUILD_TYPE=${build_type}, CMake's flags of the type (stacks/caladan CMakeLists.txt)";
        };
        meta = {
          description = "Caladan native runtime and IAS IOKernel using shared DPDK";
          homepage = "https://github.com/shenango/caladan";
          license = pkgs.lib.licenses.asl20;
          platforms = [ "x86_64-linux" ];
        };
      };
in
{
  inherit makeCaladan;
  default = makeCaladan { };
}
