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
    , latency_trace ? false
    }:
      assert pkgs.lib.assertMsg (!directpath && ias && !spdk && !hw_timestamp)
        "Caladan: native IAS is required; DirectPath, SPDK and hardware timestamps are excluded";
      let
        stdenv = libs.selectStdenv { inherit compiler profiling sanitizer build_type; };
        dpdk = libs.makeDPDK { inherit compiler profiling sanitizer build_type latency_trace; };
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
        # SIMULATED close-after-FIN regression test: this tree's
        # runtime/net/tcp.c, tcp_in.c, tcp_out.c and tcp_debug.c (with
        # base/list.c and net/netdump.c) against the runtime test doubles of
        # tests/sim/runtime.c and a scripted peer, with AddressSanitizer and
        # UndefinedBehaviorSanitizer. The runtime itself cannot start in a
        # build sandbox: no IOKernel, ksched, DPDK, hugepages or NIC is used.
        closeAfterFinTest = stdenv.mkDerivation {
          pname = "caladan-close-after-fin-test";
          version = "0-unstable-bdb4dde";
          src = pkgs.lib.fileset.toSource {
            root = ./.;
            fileset = pkgs.lib.fileset.unions [
              ./inc
              ./runtime/defs.h
              ./runtime/net
              ./base/list.c
              ./net/netdump.c
              ./tests/sim
            ];
          };
          hardeningDisable = [ "all" ];
          dontConfigure = true;
          # DEBUG turns on Caladan's own assertions. UBSan leaves out two
          # checks: alignment (TCP options sit at 2 mod 4 behind the 54 header
          # bytes, as on the real egress path) and shift-base (preempt.h's
          # BUILD_ASSERT needs (1 << 31) to stay a constant expression).
          buildPhase = ''
            runHook preBuild
            common="-std=gnu11 -O1 -g -Wall -D_GNU_SOURCE -DDEBUG -m64 -mxsavec -mxsave -mfsgsbase -mssse3
              -fsanitize=address,undefined -fno-sanitize=alignment,shift-base -fno-sanitize-recover=undefined
              -fno-omit-frame-pointer -Iinc -Iruntime/net"
            objs=
            for f in runtime/net/tcp_in.c runtime/net/tcp_out.c runtime/net/tcp_debug.c base/list.c \
                     net/netdump.c tests/sim/runtime.c tests/sim/close_after_fin.c; do
              $CC $common -c $f -o "''${f//\//_}.o"
              objs="$objs ''${f//\//_}.o"
            done
            $CC -fsanitize=address,undefined -o close_after_fin $objs
            runHook postBuild
          '';
          doCheck = true;
          # LeakSanitizer is off because it needs ptrace, which build sandboxes
          # may refuse; the test checks its own mbuf and allocation counters.
          checkPhase = ''
            runHook preCheck
            ASAN_OPTIONS=detect_leaks=0:abort_on_error=1 UBSAN_OPTIONS=print_stacktrace=1 \
              ./close_after_fin > close_after_fin.log 2>&1 || { cat close_after_fin.log; exit 1; }
            cat close_after_fin.log
            grep -q '^SIMULATED: all Caladan close-after-FIN cases passed$' close_after_fin.log
            runHook postCheck
          '';
          installPhase = ''
            install -Dm755 close_after_fin "$out/bin/caladan_close_after_fin_simulated"
            install -Dm644 close_after_fin.log "$out/share/caladan_close_after_fin_simulated.log"
          '';
        };
      in
      stdenv.mkDerivation {
        pname = "caladan";
        version = "0-unstable-bdb4dde";
        # Stackbench's simulated tests (./tests/sim) are not part of the build.
        src = pkgs.lib.cleanSourceWith {
          src = pkgs.lib.cleanSource ./.;
          filter = path: _type: path != toString ./tests/sim;
        };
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
        # Kept out of doCheck so every Caladan configuration builds as before:
        # nix build .#stacks.caladan.default.tests.close-after-fin
        passthru.dpdk = dpdk;
        passthru.tests.close-after-fin = closeAfterFinTest;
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
