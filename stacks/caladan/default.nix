# Copyright (c) 2025-2026 Minhu Wang. SPDX-License-Identifier: MIT
{ pkgs, libs }:
let
  makeCaladan =
    { build_type ? "RelWithDebInfo"
    , compiler ? "gcc"
    , profiling ? false
    , sanitizer ? ""
    , directpath ? true
    , ias ? true
    , pmu ? false
    , spdk ? false
    , hw_timestamp ? false
    , uintr ? false
    , build_tests ? true
    , fixed ? false
    }:
      assert pkgs.lib.assertMsg (ias && !spdk && !hw_timestamp)
        "Caladan: native IAS is required; SPDK and hardware timestamps are excluded";
      let
        stdenv = libs.selectStdenv { inherit compiler profiling sanitizer build_type; };
        dpdk = libs.makeDPDK {
          version = "26.03";
          inherit compiler profiling sanitizer build_type;
        };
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
        # rdma-core's private util/mmio.h and util/udma_barrier.h, with the
        # util/compiler.h and config.h they include, for the runtime's
        # DirectPath: the configure step of nixpkgs' own rdma-core, so the same
        # source, flags and compiler as the libibverbs and libmlx5 it links.
        rdmaCorePrivate = pkgs.rdma-core.overrideAttrs {
          pname = "rdma-core-private-headers";
          outputs = [ "out" ];
          dontBuild = true;
          installPhase = ''
            install -Dm644 -t $out/include include/config.h
            install -Dm644 -t $out/include/util include/util/{compiler,mmio,udma_barrier}.h
          '';
          postInstall = "";
          postFixup = "";
        };
        # iokerneld's iokcores checks, run on this build's iokerneld: they
        # come right after argv parsing, before any init handler, so they
        # need no ksched, hugepages or NIC. iokerneld refuses non-root first;
        # a preloaded getuid() of 0 gets it past that check only.
        iokcoresTest = caladan: stdenv.mkDerivation {
          pname = "caladan-iokcores-test";
          version = caladan.version;
          dontUnpack = true;
          hardeningDisable = [ "all" ];
          buildPhase = ''
            runHook preBuild
            echo 'unsigned int getuid(void) { return 0; }' > getuid.c
            $CC -shared -fPIC -o getuid.so getuid.c
            runHook postBuild
          '';
          doCheck = true;
          # expect STATUS MESSAGE ARGS...: STATUS fail (non-zero exit) or pass
          # (the argv checks let it through to the init handlers); MESSAGE must
          # (fail) or must not (pass) be in its output.
          checkPhase = ''
            runHook preCheck
            expect() {
              local want=$1 msg=$2 rc=0; shift 2
              LD_PRELOAD=$PWD/getuid.so timeout 20 ${caladan}/bin/iokerneld "$@" > out.log 2>&1 || rc=$?
              { echo "iokerneld $* -> exit $rc"; head -n 5 out.log | sed 's/^/  | /'; } | tee -a iokcores.log
              if [ "$want" = fail ]; then
                [ "$rc" -ne 0 ] && grep -qF -- "$msg" out.log || { echo "FAIL: wanted non-zero exit with '$msg'"; exit 1; }
              else
                [ "$rc" -ne 124 ] && ! grep -qF -- "$msg" out.log || { echo "FAIL: '$msg' or a hang"; exit 1; }
              fi
            }
            expect fail "control CPU 21 is not in the core list" ias noht 1-19:2 iokcores 21:19
            expect fail "dataplane CPU 18 is not in the core list" ias noht 1-19:2 iokcores 17:18
            expect fail "control and dataplane are both CPU 17" ias noht 1-19:2 iokcores 17:17
            expect fail "iokcores needs an explicit core list" ias noht iokcores 17:19
            expect fail "invalid iokcores argument: 17" ias noht 1-19:2 iokcores 17
            expect fail "invalid iokcores argument: 17:-19" ias noht 1-19:2 iokcores 17:-19
            expect fail "missing iokcores argument" ias noht 1-19:2 iokcores
            expect pass "iokcores" ias noht 1-19:2 iokcores 17:19
            expect pass "iokcores" ias noht 1-19:2
            echo "SIMULATED: all Caladan iokcores argv cases passed" | tee -a iokcores.log
            runHook postCheck
          '';
          installPhase = ''
            install -Dm644 iokcores.log "$out/share/caladan_iokcores_simulated.log"
          '';
        };
        # The DirectPath build, read from this build's outputs: libruntime.a
        # defines the mlx5 queue steering init and data path and calls verbs,
        # flow steering is left out, the upstream test programs need
        # libibverbs and libmlx5, and iokerneld calls no vfio function.
        directpathBuildTest = caladan: pkgs.runCommand "caladan-directpath-build-test"
          {
            nativeBuildInputs = [ pkgs.binutils ];
          } ''
          fail() { echo "FAIL: $*"; exit 1; }
          nm -A ${caladan}/lib/libruntime.a > runtime.nm 2> /dev/null
          for sym in mlx5_init mlx5_init_thread mlx5_verbs_init_context mlx5_verbs_init \
                     mlx5_init_queue_steering mlx5_gather_rx mlx5_transmit_one directpath_init; do
            grep -qE " T $sym$" runtime.nm || fail "libruntime.a defines no $sym"
          done
          for sym in mlx5dv_open_device ibv_get_device_list ibv_alloc_pd; do
            grep -qE " U $sym$" runtime.nm || fail "libruntime.a calls no $sym"
          done
          ! grep -E " T mlx5_(init_flow_steering|sw_flow_steering_early_init)$" runtime.nm \
            || fail "libruntime.a has flow steering"
          needed=$(readelf -d ${caladan}/libexec/caladan/tests/test_ping | grep NEEDED)
          for lib in libibverbs.so.1 libmlx5.so.1; do
            grep -qF "[$lib]" <<< "$needed" || fail "test_ping does not need $lib"
          done
          nm -D ${caladan}/bin/iokerneld > iokerneld.nm
          [ -s iokerneld.nm ] || fail "iokerneld has no dynamic symbols"
          ! grep -i vfio iokerneld.nm || fail "iokerneld calls vfio functions"
          echo "libruntime.a: $(grep -cE ' T mlx5_' runtime.nm) mlx5 functions defined" | tee $out
          echo "iokerneld: $(wc -l < iokerneld.nm) dynamic symbols, none vfio" | tee -a $out
        '';
        # The useful CPU time of the dataplane loop and of the kthreads.
        cflags = "-DSTACKBENCH_USEFUL_CPU -I${../../deps/useful-cpu}"
          + pkgs.lib.optionalString fixed " -DNETSTACKBENCH_FIXED";
        # The tests of the faults we repair, simulated: with our repairs each passes, and the
        # authors' code must still fail each with the test's own message. The others pass on both.
        faultsTest = caladan: stdenv.mkDerivation {
          pname = "caladan-faults-test";
          version = caladan.version;
          src = libs.sourceOf ./.;
          buildInputs = [ caladan ];
          env.NIX_CFLAGS_COMPILE = cflags;
          hardeningDisable = [ "all" ];
          # yield_due deliberately leaves unreachable calls unresolved. Clang's
          # default PIE gets invalid dynamic PLT relocations for those calls.
          # For mbuf_caches, -fno-lto alone disables Clang's linker plugin.
          buildPhase = ''
            runHook preBuild
            # The flags of the installed package (Release, CMakeLists.txt), so without assertions.
            flags="-O3 -DNDEBUG -std=gnu11 -fPIC -m64 -mxsavec -mxsave -mfsgsbase -mssse3 -flto=auto -ffat-lto-objects -ffast-math"
            flags="$flags -DBUILD_OPTIMIZED=1 -D_GNU_SOURCE -DDIRECTPATH -DCALADAN_NO_FLOW_STEERING"
            flags="$flags -Iinc -Iruntime -Iruntime/net -I${rdmaCorePrivate}/include"
            # Only inline assembly names this variable; in the package switch.S keeps it.
            flags="$flags -Wl,-u,__perthread_preempt_cnt"
            tcp="runtime/net/tcp_in.c runtime/net/tcp_out.c runtime/net/tcp_debug.c net/netdump.c base/list.c tests/sim/runtime.c"
            $CC $flags runtime/poll.c base/list.c tests/sim/poll_rearm.c -o poll_rearm
            for test in ask_for_room window_on_resend writev_segments window_32mib; do
              $CC $flags $tcp tests/sim/$test.c -o $test
            done
            $CC $flags runtime/{sched,softirq}.c runtime/switch.S -Wl,--unresolved-symbols=ignore-all${pkgs.lib.optionalString (compiler == "clang") " -no-pie"} tests/sim/yield_due.c -o yield_due
            # The machine code of this build's archives, as it is before link-time optimization.
            $CC $flags -fno-lto${pkgs.lib.optionalString (compiler == "gcc") " -fno-use-linker-plugin"} \
              tests/sim/mbuf_caches.c ${caladan}/lib/lib{runtime,net,base}.a -Wl,-T,base/base.ld \
              -Wl,--wrap=tcache_init_perthread -libverbs -lmlx5 -lnuma -lpthread -lm -o mbuf_caches
            runHook postBuild
          '';
          doCheck = true;
          checkPhase = ''
            runHook preCheck
            ./poll_rearm
            ./window_32mib
            ./yield_due
            fault() {
              status=0
              ./$1 > $1.log 2>&1 || status=$?
              cat $1.log
              ${if fixed then ''[ "$status" = 0 ]'' else ''
              [ "$status" = 1 ] && grep -qF "$2" $1.log \
                || { echo "The authors' code no longer shows the fault of $1. Check whether the repair is still needed." >&2; exit 1; }''}
            }
            fault ask_for_room "FAIL window 2000: Caladan did not ask for room in 60 s"
            fault window_on_resend "FAIL 2000 bytes written before: Caladan sent up to byte 5000, the window ends at 4000"
            fault writev_segments "FAIL 8 and 100 bytes: nr == div_up(total, PEER_MSS)"
            fault mbuf_caches "FAIL receive 4 small frames, preemption"
            runHook postCheck
          '';
          installPhase = ''
            install -Dm644 -t "$out/share" *.log
          '';
        };
      in
      stdenv.mkDerivation (finalAttrs: {
        pname = "caladan";
        version = "0-unstable-bdb4dde";
        # Stackbench's simulated tests (./tests/sim) are not part of the build.
        src = pkgs.lib.cleanSourceWith {
          src = libs.sourceOf ./.;
          filter = path: _type: path != toString ./tests/sim;
        };
        nativeBuildInputs = with pkgs; [ cmake ninja pkg-config ];
        buildInputs = [ dpdk ] ++ pkgs.lib.optional pmu pcm;
        propagatedBuildInputs = [ pkgs.numactl ] ++ pkgs.lib.optional directpath pkgs.rdma-core;
        cmakeBuildType = build_type;
        cmakeFlags = [
          "-DCONFIG_IAS=ON"
          "-DCONFIG_DIRECTPATH=${if directpath then "ON" else "OFF"}"
          "-DCONFIG_PMU=${if pmu then "ON" else "OFF"}"
          "-DCONFIG_NO_UINTR=${if uintr then "OFF" else "ON"}"
          "-DCALADAN_BUILD_TESTS=${if build_tests then "ON" else "OFF"}"
        ] ++ pkgs.lib.optional pmu "-DPCM_LIBRARY=${pcm}/lib/libpcm.a"
        ++ pkgs.lib.optional directpath "-DRDMA_CORE_PRIVATE_INCLUDE=${rdmaCorePrivate}/include";
        env.NIX_CFLAGS_COMPILE = cflags;
        # Upstream uses custom stacks, GS state and assembly; match its unhardened build.
        hardeningDisable = [ "all" ];
        # Debug info of the debug-info types stays in the archives.
        dontStrip = profiling || libs.buildType.debug build_type;
        # Tests need a configured host (hugepages, ksched and/or an IOKernel).
        doCheck = false;
        passthru.dpdk = dpdk;
        # Kept out of doCheck so every Caladan configuration builds as before:
        # nix build .#stacks.caladan.default.tests.iokcores
        # nix build .#stacks.caladan.default.tests.directpath-build
        # nix build .#stacks.caladan.default.tests.faults
        passthru.tests = {
          iokcores = iokcoresTest finalAttrs.finalPackage;
        } // pkgs.lib.optionalAttrs directpath {
          directpath-build = directpathBuildTest finalAttrs.finalPackage;
          faults = faultsTest finalAttrs.finalPackage;
        };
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
      });
in
{
  inherit makeCaladan;
  default = makeCaladan { };
}
