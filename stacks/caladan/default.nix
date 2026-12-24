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
    , latency_trace ? false
    }:
      assert pkgs.lib.assertMsg (ias && !spdk && !hw_timestamp)
        "Caladan: native IAS is required; SPDK and hardware timestamps are excluded";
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
        # SIMULATED DirectPath RX and TX pool test: this tree's
        # runtime/net/directpath/common.c and base/mempool.c against the test
        # doubles of tests/sim/rx_pool.c size and lay out the RX pool, as
        # ioqueues_init and directpath_init do, and the egress pool, as
        # ioqueues_init and net_init_mempool do, at MTU 9000 and 1500; the RX
        # pool must hold DIRECTPATH_CONNS full receive windows and the posted
        # RX descriptors, the egress pool DIRECTPATH_CONNS full send windows,
        # full TX queues and the kthreads' tcache magazines, and a pool a page
        # short must fail init. No NIC, verbs, IOKernel or hugepages; the
        # pools' memory is never touched.
        rxPoolTest = stdenv.mkDerivation {
          pname = "caladan-rx-pool-test";
          version = "0-unstable-bdb4dde";
          src = pkgs.lib.fileset.toSource {
            root = ./.;
            fileset = pkgs.lib.fileset.unions [
              ./inc
              ./runtime/defs.h
              ./runtime/net
              ./base/list.c
              ./base/mempool.c
              ./tests/sim/rx_pool.c
            ];
          };
          hardeningDisable = [ "all" ];
          dontConfigure = true;
          buildPhase = ''
            runHook preBuild
            common="-std=gnu11 -O1 -g -Wall -D_GNU_SOURCE -DDEBUG -DDIRECTPATH -m64 -mxsavec -mxsave -mfsgsbase -mssse3
              -fsanitize=address,undefined -fno-sanitize=alignment,shift-base -fno-sanitize-recover=undefined
              -fno-omit-frame-pointer -Iinc -Iruntime/net"
            objs=
            for f in runtime/net/directpath/common.c base/mempool.c base/list.c tests/sim/rx_pool.c; do
              $CC $common -c $f -o "''${f//\//_}.o"
              objs="$objs ''${f//\//_}.o"
            done
            $CC -fsanitize=address,undefined -o rx_pool $objs
            runHook postBuild
          '';
          doCheck = true;
          checkPhase = ''
            runHook preCheck
            ASAN_OPTIONS=detect_leaks=0:abort_on_error=1 UBSAN_OPTIONS=print_stacktrace=1 \
              ./rx_pool > rx_pool.log 2>&1 || { cat rx_pool.log; exit 1; }
            cat rx_pool.log
            grep -q '^SIMULATED: all Caladan DirectPath RX and TX pool cases passed$' rx_pool.log
            runHook postCheck
          '';
          installPhase = ''
            install -Dm644 rx_pool.log "$out/share/caladan_rx_pool_simulated.log"
          '';
        };
        # SIMULATED DirectPath TX send queue test: this tree's
        # mlx5_init_verbs.c (its mlx5_create_txq_verbs) and mlx5_rxtx.c
        # against the verbs and NIC doubles of tests/sim/tx_sq.c, which size
        # the QP and CQ as rdma-core's mlx5 provider does: a TX queue takes
        # 1024 sends, as many as the NIC's rings hold frames, the completions
        # of a full queue are reaped in 32 transmits, and a device that cannot
        # hold it fails init. mlx5_verbs_setup_rss for one kthread, too: each
        # verbs call that fails is named and fails init, errno set or not. No
        # NIC, verbs, IOKernel or hugepages.
        txSqTest = stdenv.mkDerivation {
          pname = "caladan-tx-sq-test";
          version = "0-unstable-bdb4dde";
          src = pkgs.lib.fileset.toSource {
            root = ./.;
            fileset = pkgs.lib.fileset.unions [
              ./inc
              ./runtime/defs.h
              ./runtime/net
              ./tests/sim/tx_sq.c
            ];
          };
          buildInputs = [ pkgs.rdma-core ];
          hardeningDisable = [ "all" ];
          dontConfigure = true;
          buildPhase = ''
            runHook preBuild
            common="-std=gnu11 -O1 -g -Wall -D_GNU_SOURCE -DDEBUG -DDIRECTPATH -DCALADAN_NO_FLOW_STEERING
              -m64 -mxsavec -mxsave -mfsgsbase -mssse3
              -fsanitize=address,undefined -fno-sanitize=alignment,shift-base -fno-sanitize-recover=undefined
              -fno-omit-frame-pointer -Iinc -Iruntime/net -I${rdmaCorePrivate}/include"
            objs=
            for f in runtime/net/directpath/mlx5/mlx5_rxtx.c tests/sim/tx_sq.c; do
              $CC $common -c $f -o "''${f//\//_}.o"
              objs="$objs ''${f//\//_}.o"
            done
            $CC -fsanitize=address,undefined -o tx_sq $objs
            runHook postBuild
          '';
          doCheck = true;
          checkPhase = ''
            runHook preCheck
            ASAN_OPTIONS=detect_leaks=0:abort_on_error=1 UBSAN_OPTIONS=print_stacktrace=1 \
              ./tx_sq > tx_sq.log 2>&1 || { cat tx_sq.log; exit 1; }
            cat tx_sq.log
            grep -q '^SIMULATED: all Caladan DirectPath TX send queue cases passed$' tx_sq.log
            runHook postCheck
          '';
          installPhase = ''
            install -Dm644 tx_sq.log "$out/share/caladan_tx_sq_simulated.log"
          '';
        };
        # SIMULATED writev test: this tree's runtime/net/tcp.c, tcp_in.c,
        # tcp_out.c and tcp_debug.c (with base/list.c and net/netdump.c) against
        # the runtime test doubles of tests/sim/runtime.c and a scripted peer:
        # the vectors of one tcp_writev2() leave in full segments and one with
        # the rest, whatever their lengths. No IOKernel, ksched, DPDK or NIC.
        writevSegmentsTest = stdenv.mkDerivation {
          pname = "caladan-writev-segments-test";
          version = "0-unstable-bdb4dde";
          src = pkgs.lib.fileset.toSource {
            root = ./.;
            fileset = pkgs.lib.fileset.unions [
              ./inc
              ./runtime/defs.h
              ./runtime/net
              ./base/list.c
              ./net/netdump.c
              ./tests/sim/runtime.c
              ./tests/sim/sim.h
              ./tests/sim/writev_segments.c
            ];
          };
          hardeningDisable = [ "all" ];
          dontConfigure = true;
          buildPhase = ''
            runHook preBuild
            common="-std=gnu11 -O1 -g -Wall -D_GNU_SOURCE -DDEBUG -m64 -mxsavec -mxsave -mfsgsbase -mssse3
              -fsanitize=address,undefined -fno-sanitize=alignment,shift-base -fno-sanitize-recover=undefined
              -fno-omit-frame-pointer -Iinc -Iruntime/net"
            objs=
            for f in runtime/net/tcp.c runtime/net/tcp_in.c runtime/net/tcp_out.c runtime/net/tcp_debug.c \
                     base/list.c net/netdump.c tests/sim/runtime.c tests/sim/writev_segments.c; do
              $CC $common -c $f -o "''${f//\//_}.o"
              objs="$objs ''${f//\//_}.o"
            done
            $CC -fsanitize=address,undefined -o writev_segments $objs
            runHook postBuild
          '';
          doCheck = true;
          checkPhase = ''
            runHook preCheck
            ASAN_OPTIONS=detect_leaks=0:abort_on_error=1 UBSAN_OPTIONS=print_stacktrace=1 \
              ./writev_segments > writev_segments.log 2>&1 || { cat writev_segments.log; exit 1; }
            cat writev_segments.log
            grep -q '^SIMULATED: all Caladan writev segment cases passed$' writev_segments.log
            runHook postCheck
          '';
          installPhase = ''
            install -Dm644 writev_segments.log "$out/share/caladan_writev_segments_simulated.log"
          '';
        };
        # SIMULATED preemption test of the per-kthread mbuf caches: one kthread
        # of this build's libruntime.a, libnet.a and libbase.a, so the servers'
        # machine code with its flags, on the RX queue in memory of
        # tests/sim/mbuf_caches.c. The CPU single-steps the calls that receive,
        # allocate and free mbufs, and another thread uses the same caches after
        # every instruction where preemption is enabled: no mbuf may be in two
        # places or lost. With the preemption guards ignored the caches must
        # break. The trap flag needs no ptrace, so build sandboxes allow it. No
        # NIC, verbs calls, IOKernel or hugepages.
        mbufCachesTest = caladan: stdenv.mkDerivation {
          pname = "caladan-mbuf-caches-test";
          version = caladan.version;
          src = pkgs.lib.fileset.toSource {
            root = ./.;
            fileset = pkgs.lib.fileset.unions [
              ./runtime/defs.h
              ./runtime/net
              ./tests/sim/mbuf_caches.c
            ];
          };
          nativeBuildInputs = [ pkgs.pkg-config ];
          buildInputs = [ caladan ];
          hardeningDisable = [ "all" ];
          dontConfigure = true;
          # --wrap: the test learns the address of core.c's static cache.
          buildPhase = ''
            runHook preBuild
            $CC -std=gnu11 -O2 -g -Wall -DDIRECTPATH -DCALADAN_NO_FLOW_STEERING \
              -Iruntime/net -I${rdmaCorePrivate}/include $(pkg-config --cflags caladan) \
              -o mbuf_caches tests/sim/mbuf_caches.c \
              -Wl,--wrap=tcache_init_perthread -Wl,-z,now $(pkg-config --libs caladan)
            runHook postBuild
          '';
          doCheck = true;
          # A failure names the code at each yield that broke a cache.
          checkPhase = ''
            runHook preCheck
            ./mbuf_caches > mbuf_caches.log 2>&1 || {
              sed -n 's/.*yield at rip \(0x[0-9a-f]*\) .*/\1/p' mbuf_caches.log | sort -u \
                | addr2line -fipe mbuf_caches | sort | uniq -c
              cat mbuf_caches.log
              exit 1
            }
            cat mbuf_caches.log
            grep -q '^SIMULATED: all Caladan mbuf cache cases passed$' mbuf_caches.log
            runHook postCheck
          '';
          installPhase = ''
            install -Dm644 mbuf_caches.log "$out/share/caladan_mbuf_caches_simulated.log"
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
      in
      stdenv.mkDerivation (finalAttrs: {
        pname = "caladan";
        version = "0-unstable-bdb4dde";
        # Stackbench's simulated tests (./tests/sim) are not part of the build.
        src = pkgs.lib.cleanSourceWith {
          src = pkgs.lib.cleanSource ./.;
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
        # The useful CPU time of the dataplane loop and of the kthreads.
        env.NIX_CFLAGS_COMPILE = "-DSTACKBENCH_USEFUL_CPU -I${../../deps/useful-cpu}";
        # Upstream uses custom stacks, GS state and assembly; match its unhardened build.
        hardeningDisable = [ "all" ];
        # Debug info of the debug-info types stays in the archives.
        dontStrip = profiling || libs.buildType.debug build_type;
        # Tests need a configured host (hugepages, ksched and/or an IOKernel).
        doCheck = false;
        # Kept out of doCheck so every Caladan configuration builds as before:
        # nix build .#stacks.caladan.default.tests.close-after-fin
        # nix build .#stacks.caladan.default.tests.writev-segments
        # nix build .#stacks.caladan.default.tests.iokcores
        # nix build .#stacks.caladan.default.tests.rx-pool
        # nix build .#stacks.caladan.default.tests.directpath-build
        # nix build .#stacks.caladan.default.tests.tx-sq
        # nix build .#stacks.caladan.default.tests.mbuf-caches
        passthru.dpdk = dpdk;
        passthru.tests = {
          close-after-fin = closeAfterFinTest;
          writev-segments = writevSegmentsTest;
          iokcores = iokcoresTest finalAttrs.finalPackage;
          rx-pool = rxPoolTest;
        } // pkgs.lib.optionalAttrs directpath {
          directpath-build = directpathBuildTest finalAttrs.finalPackage;
          tx-sq = txSqTest;
          mbuf-caches = mbufCachesTest finalAttrs.finalPackage;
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
