{ pkgs, libs }:

let
  makeIX =
    { profiling ? false
    , tracepoint ? false
    , sanitizer ? ""
    , build_type ? "RelWithDebInfo"
    , compiler ? "gcc"
    , local_dev ? false
    , latency_trace ? false
      # lwIP's TCP_FIN_WAIT_TIMEOUT (inc/lwip/lwip/tcp_impl.h) in milliseconds:
      # how long tcp_slowtmr (dp/net/tcp.c) keeps a connection its application
      # closed in FIN_WAIT_2. null: tcp_impl.h's own 20000, compiled as by
      # every build before it. A build with it records the value its TCP was
      # compiled with in share/ix/build.json, which tests/stacks verifies.
    , tcp_fin_wait_timeout_ms ? null
    }:
    let
      profilingArgs = if profiling then "-DPROFILING=ON" else "";
      tracepointArgs = if tracepoint then "-DTRACEPOINT=ON" else "";
      sanitizerArgs = if sanitizer != "" then "-DSANITIZER=${sanitizer}" else "";
      finWaitArgs =
        assert pkgs.lib.assertMsg
          (tcp_fin_wait_timeout_ms == null || (builtins.isInt tcp_fin_wait_timeout_ms && tcp_fin_wait_timeout_ms > 0))
          "tcp_fin_wait_timeout_ms is a positive number of milliseconds or null";
        pkgs.lib.optionalString (tcp_fin_wait_timeout_ms != null)
          " -DTCP_FIN_WAIT_TIMEOUT=${toString tcp_fin_wait_timeout_ms}";

      selectedStdenv = libs.selectStdenv {
        inherit compiler profiling build_type sanitizer;
      };

      custom_dpdk = libs.makeDPDK {
        inherit profiling build_type compiler sanitizer latency_trace;
      };

      # SIMULATED write half-close regression test: this tree's lwIP TCP,
      # tcp_api.c, batched syscall dispatch, timer wheel and socket layer
      # against a scripted peer, an in-memory network and a manual clock,
      # with AddressSanitizer and UndefinedBehaviorSanitizer. Only DPDK
      # headers and inline functions are used: no EAL, hugepages,
      # privileges or NIC. It also exhausts the descriptor table of either of
      # two socket-layer CPUs, and closes and reopens the peer's window, scaled
      # as Linux scales it, while the application keeps writing (persistence
      # and probes at a zero window or one smaller than a segment, also with
      # a half-close, on outbound connections, and with timestamps the peer
      # requires on every segment), and waits for a thread's closes to finish
      # (ix_close_wait), and uses the socket layer's tables of the highest
      # CPU id IX accepts, aborting on one beyond them. A second binary from the same objects checks
      # outbound source ports with two simulated IX CPUs, also their release
      # by TIME_WAIT expiry and the LAST_ACK limit, closes before a connect
      # returns, each failure exit of a connect (forced by the harness),
      # listener closes across both CPUs' flow groups, and a listen, an
      # accept and the port-hint chunks on an empty pool. A third binary runs
      # dp/core/ethqueue.c's receive loop against a NIC that always has a
      # full burst ready (open-loop overload) and checks that every frame is
      # queued, processed or freed once the software RX queue is full. A
      # fourth, from the same objects plus dp/lwip/misc.c's memp_init() and
      # tcp_input_tmp(), checks that memp_init() creates the same pools at
      # MTU 1500 and 9000, that full frames at either MTU go out of
      # tcp_write()/tcp_output() and come in through tcp_input_tmp() with
      # no PBUF_RAM pbuf holding more than headers (pbuf_alloc() recorded
      # by --wrap), that a PBUF_RAM pbuf larger than its element panics,
      # that an MTU above 9000 does, and that PBUF_RAM pbuf_alloc() and
      # mem_malloc() return NULL on an empty pool. A fifth, from the first's objects,
      # checks that at recv_buffer 32 MiB + 8960 (MTU 1500 and 9000, both
      # directions) IX's SYN carries 65535 and its first ACK a window field
      # that decodes to at least 32 MiB at TCP_RCV_SCALE, and that
      # tcp_init() panics on a window the scale cannot advertise. A sixth,
      # from the first's objects, checks at send_buffer 32 MiB and
      # maximum_flow 2 that ix_enable() asks for 2 send rings of 32 MiB, that
      # a write queues 32 MiB and the acknowledged bytes free as many across
      # the ring's wrap, that a third connect or accepted connection
      # fails with ENOBUFS, and that at MTU 9000 one write of 32 MiB reaches
      # lwIP's unsent queue whole (TCP_SND_QUEUELEN). A seventh, from sockets/mempool.c alone, checks
      # that maximum_flow 80 such rings take 1281 pages of 2 MB and that any
      # thread takes all 80 after another returned them, and no 81st, and that
      # a thread takes all of SPDK's sock_bufs. An eighth, from the fourth's
      # objects, fills 32 MiB windows at MTU 1500 in and out of order and counts
      # what each segment holds of every pool, and that all are reported in one
      # pass within the batched events (syscall_init_cpu()). A ninth, from
      # dp/core/cfg.c and dp/core/dpdk.c alone, checks the packet pool, the
      # port's MTU and the pools without the pools' settings (as before them),
      # with SPDK's, and that pools the packet pool can outrun are refused.
      # half_close's cases 20 and 21 count the ooseq nodes each insert
      # visits and check ooseq's tail hint; cases 22 and 23 count the
      # unacked nodes tcp_output() visits and check unacked's tail hint. The
      # counts are IX_TEST_HOOKS counters (inc/ix/test_hooks.h), compiled in
      # by this build only. Case 25 lets tcp_slowtmr() drop an ooseq queue
      # the peer stopped filling (TCP_OOSEQ_TIMEOUT RTOs, both in its ticks).
      halfCloseTest = selectedStdenv.mkDerivation {
        pname = "ix-half-close-test";
        version = "0.0.1";
        src = pkgs.lib.fileset.toSource {
          root = ./.;
          fileset = pkgs.lib.fileset.unions [
            ./inc
            ./sockets
            ./dp/net
            ./dp/lwip
            ./dp/core/syscall.c
            ./dp/core/timer.c
            ./dp/core/ethqueue.c
            ./dp/core/cfg.c
            ./dp/core/dpdk.c
            ./tests
          ];
        };
        nativeBuildInputs = [ pkgs.pkg-config ];
        buildInputs = with pkgs; [ custom_dpdk rdma-core numactl libconfig ];
        # DPDK's pkg-config flags carry -march=native, as for the package.
        NIX_ENFORCE_NO_NATIVE = 0;
        hardeningDisable = [ "all" ];
        dontConfigure = true;
        # Non-PIE like the package link (ix.ld): .percpu variables are
        # offsets from address 0. lwIP's TCP options are misaligned by
        # design (14-byte Ethernet header room), so UBSan's alignment
        # check is the only one left out.
        buildPhase = ''
          runHook preBuild
          common="-O1 -g -Wall -Wno-unused-function -Wno-unused-variable -Wno-unused-but-set-variable
            -Wno-unused-label -Wno-bool-operation -Wno-address-of-packed-member -Wno-deprecated-declarations
            -fsanitize=address,undefined -fno-sanitize=alignment -fno-sanitize-recover=undefined
            -fno-omit-frame-pointer -fno-pie -UNDEBUG -DNO_DUNE -DIX_TEST_HOOKS -Iinc $(pkg-config --cflags libdpdk)"
          dp="-D__KERNEL__ -Iinc/lwip -Iinc/lwip/ipv4 -Iinc/lwip/ipv6 -include tests/mempool_shim.h"
          sock="-Isockets -include tests/socket_shim.h"
          objs=
          for f in dp/net/tcp.c dp/net/tcp_in.c dp/net/tcp_out.c dp/lwip/pbuf.c dp/lwip/inet_chksum.c \
                   dp/lwip/ip4_addr.c tests/sim_api.c tests/sim_syscall.c tests/sim_timer.c tests/sim_dp.c; do
            $CC $common $dp -c $f -o "''${f//\//_}.o"
            objs="$objs ''${f//\//_}.o"
          done
          for f in sockets/sock.c sockets/events.c sockets/epoll.c sockets/fd.c sockets/socket.c \
                   tests/sim_kern.c; do
            $CC $common $sock -c $f -o "''${f//\//_}.o"
            objs="$objs ''${f//\//_}.o"
          done
          $CC $common $sock -c tests/half_close.c -o tests_half_close.c.o
          $CC $common $dp -c tests/outbound_ports.c -o tests_outbound_ports.c.o
          $CC $common $dp -c tests/rx_queue.c -o tests_rx_queue.c.o
          $CC $common $dp -c tests/pbuf_mtu.c -o tests_pbuf_mtu.c.o
          $CC $common $dp -c tests/pbuf_mtu_misc.c -o tests_pbuf_mtu_misc.c.o
          $CC $common $dp -c tests/rcv_wnd.c -o tests_rcv_wnd.c.o
          $CC $common $dp -c tests/snd_buf.c -o tests_snd_buf.c.o
          $CC $common $dp -c tests/rcv_full.c -o tests_rcv_full.c.o
          $CC $common $dp -c tests/pool_cfg.c -o tests_pool_cfg.c.o
          $CC $common $dp -c dp/core/cfg.c -o dp_core_cfg.c.o
          $CC $common -Isockets -c sockets/mempool.c -o sockets_mempool_real.c.o
          $CC $common -Isockets -c tests/send_pool.c -o tests_send_pool.c.o
          $CC $common $dp -c dp/lwip/memp_min.c -o dp_lwip_memp_min.c.o
          $CC -fsanitize=address,undefined -no-pie -o half_close $objs tests_half_close.c.o \
            $(pkg-config --libs libdpdk) -lm -lpthread
          $CC -fsanitize=address,undefined -no-pie -o outbound_ports $objs tests_outbound_ports.c.o \
            $(pkg-config --libs libdpdk) -lm -lpthread
          $CC -fsanitize=address,undefined -no-pie -o rx_queue tests_rx_queue.c.o \
            $(pkg-config --libs libdpdk) -lm -lpthread
          $CC -fsanitize=address,undefined -no-pie -Wl,--wrap=pbuf_alloc -o pbuf_mtu $objs \
            tests_pbuf_mtu.c.o tests_pbuf_mtu_misc.c.o dp_lwip_memp_min.c.o \
            $(pkg-config --libs libdpdk) -lm -lpthread
          $CC -fsanitize=address,undefined -no-pie -o rcv_wnd $objs tests_rcv_wnd.c.o \
            $(pkg-config --libs libdpdk) -lm -lpthread
          $CC -fsanitize=address,undefined -no-pie -o snd_buf $objs tests_snd_buf.c.o \
            $(pkg-config --libs libdpdk) -lm -lpthread
          $CC -fsanitize=address,undefined -no-pie -o send_pool sockets_mempool_real.c.o tests_send_pool.c.o \
            $(pkg-config --libs libdpdk) -lm -lpthread
          $CC -fsanitize=address,undefined -no-pie -o rcv_full $objs tests_rcv_full.c.o tests_pbuf_mtu_misc.c.o \
            dp_lwip_memp_min.c.o $(pkg-config --libs libdpdk) -lm -lpthread
          $CC -fsanitize=address,undefined -no-pie -o pool_cfg tests_pool_cfg.c.o dp_core_cfg.c.o \
            $(pkg-config --libs libdpdk) -lconfig -lm -lpthread
          runHook postBuild
        '';
        doCheck = true;
        # The test checks its own allocation counters; LeakSanitizer is off
        # because it needs ptrace, which build sandboxes may refuse.
        checkPhase = ''
          runHook preCheck
          ASAN_OPTIONS=detect_leaks=0:abort_on_error=1 UBSAN_OPTIONS=print_stacktrace=1 \
            ./half_close > half_close.log 2>&1 || { cat half_close.log; exit 1; }
          cat half_close.log
          grep -q '^SIMULATED: all IX half-close cases passed$' half_close.log
          ASAN_OPTIONS=detect_leaks=0:abort_on_error=1 UBSAN_OPTIONS=print_stacktrace=1 \
            ./outbound_ports > outbound_ports.log 2>&1 || { cat outbound_ports.log; exit 1; }
          cat outbound_ports.log
          grep -q '^SIMULATED: all IX outbound port cases passed$' outbound_ports.log
          ASAN_OPTIONS=detect_leaks=0:abort_on_error=1 UBSAN_OPTIONS=print_stacktrace=1 \
            ./rx_queue > rx_queue.log 2>&1 || { cat rx_queue.log; exit 1; }
          cat rx_queue.log
          grep -q '^SIMULATED: all IX RX queue cases passed$' rx_queue.log
          ASAN_OPTIONS=detect_leaks=0:abort_on_error=1 UBSAN_OPTIONS=print_stacktrace=1 \
            ./pbuf_mtu > pbuf_mtu.log 2>&1 || { cat pbuf_mtu.log; exit 1; }
          cat pbuf_mtu.log
          grep -q '^SIMULATED: all IX pbuf MTU cases passed$' pbuf_mtu.log
          ASAN_OPTIONS=detect_leaks=0:abort_on_error=1 UBSAN_OPTIONS=print_stacktrace=1 \
            ./rcv_wnd > rcv_wnd.log 2>&1 || { cat rcv_wnd.log; exit 1; }
          cat rcv_wnd.log
          grep -q '^SIMULATED: all IX receive window cases passed$' rcv_wnd.log
          ASAN_OPTIONS=detect_leaks=0:abort_on_error=1 UBSAN_OPTIONS=print_stacktrace=1 \
            ./snd_buf > snd_buf.log 2>&1 || { cat snd_buf.log; exit 1; }
          cat snd_buf.log
          grep -q '^SIMULATED: all IX send ring cases passed$' snd_buf.log
          ASAN_OPTIONS=detect_leaks=0:abort_on_error=1 UBSAN_OPTIONS=print_stacktrace=1 \
            ./send_pool > send_pool.log 2>&1 || { cat send_pool.log; exit 1; }
          cat send_pool.log
          grep -q '^SIMULATED: all IX send ring pool cases passed$' send_pool.log
          ASAN_OPTIONS=detect_leaks=0:abort_on_error=1 UBSAN_OPTIONS=print_stacktrace=1 \
            ./rcv_full > rcv_full.log 2>&1 || { cat rcv_full.log; exit 1; }
          cat rcv_full.log
          grep -q '^SIMULATED: all IX full window cases passed$' rcv_full.log
          ASAN_OPTIONS=detect_leaks=0:abort_on_error=1 UBSAN_OPTIONS=print_stacktrace=1 \
            ./pool_cfg > pool_cfg.log 2>&1 || { cat pool_cfg.log; exit 1; }
          cat pool_cfg.log
          grep -q '^SIMULATED: all IX pool configuration cases passed$' pool_cfg.log
          runHook postCheck
        '';
        installPhase = ''
          install -Dm755 half_close "$out/bin/ix_half_close_simulated"
          install -Dm644 half_close.log "$out/share/ix_half_close_simulated.log"
          install -Dm755 outbound_ports "$out/bin/ix_outbound_ports_simulated"
          install -Dm644 outbound_ports.log "$out/share/ix_outbound_ports_simulated.log"
          install -Dm755 rx_queue "$out/bin/ix_rx_queue_simulated"
          install -Dm644 rx_queue.log "$out/share/ix_rx_queue_simulated.log"
          install -Dm755 pbuf_mtu "$out/bin/ix_pbuf_mtu_simulated"
          install -Dm644 pbuf_mtu.log "$out/share/ix_pbuf_mtu_simulated.log"
          install -Dm755 rcv_wnd "$out/bin/ix_rcv_wnd_simulated"
          install -Dm644 rcv_wnd.log "$out/share/ix_rcv_wnd_simulated.log"
          install -Dm755 snd_buf "$out/bin/ix_snd_buf_simulated"
          install -Dm644 snd_buf.log "$out/share/ix_snd_buf_simulated.log"
          install -Dm755 send_pool "$out/bin/ix_send_pool_simulated"
          install -Dm644 send_pool.log "$out/share/ix_send_pool_simulated.log"
          install -Dm755 rcv_full "$out/bin/ix_rcv_full_simulated"
          install -Dm644 rcv_full.log "$out/share/ix_rcv_full_simulated.log"
          install -Dm755 pool_cfg "$out/bin/ix_pool_cfg_simulated"
          install -Dm644 pool_cfg.log "$out/share/ix_pool_cfg_simulated.log"
        '';
      };
    in
    selectedStdenv.mkDerivation rec {
      pname = "ix";
      version = "0.0.1";

      # Stackbench's own tests (./tests) are not part of the IX build.
      src = pkgs.lib.cleanSourceWith {
        src = pkgs.lib.cleanSource ./.;
        filter = path: _type: path != toString ./tests;
      };
      # Debug info of the debug-info types stays in the archives.
      dontStrip = profiling || libs.buildType.debug build_type;
      NIX_ENFORCE_NO_NATIVE = 0;

      buildInputs = with pkgs; [
        rdma-core
        numactl
        libconfig
        custom_dpdk
      ];

      propagatedBuildInputs = with pkgs; [
        custom_dpdk
        libconfig
        numactl
        lttng-ust
      ];

      nativeBuildInputs = with pkgs; [
        bash
        cmake
        ninja
        pkg-config
        rsync
        (python3.withPackages (ps: with ps; [ pyelftools meson ]))
      ];

      configurePhase = ''
        cmake -S . -B build -G Ninja -DCMAKE_BUILD_TYPE=${build_type} ${profilingArgs} ${tracepointArgs} ${sanitizerArgs} -DCMAKE_INSTALL_PREFIX=$out${finWaitArgs}
      '';

      buildPhase = ''
        cmake --build build -j
      '';

      installPhase = ''
        cmake --install build
      '' + pkgs.lib.optionalString (tcp_fin_wait_timeout_ms != null) ''
        # The TCP_FIN_WAIT_TIMEOUT dp/net/tcp.c was compiled with, from its compile command.
        mkdir -p $out/share/ix
        python3 -I -c '
        import json, re, sys
        commands = [e["command"] for e in json.load(open("build/compile_commands.json"))
                    if e["file"].endswith("/dp/net/tcp.c")]
        found = [re.findall(r"\s-DTCP_FIN_WAIT_TIMEOUT=(\S+)", command) for command in commands]
        if found != [["${toString tcp_fin_wait_timeout_ms}"]]:
            sys.exit(f"dp/net/tcp.c is compiled with TCP_FIN_WAIT_TIMEOUT {found}, not once ${toString tcp_fin_wait_timeout_ms}")
        json.dump(dict(TCP_FIN_WAIT_TIMEOUT=int(found[0][0])), sys.stdout)
        ' > $out/share/ix/build.json
      '' + pkgs.lib.optionalString local_dev ''
        mkdir -p $out/share/ix
        cp -r build $out/share/ix/build
      '';

      passthru.dpdk = custom_dpdk;
      # Kept out of doCheck so every IX configuration builds as before:
      # nix build .#stacks.ix.default.tests.half-close
      passthru.tests.half-close = halfCloseTest;
      passthru.stackbenchBuild = libs.buildType.follows {
        inherit build_type profiling;
        source = "CMAKE_BUILD_TYPE=${build_type}, CMake's flags of the type (stacks/ix CMakeLists.txt)";
      };
    };
in
{
  inherit makeIX;
  default = makeIX { };
}
