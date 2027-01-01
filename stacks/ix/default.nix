# Copyright (c) 2025-2026 Minhu Wang
# SPDX-License-Identifier: MIT

{ pkgs, libs }:

let
  makeIX =
    { profiling ? false
    , sanitizer ? ""
    , build_type ? "Release"
    , compiler ? "gcc"
    , local_dev ? false
    , fixed ? false
      # Stamps each receive burst (frameworks/record/sb_marks.h); the program that links IX links sb_marks.c.
    , poll_record ? false
    }:
    let
      sanitizerArgs = if sanitizer != "" then "-DSANITIZER=${sanitizer}" else "";
      fixedArgs = if fixed then "-DNETSTACKBENCH_FIXED=ON" else "-DNETSTACKBENCH_FIXED=OFF";
      # The headers of sb_marks.c alone: an edit to their other neighbours doesn't rebuild IX.
      recordFlags = "-DSB_RECORD -I${pkgs.lib.fileset.toSource {
        root = ../../frameworks/record;
        fileset = pkgs.lib.fileset.unions [
          ../../frameworks/record/sb_marks.h
          ../../frameworks/record/sb_rounds.h
        ];
      }}";
      recordArgs = pkgs.lib.optionalString poll_record " -DCMAKE_C_FLAGS='${recordFlags}'";
      # What the install check's program needs beside IX.
      recordWriter = pkgs.lib.optionalString poll_record " ${recordFlags} ${../../frameworks/record/sb_marks.c}";

      selectedStdenv = libs.selectStdenv {
        inherit compiler profiling build_type sanitizer;
      };

      # Only the simulated tests use this exception. In dp/core/syscall.c the dispatcher
      # calls handlers with different signatures through bsysfn_t.
      dispatchIgnorelist = builtins.toFile "ix-ubsan-ignorelist" ''
        [function]
        fun:bsys_dispatch_one
      '';
      simulatedChecks =
        if selectedStdenv.cc.isClang
        then "bounds -fstrict-flex-arrays=3 -fsanitize-ignorelist=${dispatchIgnorelist}"
        else "bounds-strict";

      custom_dpdk = libs.makeDPDK {
        version = "26.03";
        inherit profiling build_type compiler sanitizer;
      };
    in
    selectedStdenv.mkDerivation rec {
      pname = if fixed then "ix-fixed" else "ix";
      version = "0.0.1";

      # StackBench's own tests (./tests) and change list are not part of the IX build.
      src = pkgs.lib.cleanSourceWith {
        src = libs.sourceOf ./.;
        filter = path: _type: path != toString ./tests;
      };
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
        cmake -S . -B build -G Ninja -DCMAKE_BUILD_TYPE=${build_type} ${fixedArgs}${recordArgs} ${sanitizerArgs} -DCMAKE_INSTALL_PREFIX=$out
      '';

      buildPhase = ''
        cmake --build build -j$NIX_BUILD_CORES
      '';

      installPhase = ''
        cmake --install build
      '' + pkgs.lib.optionalString local_dev ''
        mkdir -p $out/share/ix
        cp -r build $out/share/ix/build
      '';

      # inc/ix/cpu.h names the per-CPU section for GCC's assembler; Clang takes the whole string for the name.
      # Where a variable lands shows only in a linked program, so link one with all of IX and look.
      doInstallCheck = sanitizer == "";
      installCheckPhase = ''
        runHook preInstallCheck
        echo 'int main(void) { return 0; }' > percpu.c
        $CC -no-pie -T $out/share/ix.ld -o percpu percpu.c${recordWriter} -Wl,--whole-archive $out/lib/libix_kernel.a \
          $out/lib/libix_socket.a -Wl,--no-whole-archive $(pkg-config --libs libdpdk) -lconfig -lnuma -lm -lrt -lpthread
        python3 ${./tests/percpu.py} percpu
        runHook postInstallCheck
      '';

      passthru.dpdk = custom_dpdk;
      passthru.stackbenchBuild = libs.buildType.follows {
        inherit build_type profiling;
        source = "CMAKE_BUILD_TYPE=${build_type}, CMake's flags of the type (stacks/ix CMakeLists.txt)";
      };
      # SIMULATED: this tree's TCP, batched syscalls and socket layer against a scripted peer, once with
      # AddressSanitizer and UndefinedBehaviorSanitizer and once with the package's flags, without assertions
      # (a fault that only the optimizer brings out passes the first); no EAL, hugepages, privileges or NIC.
      # The test of each repair must fail on the original with its own message.
      # nix build .#stacks.ix.{default,fixed}.tests.simulated
      passthru.tests.simulated = selectedStdenv.mkDerivation {
        pname = if fixed then "ix-fixed-simulated-tests" else "ix-simulated-tests";
        version = "0.0.1";
        src = pkgs.lib.fileset.toSource {
          root = ./.;
          fileset = pkgs.lib.fileset.unions [
            ./inc
            ./sockets
            ./dp/net
            ./dp/lwip
            ./dp/core/cfg.c
            ./dp/core/syscall.c
            ./dp/core/timer.c
            (pkgs.lib.fileset.difference ./tests ./tests/percpu.py)
          ];
        };
        nativeBuildInputs = [ pkgs.pkg-config ];
        buildInputs = with pkgs; [ custom_dpdk rdma-core numactl libconfig ];
        NIX_ENFORCE_NO_NATIVE = 0;
        hardeningDisable = [ "all" ];
        dontConfigure = true;
        faults = "window_update window_on_resend rto_reset rexmit_coalesce timer_wheel window_32m spdk_window tcp_buffer_key";
        # Non-PIE as the package's programs (dp/ix.ld): .percpu variables are offsets from address 0.
        # lwIP's TCP options are misaligned by design, so UBSan's alignment check is left out.
        buildPhase = ''
          runHook preBuild
          sanitized="-O1 -fsanitize=address,undefined,${simulatedChecks} -fno-sanitize=alignment -fno-sanitize-recover=undefined
            -fno-omit-frame-pointer -UNDEBUG"
          optimized="-O3 -DNDEBUG -fno-dwarf2-cfi-asm -fno-asynchronous-unwind-tables -mno-red-zone"
          common="-g -w -fno-pie -DNO_DUNE -Iinc $(pkg-config --cflags libdpdk)
            ${pkgs.lib.optionalString fixed "-DNETSTACKBENCH_FIXED"}"
          dp="-D__KERNEL__ -Iinc/lwip -Iinc/lwip/ipv4 -Iinc/lwip/ipv6 -include tests/mempool_shim.h"
          sock="-Isockets -Isockets/include -Iinc/lwip -include tests/socket_shim.h"
          for b in sanitized optimized; do
            mkdir $b
            for f in dp/net/tcp.c dp/net/tcp_in.c dp/net/tcp_out.c dp/lwip/pbuf.c dp/lwip/inet_chksum.c \
                     dp/lwip/ip4_addr.c tests/sim_api.c tests/sim_syscall.c tests/sim_timer.c tests/sim_dp.c; do
              $CC ''${!b} $common $dp -c $f -o "$b/''${f//\//_}.o"
            done
            for f in sockets/sock.c sockets/events.c sockets/epoll.c sockets/fd.c sockets/socket.c \
                     tests/sim_kern.c; do
              $CC ''${!b} $common $sock -c $f -o "$b/''${f//\//_}.o"
            done
            for t in partial_recv client_close ''${faults/tcp_buffer_key/}; do
              $CC ''${!b} $common $sock -no-pie -o $b/$t tests/$t.c $b/*.o $(pkg-config --libs libdpdk) -lm -lpthread
            done
            $CC ''${!b} $common -D__KERNEL__ -Iinc/lwip -no-pie -o $b/tcp_buffer_key tests/tcp_buffer_key.c \
              $(pkg-config --libs libdpdk) -lconfig
          done
          runHook postBuild
        '';
        doCheck = true;
        checkPhase = ''
          runHook preCheck
          export ASAN_OPTIONS=detect_leaks=0
          for b in sanitized optimized; do
            for t in partial_recv client_close ${pkgs.lib.optionalString fixed "$faults"}; do
              timeout 600 $b/$t 2>&1 | tee $b-$t.log
            done
          done
        '' + pkgs.lib.optionalString (!fixed) ''
          for b in sanitized optimized; do
            for t in $faults; do
              if timeout 600 $b/$t > $b-$t.log 2>&1; then echo "$t passes on the original" >&2; exit 1; fi
              grep '^FAIL' $b-$t.log
            done
          done
        '' + ''
          runHook postCheck
        '';
        installPhase = ''
          runHook preInstall
          install -Dm644 *.log -t $out
          runHook postInstall
        '';
      };
      # SIMULATED: the package's own libraries, whole, with eight client addresses at the other end of the
      # port; no hugepages, privileges or NIC, about 6 GB of memory. EAL reads the CPUs from /sys, which
      # the build sandbox lacks, so Nix only builds it. small passes on both versions, spdk and refused on
      # ix-fixed only:
      # $(nix build --no-link --print-out-paths .#stacks.ix.{default,fixed}.tests.whole)/bin/whole_ix small
      passthru.tests.whole = selectedStdenv.mkDerivation {
        pname = if fixed then "ix-fixed-whole-test" else "ix-whole-test";
        version = "0.0.1";
        src = ./tests/whole_ix.c;
        dontUnpack = true;
        nativeBuildInputs = [ pkgs.pkg-config ];
        buildInputs = with pkgs; [ custom_dpdk rdma-core numactl libconfig ];
        NIX_ENFORCE_NO_NATIVE = 0;
        hardeningDisable = [ "all" ];
        ix = makeIX { inherit build_type compiler fixed; };
        # strip damages GCC's program, whose .percpu has no contents: Linux doesn't load it any more.
        stackbenchBackend = "ix";
        buildPhase = ''
          runHook preBuild
          $CC -O2 -w -fno-pie -DNO_DUNE -D_GNU_SOURCE $(pkg-config --cflags libdpdk) -I$ix/include \
            -no-pie -T $ix/share/ix.ld -Wl,--wrap=mmap,--wrap=shm_open,--wrap=rte_eal_init -o whole_ix $src \
            $ix/lib/libix_socket.a $ix/lib/libix_kernel.a $(pkg-config --libs libdpdk) -lconfig -lnuma -lm -lrt -lpthread
          runHook postBuild
        '';
        installPhase = "install -Dm755 whole_ix -t $out/bin";
      };
    };
in
{
  inherit makeIX;
  default = makeIX { };
}
