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
    }:
    let
      sanitizerArgs = if sanitizer != "" then "-DSANITIZER=${sanitizer}" else "";
      fixedArgs = if fixed then "-DNETSTACKBENCH_FIXED=ON" else "-DNETSTACKBENCH_FIXED=OFF";

      selectedStdenv = libs.selectStdenv {
        inherit compiler profiling build_type sanitizer;
      };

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
        cmake -S . -B build -G Ninja -DCMAKE_BUILD_TYPE=${build_type} ${fixedArgs} ${sanitizerArgs} -DCMAKE_INSTALL_PREFIX=$out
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

      passthru.dpdk = custom_dpdk;
      passthru.stackbenchBuild = libs.buildType.follows {
        inherit build_type profiling;
        source = "CMAKE_BUILD_TYPE=${build_type}, CMake's flags of the type (stacks/ix CMakeLists.txt)";
      };
      # SIMULATED: this tree's TCP, batched syscalls and socket layer against a scripted peer, with
      # AddressSanitizer and UndefinedBehaviorSanitizer; no EAL, hugepages, privileges or NIC.
      passthru.tests.sockets = selectedStdenv.mkDerivation {
        pname = "ix-sockets-test";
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
            ./tests
          ];
        };
        nativeBuildInputs = [ pkgs.pkg-config ];
        buildInputs = with pkgs; [ custom_dpdk rdma-core numactl libconfig ];
        NIX_ENFORCE_NO_NATIVE = 0;
        hardeningDisable = [ "all" ];
        dontConfigure = true;
        # Non-PIE as the package's programs (dp/ix.ld): .percpu variables are offsets from address 0.
        # lwIP's TCP options are misaligned by design, so UBSan's alignment check is left out.
        buildPhase = ''
          runHook preBuild
          common="-O1 -g -w -fsanitize=address,undefined -fno-sanitize=alignment -fno-sanitize-recover=undefined
            -fno-omit-frame-pointer -fno-pie -UNDEBUG -DNO_DUNE -Iinc $(pkg-config --cflags libdpdk)"
          dp="-D__KERNEL__ -Iinc/lwip -Iinc/lwip/ipv4 -Iinc/lwip/ipv6 -include tests/mempool_shim.h"
          sock="-Isockets -Isockets/include -Iinc/lwip -include tests/socket_shim.h"
          for f in dp/net/tcp.c dp/net/tcp_in.c dp/net/tcp_out.c dp/lwip/pbuf.c dp/lwip/inet_chksum.c \
                   dp/lwip/ip4_addr.c tests/sim_api.c tests/sim_syscall.c tests/sim_timer.c tests/sim_dp.c; do
            $CC $common $dp -c $f -o "''${f//\//_}.o"
          done
          for f in sockets/sock.c sockets/events.c sockets/epoll.c sockets/fd.c sockets/socket.c \
                   tests/sim_kern.c; do
            $CC $common $sock -c $f -o "''${f//\//_}.o"
          done
          for t in partial_recv client_close; do
            $CC $common $sock -no-pie -o $t tests/$t.c *.o $(pkg-config --libs libdpdk) -lm -lpthread
          done
          runHook postBuild
        '';
        doCheck = true;
        checkPhase = ''
          runHook preCheck
          export ASAN_OPTIONS=detect_leaks=0
          ./partial_recv | tee partial_recv.log
          ./client_close | tee client_close.log
          runHook postCheck
        '';
        installPhase = ''
          runHook preInstall
          install -Dm644 partial_recv.log client_close.log -t $out
          runHook postInstall
        '';
      };
    };
in
{
  inherit makeIX;
  default = makeIX { };
}
