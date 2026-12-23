{ pkgs, libs }:
let
  # The header alone: another file beside it rebuilds no VPP.
  usefulCpu = pkgs.lib.fileset.toSource { root = ../../deps/useful-cpu; fileset = ../../deps/useful-cpu/useful_cpu.h; };

  makeVPP =
    { build_type ? "RelWithDebInfo"
    , compiler ? "gcc"
    , profiling ? false
    , sanitizer ? ""
    , latency_trace ? false
    }:
      assert pkgs.lib.assertMsg (builtins.elem compiler [ "gcc" "clang" ])
        "VPP: compiler must be gcc or clang";
      assert pkgs.lib.assertMsg (builtins.elem sanitizer [ "" "address" ])
        "VPP: supported sanitizer is address";
      let
        stdenv = libs.selectStdenv { inherit build_type compiler profiling sanitizer; };
        dpdk = (libs.makeDPDK {
          inherit build_type compiler profiling sanitizer latency_trace;
          dpdk_option = "-Denable_driver_sdk=true";
        }).overrideAttrs (old: {
          configurePhase = ''
            cp "$(command -v configure_dpdk.sh)" ./vpp-configure-dpdk.sh
            chmod u+w ./vpp-configure-dpdk.sh
            substituteInPlace ./vpp-configure-dpdk.sh \
              --replace-fail 'bus/pci bus/vdev' 'bus/pci bus/vmbus bus/vdev'
          '' + pkgs.lib.replaceStrings
            [ "bash configure_dpdk.sh" ] [ "bash ./vpp-configure-dpdk.sh" ]
            old.configurePhase;
          # The shared factory's meson compile otherwise ignores NIX_BUILD_CORES.
          buildPhase = ''
            meson compile -C build -j "$NIX_BUILD_CORES"
          '';
        });
        osRelease = pkgs.writeText "vpp-os-release" "ID=nixos\n";
        # SIMULATED VCL epoll half-close regression tests: this tree's VCL
        # sources against the built package's vppinfra/svm headers and
        # libraries. No VPP process, privileges, hugepages or NIC are needed.
        vclEpollHalfClose = vpp: stdenv.mkDerivation {
          pname = "vpp-vcl-epoll-half-close-test";
          inherit (vpp) version;
          src = pkgs.lib.fileset.toSource {
            root = ./.;
            fileset = pkgs.lib.fileset.unions [ ./tests/vcl_epoll_half_close.c ./src/vcl ];
          };
          dontConfigure = true;
          env.NIX_CFLAGS_COMPILE = "-Wno-error -Wno-array-bounds -Wno-maybe-uninitialized";
          sanitizeFlags = pkgs.lib.optionalString (sanitizer == "address") "-fsanitize=address";
          hardeningDisable = [ "all" ];
          # CLIB_DEBUG also checks VCL's own ASSERTs.
          buildPhase = ''
            runHook preBuild
            $CC -DCLIB_DEBUG=1 -O2 -g -Wall -Wno-address-of-packed-member $sanitizeFlags \
              -Isrc -I${vpp}/include -o vcl_epoll_half_close \
              tests/vcl_epoll_half_close.c src/vcl/vcl_private.c src/vcl/vcl_cfg.c \
              src/vcl/vcl_bapi.c src/vcl/vcl_sapi.c \
              -L${vpp}/lib -Wl,-rpath,${vpp}/lib \
              -lvppinfra -lsvm -lvlibmemoryclient -lvlibapi -lrt -lpthread
            runHook postBuild
          '';
          doCheck = true;
          checkPhase = ''
            runHook preCheck
            ASAN_OPTIONS=detect_leaks=0 ./vcl_epoll_half_close > vcl_epoll_half_close.log 2>&1 \
              || { cat vcl_epoll_half_close.log; exit 1; }
            cat vcl_epoll_half_close.log
            runHook postCheck
          '';
          installPhase = ''
            install -Dm755 vcl_epoll_half_close "$out/bin/vcl_epoll_half_close"
            install -Dm644 vcl_epoll_half_close.log "$out/share/vcl_epoll_half_close.log"
          '';
        };
        # SIMULATED TCP half-close timer regression tests: this tree's tcp.c,
        # tcp_input.c and tcp_output.c against the built package's
        # libraries, with a simulated clock, peer and data transfer. No VPP
        # process, privileges, hugepages or NIC are needed.
        tcpHalfCloseTimers = vpp: stdenv.mkDerivation {
          pname = "vpp-tcp-half-close-timers-test";
          inherit (vpp) version;
          src = pkgs.lib.fileset.toSource {
            root = ./.;
            fileset = pkgs.lib.fileset.unions [ ./tests/tcp_half_close_timers.c ./src/vnet/tcp ];
          };
          dontConfigure = true;
          env.NIX_CFLAGS_COMPILE = "-Wno-error -Wno-array-bounds -Wno-maybe-uninitialized";
          sanitizeFlags = pkgs.lib.optionalString (sanitizer == "address") "-fsanitize=address";
          # Same struct layouts as the package (CLIB_DEBUG only in debug
          # builds), with tcp.c's ASSERTs checked either way.
          clibFlags =
            if pkgs.lib.hasInfix "debug" (pkgs.lib.toLower build_type)
            then "-DCLIB_DEBUG=1" else "-DCLIB_ASSERT_ENABLE=1";
          hardeningDisable = [ "all" ];
          buildPhase = ''
            runHook preBuild
            $CC $clibFlags -O2 -g -Wall -Wno-address-of-packed-member -Wno-unused-function \
              -fno-common $sanitizeFlags -Isrc -I${vpp}/include -o tcp_half_close_timers \
              tests/tcp_half_close_timers.c \
              -L${vpp}/lib -Wl,-rpath,${vpp}/lib \
              -lvnet -lvlibmemory -lvlibapi -lvlib -lsvm -lvppinfra -lpthread -lm
            runHook postBuild
          '';
          doCheck = true;
          checkPhase = ''
            runHook preCheck
            ASAN_OPTIONS=detect_leaks=0 ./tcp_half_close_timers > tcp_half_close_timers.log 2>&1 \
              || { cat tcp_half_close_timers.log; exit 1; }
            cat tcp_half_close_timers.log
            runHook postCheck
          '';
          installPhase = ''
            install -Dm755 tcp_half_close_timers "$out/bin/tcp_half_close_timers"
            install -Dm644 tcp_half_close_timers.log "$out/share/tcp_half_close_timers.log"
          '';
        };
        # svm_fifo_peek at offset == bytes in the fifo (upstream d39cc2b's
        # unittest case and a full single-chunk fifo) against the built
        # package's libsvm, in a private fifo segment.
        svmFifoPeek = vpp: stdenv.mkDerivation {
          pname = "vpp-svm-fifo-peek-test";
          inherit (vpp) version;
          src = pkgs.lib.fileset.toSource {
            root = ./.;
            fileset = ./tests/svm_fifo_peek.c;
          };
          dontConfigure = true;
          env.NIX_CFLAGS_COMPILE = "-Wno-error -Wno-array-bounds -Wno-maybe-uninitialized";
          sanitizeFlags = pkgs.lib.optionalString (sanitizer == "address") "-fsanitize=address";
          # Same struct layouts as the package (CLIB_DEBUG only in debug builds).
          clibFlags =
            if pkgs.lib.hasInfix "debug" (pkgs.lib.toLower build_type)
            then "-DCLIB_DEBUG=1" else "";
          hardeningDisable = [ "all" ];
          buildPhase = ''
            runHook preBuild
            $CC $clibFlags -O2 -g -Wall -Wno-address-of-packed-member $sanitizeFlags \
              -I${vpp}/include -o svm_fifo_peek tests/svm_fifo_peek.c \
              -L${vpp}/lib -Wl,-rpath,${vpp}/lib -lsvm -lvppinfra -lpthread
            runHook postBuild
          '';
          doCheck = true;
          checkPhase = ''
            runHook preCheck
            ASAN_OPTIONS=detect_leaks=0 ./svm_fifo_peek > svm_fifo_peek.log 2>&1 \
              || { cat svm_fifo_peek.log; exit 1; }
            cat svm_fifo_peek.log
            runHook postCheck
          '';
          installPhase = ''
            install -Dm755 svm_fifo_peek "$out/bin/svm_fifo_peek"
            install -Dm644 svm_fifo_peek.log "$out/share/svm_fifo_peek.log"
          '';
        };
        # SIMULATED worker clock across a barrier (upstream 5c19169's clamp):
        # this tree's vlib/threads.h against the built package's libraries,
        # with set clocks and main's side of the barrier played by the test.
        # No VPP process, privileges, hugepages or NIC are needed.
        workerBarrierClock = vpp: stdenv.mkDerivation {
          pname = "vpp-worker-barrier-clock-test";
          inherit (vpp) version;
          src = pkgs.lib.fileset.toSource {
            root = ./.;
            fileset = pkgs.lib.fileset.unions [ ./tests/worker_barrier_clock.c ./src/vlib/threads.h ];
          };
          dontConfigure = true;
          env.NIX_CFLAGS_COMPILE = "-Wno-error -Wno-array-bounds -Wno-maybe-uninitialized";
          sanitizeFlags = pkgs.lib.optionalString (sanitizer == "address") "-fsanitize=address";
          # Same struct layouts as the package (CLIB_DEBUG only in debug builds).
          clibFlags =
            if pkgs.lib.hasInfix "debug" (pkgs.lib.toLower build_type)
            then "-DCLIB_DEBUG=1" else "";
          hardeningDisable = [ "all" ];
          buildPhase = ''
            runHook preBuild
            $CC $clibFlags -O2 -g -Wall -Wno-address-of-packed-member $sanitizeFlags \
              -Isrc -I${vpp}/include -o worker_barrier_clock tests/worker_barrier_clock.c \
              -L${vpp}/lib -Wl,-rpath,${vpp}/lib \
              -lvnet -lvlibmemory -lvlibapi -lvlib -lsvm -lvppinfra -lpthread -lm
            runHook postBuild
          '';
          doCheck = true;
          checkPhase = ''
            runHook preCheck
            ASAN_OPTIONS=detect_leaks=0 ./worker_barrier_clock > worker_barrier_clock.log 2>&1 \
              || { cat worker_barrier_clock.log; exit 1; }
            cat worker_barrier_clock.log
            runHook postCheck
          '';
          installPhase = ''
            install -Dm755 worker_barrier_clock "$out/bin/worker_barrier_clock"
            install -Dm644 worker_barrier_clock.log "$out/share/worker_barrier_clock.log"
          '';
        };
      in
      stdenv.mkDerivation (finalAttrs: {
        pname = "vpp";
        version = "25.06";
        # FDio/vpp as upstream.json records, native patches integrated.
        # Stackbench's own tests (./tests) are not part of the VPP build.
        src = pkgs.lib.cleanSourceWith {
          src = pkgs.lib.cleanSource ./.;
          filter = path: _type: path != toString ./tests;
        };
        sourceRoot = "${finalAttrs.src.name}/src";
        postPatch = ''
          patchShebangs scripts/
          substituteInPlace pkg/CMakeLists.txt \
            --replace-fail /etc/os-release ${osRelease}
          # The build rule's CPU (libs.native) for the baseline: the wrapper's trailing
          # -march overrides cpu.cmake's -march=corei7, but not its -mtune=corei7-avx.
          # The multiarch variants keep their own flags (VPP picks one at runtime).
          substituteInPlace cmake/cpu.cmake \
            --replace-fail 'set(VPP_DEFAULT_MARCH_FLAGS -march=corei7 -mtune=corei7-avx)' \
              'set(VPP_DEFAULT_MARCH_FLAGS -march=${libs.native.march} -mtune=${libs.native.march})'
          # The build rule has hardening off (deps/libs/native's wrapper hook fails a compile
          # with it): no -fstack-protector or _FORTIFY_SOURCE=2 of VPP's own.
          substituteInPlace CMakeLists.txt \
            --replace-fail '-fstack-protector -fno-common' '-fno-common' \
            --replace-fail 'add_compile_definitions(_FORTIFY_SOURCE=2)' ""
        '';
        preConfigure = ''
          echo "${finalAttrs.version}-nixos" > scripts/.version
          scripts/version
          # Keep native TCP/session in vnet; only the DPDK plugin is selected.
          excluded=()
          for plugin in plugins/*/CMakeLists.txt; do
            name="$(basename "$(dirname "$plugin")")"
            if [ "$name" != dpdk ]; then excluded+=("$name"); fi
          done
          cmakeFlagsArray+=("-DVPP_EXCLUDED_PLUGINS=$(IFS=,; echo "''${excluded[*]}")")
        '';
        postConfigure = ''
          patchShebangs ../tools/ ../vpp-api/
        '';
        nativeBuildInputs = with pkgs; [ cmake ninja pkg-config (python3.withPackages (ps: [ ps.ply ])) ];
        buildInputs = [ dpdk pkgs.openssl ];
        cmakeBuildType = build_type;
        cmakeFlags = [
          "-DVPP_PLATFORM=default"
          "-DVPP_LIBRARY_DIR=lib"
          "-DVPP_USE_SYSTEM_DPDK=ON"
          "-DVPP_ENABLE_SANITIZE_ADDR=${if sanitizer == "address" then "ON" else "OFF"}"
        ] ++ pkgs.lib.optional profiling
          "-DCMAKE_C_FLAGS=-fno-omit-frame-pointer -fno-optimize-sibling-calls";
        # The workers' useful time, printed to stderr at the end (vlib/main.c).
        env.NIX_CFLAGS_COMPILE = "-Wno-error -Wno-array-bounds -Wno-maybe-uninitialized -DSTACKBENCH_USEFUL_CPU -I${usefulCpu}";
        NIX_ENFORCE_NO_NATIVE = 0;
        hardeningDisable = [ "all" ];
        # Debug info of the debug-info types stays in the libraries.
        dontStrip = profiling || libs.buildType.debug build_type;
        enableParallelBuilding = true;
        doCheck = false;
        passthru = {
          inherit dpdk;
          # Kept out of doCheck so every VPP configuration builds as before:
          # nix build .#stacks.vpp.default.tests.vcl-epoll-half-close
          tests.vcl-epoll-half-close = vclEpollHalfClose finalAttrs.finalPackage;
          # nix build .#stacks.vpp.default.tests.tcp-half-close-timers
          tests.tcp-half-close-timers = tcpHalfCloseTimers finalAttrs.finalPackage;
          # nix build .#stacks.vpp.default.tests.svm-fifo-peek
          tests.svm-fifo-peek = svmFifoPeek finalAttrs.finalPackage;
          # nix build .#stacks.vpp.default.tests.worker-barrier-clock
          tests.worker-barrier-clock = workerBarrierClock finalAttrs.finalPackage;
          # VPP's src/CMakeLists.txt: a type matching "release" compiles -O3 (with LTO);
          # RelWithDebInfo keeps CMake's -O2 -g.
          stackbenchBuild = libs.buildType.follows {
            inherit build_type profiling;
            source = "CMAKE_BUILD_TYPE=${build_type} (VPP's src/CMakeLists.txt: -O3 and LTO for Release, CMake's -O2 -g for RelWithDebInfo)";
          };
        };
        meta = {
          description = "Native VPP TCP/session engine and VCL with shared DPDK";
          homepage = "https://s3-docs.fd.io/vpp/25.06/";
          license = pkgs.lib.licenses.asl20;
          platforms = [ "x86_64-linux" ];
          mainProgram = "vpp";
        };
      });
in
{
  inherit makeVPP;
  default = makeVPP { };
}
