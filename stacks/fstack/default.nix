{ pkgs, libs }:
let
  makeFStack =
    { build_type ? "RelWithDebInfo"
    , compiler ? "gcc"
    , profiling ? false
    , sanitizer ? ""
    , latency_trace ? false
    }:
      assert pkgs.lib.assertMsg (builtins.elem build_type [ "Debug" "Release" "RelWithDebInfo" ])
        "F-Stack: unsupported build_type";
      assert pkgs.lib.assertMsg (compiler == "gcc") "F-Stack: only gcc is supported";
      assert pkgs.lib.assertMsg (!profiling) "F-Stack: profiling is not supported";
      assert pkgs.lib.assertMsg (sanitizer == "") "F-Stack: sanitizers are not supported";
      let
        stdenv = libs.selectStdenv { inherit build_type compiler profiling sanitizer; };
        dpdk = (libs.makeDPDK {
          inherit build_type compiler profiling sanitizer latency_trace;
          dpdk_option = "-Denable_driver_sdk=true";
        }).overrideAttrs (old: {
          # Native ff_dpdk_if.c unconditionally includes and calls the bonding PMD.
          configurePhase = ''
            cp "$(command -v configure_dpdk.sh)" ./fstack-configure-dpdk.sh
            chmod u+w ./fstack-configure-dpdk.sh
            substituteInPlace ./fstack-configure-dpdk.sh \
              --replace-fail 'net/virtio crypto/ipsec_mb' 'net/virtio net/bonding crypto/ipsec_mb'
          '' + pkgs.lib.replaceStrings
            [ "bash configure_dpdk.sh" ] [ "bash ./fstack-configure-dpdk.sh" ]
            old.configurePhase;
          buildPhase = ''meson compile -C build -j "$NIX_BUILD_CORES"'';
        });
      in
      stdenv.mkDerivation {
        pname = "fstack";
        version = "1.25";
        # F-Stack/f-stack v1.25 (stable LTS), as upstream.json records.
        # Upstream archive SHA256: d3a7de7f6cc4698a888e5a3ddda311397d9b5b2e30221301a21b883ca4ba8050.
        src = pkgs.lib.cleanSource ./.;
        nativeBuildInputs = [ pkgs.pkg-config ];
        propagatedBuildInputs = [ dpdk pkgs.openssl pkgs.numactl pkgs.zstd pkgs.bzip2 pkgs.zlib ];
        dontConfigure = true;
        buildPhase = ''
          runHook preBuild
          pkg-config --modversion libdpdk
          pkg-config --variable=prefix libdpdk
          # The build rule's -O3 (libs.native's wrapper adds -march): lib/Makefile's
          # HOST_CFLAGS and mk/kern.pre.mk's COPTFLAGS fix -O2, and CONF_CFLAGS comes
          # after both, so its -O3 is the last -O of every compile.
          # ff_ini_parser.c's strncpy0 copies size - 1 bytes and NUL-terminates dest itself;
          # inlined at -O3, gcc still warns stringop-truncation, which lib/Makefile's -Werror
          # makes fatal. For that file only, the warning stays a warning.
          # tcp_output.c's tcp_output() sets to.to_tsval and to.to_tsecr only with TOF_TS, and
          # tcp_addoptions() reads them only for TOF_TS; for haswell and broadwell, gcc's SLP
          # vectorizer makes one vector of the two, initialized before the again: loop from
          # their unset values, and warns uninitialized. That file's stays a warning as well.
          # MK_SSP=no: no mk/kern.mk -fstack-protector, as the build rule has hardening off
          # (deps/libs/native's wrapper hook fails a compile with it).
          make -C lib -j "$NIX_BUILD_CORES" libfstack.a CC=gcc MK_SSP=no \
            --eval='ff_ini_parser.o: HOST_CFLAGS += -Wno-error=stringop-truncation' \
            --eval='tcp_output.o: CFLAGS += -Wno-error=uninitialized' \
            ${if build_type == "Debug" then "'DEBUG=-O0 -g'"
              else "'CONF_CFLAGS=-O3${pkgs.lib.optionalString (build_type == "RelWithDebInfo") " -g"}'"}
          runHook postBuild
        '';
        # Do not invoke upstream install: it writes /etc and installs ff_start.
        installPhase = ''
          runHook preInstall
          mkdir -p "$out/lib" "$out/include" "$out/share/licenses/fstack"
          cp lib/libfstack.a "$out/lib/"
          cp lib/ff_{api,event,errno,epoll,config,log}.h "$out/include/"
          mkdir -p "$out/lib/pkgconfig"
          cat > "$out/lib/pkgconfig/fstack.pc" <<PC
          prefix=$out
          libdir=\''${prefix}/lib
          includedir=\''${prefix}/include
          Name: fstack
          Description: Native single-owner F-Stack
          Version: 1.25
          Requires: libdpdk
          Cflags: -I\''${includedir}
          Libs: -Wl,--whole-archive,\''${libdir}/libfstack.a,--no-whole-archive -L${dpdk}/lib -lrte_net_bond -lcrypto -lrt -lm -ldl -pthread -lnuma
          PC
          cp LICENSE "$out/share/licenses/fstack/"
          # Retain component-specific notices verbatim, including source headers.
          tar -czf "$out/share/licenses/fstack/native-sources.tar.gz" \
            -C "$src" LICENSE lib freebsd mk
          runHook postInstall
        '';
        doInstallCheck = true;
        installCheckPhase = ''
          runHook preInstallCheck
          tar -xOf "$out/share/licenses/fstack/native-sources.tar.gz" \
            freebsd/kern/uipc_socket.c | cmp - "$src/freebsd/kern/uipc_socket.c"
          # Offline guards; none touches a NIC, and only jumbo-frames, the last, starts EAL.
          cat > consumer.c <<'EOF'
          #include <stdint.h>
          #include <pthread.h>
          #include <ff_api.h>
          #include <ff_epoll.h>
          int (*volatile init_fn)(int, char * const []) = ff_init;
          int (*volatile socket_fn)(int, int, int) = ff_socket;
          int (*volatile event_fn)(int, struct epoll_event *, int, int) = ff_epoll_wait;
          void (*volatile run_fn)(loop_func_t, void *) = ff_run;
          EOF
          export PKG_CONFIG_PATH="$out/lib/pkgconfig:$PKG_CONFIG_PATH"
          $CC consumer.c "$src/tests/progress_guard.c" -o consumer \
            $(pkg-config --cflags --libs fstack)
          ./consumer
          $CC "$src/tests/socket_abi.c" -o socket-abi \
            $(pkg-config --cflags --libs fstack)
          ./socket-abi
          # Actual wrapper + kern_fcntl return-slot fixture, not a live engine.
          # Use native kernel flags/headers, and discard unrelated syscalls.
          cat > fcntl-test.mk <<'EOF'
          fcntl-fixture.o: ../tests/fcntl_fixture.c
          	$(NORMAL_C) -ffunction-sections -fdata-sections
          EOF
          make -C lib -f Makefile -f ../fcntl-test.mk fcntl-fixture.o CC=gcc MK_SSP=no
          $CC -ffunction-sections -fdata-sections -c lib/ff_host_interface.c \
            $(pkg-config --cflags fstack) -o fcntl-host.o
          $CC "$src/tests/fcntl_return.c" lib/fcntl-fixture.o fcntl-host.o \
            -I"$out/include" -Wl,--gc-sections -o fcntl-return
          ./fcntl-return
          # Native shutdown/enqueue/send functions with offline NIC/EAL boundaries.
          for page_array in "" -DFF_USE_PAGE_ARRAY; do
            $CC -O2 -DINET $page_array -Wno-deprecated-declarations \
              -ffunction-sections -fdata-sections $(pkg-config --cflags libdpdk) \
              "$src/tests/final_tx.c" -Wl,--gc-sections -pthread -o final-tx
            for mode in 0 1 2 3 4; do
              ./final-tx "$mode"
            done
          done
          $CC -I"$out/include" "$src/tests/single_init_guard.c" -o single-init-guard \
            -Wl,--whole-archive "$out/lib/libfstack.a" -Wl,--no-whole-archive \
            -Wl,--wrap=ff_load_config,--wrap=rte_eal_init,--wrap=ff_freebsd_init \
            $(pkg-config --static --libs libdpdk) -lrt -lm -ldl -lcrypto -pthread -lnuma
          for case_id in 0 1 2 3 4 5 6 7 8 9 10; do
            ./single-init-guard "$case_id"
          done
          # Two live engines joined by a cable in shared memory, at MTU 1500 and 9000:
          # EAL without PCI, hugepages or files, so still no NIC.
          $CC -O2 -I"$out/include" $(pkg-config --cflags libdpdk) \
            "$src/tests/jumbo_frames.c" -o jumbo-frames \
            -Wl,--whole-archive "$out/lib/libfstack.a" -Wl,--no-whole-archive \
            -Wl,--wrap=rte_eal_init,--wrap=ff_mbuf_get \
            -Wl,--wrap=eal_cpu_detected,--wrap=eal_cpu_socket_id,--wrap=eal_cpu_core_id \
            -Wl,--wrap=rte_vfio_enable \
            $(pkg-config --static --libs libdpdk) -lrt -lm -ldl -lcrypto -pthread -lnuma
          ./jumbo-frames
          runHook postInstallCheck
        '';
        NIX_ENFORCE_NO_NATIVE = 0;
        hardeningDisable = [ "all" ];
        # The -g of RelWithDebInfo stays in the archive.
        dontStrip = build_type != "Release";
        passthru = {
          inherit dpdk;
          # CONF_CFLAGS fix -O3 for every type but Debug.
          stackbenchBuild = libs.buildType.fixed {
            opt = if build_type == "Debug" then "-O0" else "-O3";
            debug = build_type != "Release";
            source = "F-Stack lib/Makefile and mk/kern.pre.mk, ${if build_type == "Debug" then "DEBUG=-O0 -g" else "CONF_CFLAGS=-O3${if build_type == "RelWithDebInfo" then " -g" else ""} after their -O2"} (stacks/fstack)";
          };
        };
        meta = {
          description = "Native F-Stack archive and ff headers; no runtime integration";
          homepage = "https://github.com/F-Stack/f-stack";
          license = with pkgs.lib.licenses; [ bsd2 bsd3 bsdOriginal ];
          platforms = [ "x86_64-linux" ];
        };
      };
in
{
  inherit makeFStack;
  default = makeFStack { };
}
