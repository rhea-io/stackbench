# Copyright (c) 2025-2026 Minhu Wang. SPDX-License-Identifier: MIT
{ pkgs, libs }:
let
  makeFStack =
    { build_type ? "RelWithDebInfo"
    , compiler ? "gcc"
    , profiling ? false
    , sanitizer ? ""
    , fixed ? false
    , ethdev_record ? false
    }:
      assert pkgs.lib.assertMsg (builtins.elem build_type [ "Debug" "Release" "RelWithDebInfo" ])
        "F-Stack: unsupported build_type";
      assert pkgs.lib.assertMsg (builtins.elem compiler [ "gcc" "clang" ]) "F-Stack: compiler must be gcc or clang";
      assert pkgs.lib.assertMsg (!profiling) "F-Stack: profiling is not supported";
      assert pkgs.lib.assertMsg (sanitizer == "") "F-Stack: sanitizers are not supported";
      let
        stdenv = libs.selectStdenv { inherit build_type compiler profiling sanitizer; };
        flags =
          if build_type == "Debug" then "-O0 -g"
          else "-O3" + pkgs.lib.optionalString (build_type == "RelWithDebInfo") " -g";
        fixedFlag = " -DNETSTACKBENCH_FIXED";
        # The pass runs on the build host. Use the loading Clang's shared LLVM without the benchmark's -march.
        loopLocations = pkgs.runCommandWith { stdenv = pkgs.clangStdenv; name = "fstack-loop-locations.so"; } ''
          "$CXX" -fPIC -shared -Wl,-z,defs ${../../deps/libs/native/fstack-loop-locations.cpp} \
            $(${stdenv.cc.cc.libllvm.dev}/bin/llvm-config --cxxflags --ldflags --link-shared --libs core passes) -o "$out"
        '';
        dpdk = (libs.makeDPDK {
          version = "26.03";
          inherit build_type compiler profiling sanitizer ethdev_record;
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
        });
      in
      stdenv.mkDerivation {
        pname = "fstack";
        version = "2.0";
        src = libs.sourceOf ./.;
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
          # tcp_output.c's tcp_default_output() sets to.to_tsval and to.to_tsecr only with TOF_TS, and
          # tcp_addoptions() reads them only for TOF_TS; for haswell and broadwell, gcc's SLP
          # vectorizer makes one vector of the two, initialized before the again: loop from
          # their unset values, and warns uninitialized. That file's stays a warning as well.
          # tcp_stacks/rack.c's rack_cong_signal() sets ssthresh_enter and cwnd_enter only outside
          # recovery, and reads them only if in_rec_at_entry says that it was outside; for
          # broadwell, gcc warns uninitialized all the same. That file's stays a warning, too.
          # MK_SSP=no: no mk/kern.mk -fstack-protector, as the build rule has hardening off
          # (deps/libs/native's wrapper hook fails a compile with it).
          make -C lib -j "$NIX_BUILD_CORES" libfstack.a CC=${compiler} MK_SSP=no \
            ${pkgs.lib.optionalString ethdev_record ''
              --eval='ff_dpdk_if.o: HOST_CFLAGS += -DSTACKBENCH_ETHDEV_RECORD' \
            ''}${pkgs.lib.optionalString (compiler == "gcc") ''
              --eval='ff_ini_parser.o: HOST_CFLAGS += -Wno-error=stringop-truncation' \
              --eval='tcp_output.o: CFLAGS += -Wno-error=uninitialized' \
              --eval='rack.o: CFLAGS += -Wno-error=uninitialized' \
            ''}${pkgs.lib.optionalString (compiler == "clang" && build_type == "Release" && libs.native.debugInfo) ''
              --eval='ff_subr_prf.o: private CFLAGS += -fpass-plugin=${loopLocations}' \
            ''}'${if build_type == "Debug" then "DEBUG" else "CONF_CFLAGS"}=${flags}${pkgs.lib.optionalString fixed fixedFlag}'
          runHook postBuild
        '';
        doCheck = true;
        checkPhase = ''
          runHook preCheck
          make -C lib -j "$NIX_BUILD_CORES" -f Makefile -f ../tests/faults/Makefile \
            check-faults CC=${compiler} MK_SSP=no 'CONF_CFLAGS=${flags}${pkgs.lib.optionalString fixed fixedFlag}'
          runHook postCheck
        '';
        # Do not invoke upstream install: it writes /etc and installs ff_start.
        installPhase = ''
          runHook preInstall
          mkdir -p "$out/lib" "$out/include" "$out/share/licenses/fstack"
          cp lib/libfstack.a "$out/lib/"
          cp lib/ff_{api,event,errno,epoll,config,log,flow_map,reload}.h "$out/include/"
          mkdir -p "$out/lib/pkgconfig"
          cat > "$out/lib/pkgconfig/fstack.pc" <<PC
          prefix=$out
          libdir=\''${prefix}/lib
          includedir=\''${prefix}/include
          Name: fstack
          Description: Native single-owner F-Stack
          Version: 2.0
          Requires: libdpdk
          Cflags: -I\''${includedir}
          Libs: -Wl,--whole-archive,\''${libdir}/libfstack.a,--no-whole-archive -L${dpdk}/lib -lrte_net_bond -lcrypto -lz -lrt -lm -ldl -pthread -lnuma
          PC
          cp LICENSE "$out/share/licenses/fstack/"
          # Retain component-specific notices verbatim, including source headers.
          tar -czf "$out/share/licenses/fstack/native-sources.tar.gz" \
            -C "$src" LICENSE lib freebsd mk
          runHook postInstall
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
