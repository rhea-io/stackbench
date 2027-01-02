# build_type: the type of every build of this set without one of its own (libs.buildType).
{ pkgs, libs, evalsync, socket-mux, build_type ? "Release" }:

let
  defaultBuildType = build_type;

  # mtd's allocator, of the build's stdenv and type, and its record.
  # The stdenv by override: an attribute of overrideAttrs would only be an environment variable.
  makeJemalloc = { stdenv, build_type }: (pkgs.jemalloc.override { inherit stdenv; }).overrideAttrs (old: {
    preConfigure = (old.preConfigure or "") + ''
      export CFLAGS="${libs.buildType.cflags build_type}"
    '';
    dontStrip = (jemallocRecordOf build_type).debug;
    doCheck = false;
  });
  jemallocRecordOf = build_type: libs.buildType.follows {
    inherit build_type;
    source = "CFLAGS ${libs.buildType.cflags build_type} (benchmarks/masstree jemalloc)";
  };

  makeMasstree =
    { profiling ? false
    , tracepoint ? false
    , sanitizer ? ""
    , build_type ? defaultBuildType
    , backend ? "linux"
    , compiler ? libs.compiler
    , ntcp_rx_poll_window ? false
      # The marks of mtd's socket calls, read beside the NIC sniffer's records (launch/sniffer).
    , latency_record ? false
      # Linux's finer view: mtd with hooks of its own (record.hh) for the eBPF recorder (launch/record/linux_record.c).
    , linux_record ? false
    , local_dev ? false
    }:
    let
      profilingArgs = if profiling then "-DPROFILING=ON" else "";
      tracepointArgs = if tracepoint then "-DTRACEPOINT=ON" else "";
      # These stacks and their adapter hold the recorder (frameworks/record), on Linux, gVisor and Caladan the adapter
      # alone: mtd compiles as in the plain build.
      poll_record = latency_record
        && builtins.elem backend [ "fstack" "iip" "seastar" "ix" "demikernel" "mtcp" "tas" "vpp" "linux" "gvisor" "caladan" ];
      recordArgs = pkgs.lib.optionalString linux_record " -DLATENCY_RECORD=${../../deps/latency-record}"
        + pkgs.lib.optionalString (latency_record && backend == "ntcp") " -DNTCP_EXTRA_MARKS=ON";
      sanitizerArgs = if sanitizer != "" then "-DSANITIZER=${sanitizer}" else "";
      record = libs.buildType.follows {
        checked = !profiling;
        inherit build_type profiling;
        source = "CMAKE_BUILD_TYPE=${build_type}, CMake's flags of the type (benchmarks/masstree)";
      };
      jemallocRecord = jemallocRecordOf build_type;

      selectedStdenv = libs.selectStdenv {
        inherit compiler profiling build_type sanitizer;
      };

      jemalloc' = makeJemalloc { stdenv = selectedStdenv; inherit build_type; };

      socketMuxPkg = socket-mux.makeSocketMux ({
        inherit tracepoint sanitizer build_type backend compiler profiling local_dev poll_record;
        # Masstree links jemalloc; keep Seastar's allocator private to Seastar
        # and its adapter (as Knot, HAProxy, ClickHouse and Manticore do).
        seastarPrivateAllocator = backend == "seastar"
          && sanitizer == ""
          && builtins.elem build_type [ "Release" "RelWithDebInfo" ];
      } // pkgs.lib.optionalAttrs (backend == "fstack") {
        record_frames = latency_record;
      } // pkgs.lib.optionalAttrs (backend == "ntcp") {
        # mtd serves on DPDK alone: no Network on ntcp's loopback link.
        inherit ntcp_rx_poll_window;
        # ntcp records in its socket layer; mtd adds only SB_EXTRA_MARKS' marks (record.hh).
        ntcp_poll_record = latency_record;
        ntcp_record_frames = latency_record;
        ntcp_loopback = false;
      });
      # Older stacks expose their actual DPDK as an input rather than passthru
      # (as Knot, HAProxy and Manticore select it).
      nativeDpdkInputs = pkgs.lib.unique (pkgs.lib.filter
        (dep: pkgs.lib.isDerivation dep && pkgs.lib.getName dep == pkgs.lib.getName socketMuxPkg.custom_dpdk)
        ((socketMuxPkg.backendLibs.buildInputs or [ ]) ++ (socketMuxPkg.backendLibs.propagatedBuildInputs or [ ])));
      # null: rdma, which has none.
      custom_dpdk =
        if backend == "rdma" then null
        else if socketMuxPkg.backendLibs ? dpdk then socketMuxPkg.backendLibs.dpdk
        else if nativeDpdkInputs == [ ] then socketMuxPkg.custom_dpdk
        else assert builtins.length nativeDpdkInputs == 1; builtins.head nativeDpdkInputs;
    in
    assert pkgs.lib.assertMsg (!latency_record || poll_record || backend == "ntcp")
      "latency_record requires linux, ntcp, fstack, iip, seastar, ix, demikernel, mtcp, tas, vpp, gvisor or caladan";
    # Both recorders define __wrap_mux_recv.
    assert pkgs.lib.assertMsg (!linux_record || (backend == "linux" && !latency_record))
      "linux_record requires linux, without latency_record";
    selectedStdenv.mkDerivation (finalAttrs: {
      pname = "masstree-${backend}" + pkgs.lib.optionalString (latency_record || linux_record) "-record";
      version = "0.0.1";

      # Without tests/: a test's edit leaves mtd's build alone.
      src = pkgs.lib.cleanSourceWith {
        src = libs.sourceOf ./.;
        filter = path: type: path != toString ./tests;
      };

      # Debug info stays in the binary (IX's ELF layout does not survive strip).
      dontStrip = backend == "ix" || record.debug;

      stackbenchBackend = backend;

      socketMuxPkgs = socketMuxPkg;

      # The stack's runtime libraries and DPDK, which the guest needs beside mtd.
      passthru = {
        inherit backend custom_dpdk;
        inherit (socketMuxPkg) backendLibs;
        stackbenchBuild = record;
        stackbenchVariantBuild = libs.buildType.variant {
          inherit build_type;
          layers = socketMuxPkg.stackbenchLayers // {
            app = record;
            jemalloc = jemallocRecord;
            dpdk = if custom_dpdk == null then null else libs.buildType.recordOf custom_dpdk;
          };
        };
      } // pkgs.lib.optionalAttrs linux_record {
        tests.marks = selectedStdenv.mkDerivation {
          name = "masstree-linux-record-marks";
          nativeBuildInputs = [ pkgs.cmake ];
          dontUnpack = true;
          dontConfigure = true;
          buildPhase = ''
            mt=${finalAttrs.src}
            echo "configure_file($mt/cmake-config.h.in config.h)" > config.cmake
            cmake -DCACHE_LINE_SIZE=64 -DMASSTREE_MAXKEYLEN=255 -P config.cmake
            $CXX -std=c++17 -O2 -include config.h -I$mt -DUSE_LINUX -DSOCKET_MUX_ENABLED \
              -DMASSTREE_LATENCY_RECORD -DMASSTREE_RECORD_LINUX -I${../../deps/latency-record} \
              -I${../../frameworks/socket-mux/src/include} -I${../../frameworks/stack-executor/include} \
              ${./tests}/record_sends.cc $mt/kvio.cc -o sends
          '';
          installPhase = ''
            ./sends
            ${pkgs.python3}/bin/python3 -B ${./tests}/record_linux.py ${finalAttrs.finalPackage}/bin/mtd > $out
          '';
        };
      } // pkgs.lib.optionalAttrs (backend == "epoll_uring") {
        # mtd's completion paths on loopback: split requests, short sends, more connections than its
        # fixed-file slots, answers that outgrow its output buffer, and a full submission queue:
        # nix build .#benchmarks.masstree.epoll_uring.tests.loopback
        tests.loopback = pkgs.runCommand "masstree-epoll_uring-loopback"
          { nativeBuildInputs = [ pkgs.python3 pkgs.stdenv.cc ]; } ''
          cc -shared -fPIC -Wall -Wextra -Werror -o sndbuf.so ${./tests/sndbuf_preload.c} -ldl
          cc -shared -fPIC -Wall -Wextra -Werror -o realloc.so ${./tests/realloc_preload.c}
          cc -shared -fPIC -Wall -Wextra -Werror -o ring.so ${./tests/ring_preload.c} -ldl
          timeout 900 python3 -B ${./tests/epoll_uring_loopback.py} ${finalAttrs.finalPackage}/bin/mtd \
            "$PWD/sndbuf.so" "$PWD/realloc.so" "$PWD/ring.so"
          touch $out
        '';
      };

      NIX_ENFORCE_NO_NATIVE = 0;

      buildInputs = [
        socketMuxPkg
        pkgs.lttng-ust
        jemalloc'
        evalsync.combined
        pkgs.gperftools
        pkgs.liburing
      ];

      propagatedBuildInputs = [ socketMuxPkg ];

      nativeBuildInputs = with pkgs; [
        pkg-config
        bash
        cmake
        ninja
      ];

      configurePhase = ''
        cmake -S . -B build -G Ninja -DCMAKE_BUILD_TYPE=${build_type} ${profilingArgs} ${tracepointArgs}${recordArgs} ${sanitizerArgs} -DCMAKE_INSTALL_PREFIX=$out
      '';

      buildPhase = ''
        cmake --build build -j$NIX_BUILD_CORES
      '' + pkgs.lib.optionalString (!profiling) ''
        ${libs.buildType.check { inherit record; files = [ "build/compile_commands.json" ]; }}
      '';

      installPhase = ''
        cmake --install build
      '' + pkgs.lib.optionalString local_dev ''
        mkdir -p $out/share/masstree
        cp -r build $out/share/masstree/build
        # Copy socket-mux build artifacts if available
        if [ -d "${socketMuxPkg}/share" ]; then
          cp -r ${socketMuxPkg}/share/* $out/share/
        fi
      '';
    });
in
{
  inherit makeMasstree;
  # Upstream mtd on kernel sockets (stock.nix): the linux variant's stdenv and allocator.
  stock =
    let stdenv = libs.selectStdenv { inherit build_type; }; in
    import ./stock.nix {
      inherit pkgs libs build_type stdenv;
      jemalloc = makeJemalloc { inherit stdenv build_type; };
      jemallocRecord = jemallocRecordOf build_type;
    };
  default = makeMasstree { };
  ix = makeMasstree { backend = "ix"; };
  caladan = makeMasstree { backend = "caladan"; };
  seastar = makeMasstree { backend = "seastar"; };
  vpp = makeMasstree { backend = "vpp"; };
  iip = makeMasstree { backend = "iip"; };
  fstack = makeMasstree { backend = "fstack"; };
  demikernel = makeMasstree { backend = "demikernel"; };
  mtcp = makeMasstree { backend = "mtcp"; };
  tas = makeMasstree { backend = "tas"; };
  linux = makeMasstree { backend = "linux"; };
  gvisor = makeMasstree { backend = "gvisor"; };
  ntcp = makeMasstree { backend = "ntcp"; };
  ntcp-rx-poll-window = makeMasstree { backend = "ntcp"; ntcp_rx_poll_window = true; };
  rdma = makeMasstree { backend = "rdma"; };
  lyco = makeMasstree { backend = "lyco"; };
  epoll_uring = makeMasstree { backend = "epoll_uring"; };
}
