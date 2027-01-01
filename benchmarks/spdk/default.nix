# build_type: the type of every build of this set without one of its own (libs.buildType).
{ pkgs, libs, evalsync, socket-mux, build_type ? "Release" }:
let
  defaultBuildType = build_type;

  makeSpdk =
    { profiling ? false
    , tracepoint ? false
    , sanitizer ? ""
    , build_type ? defaultBuildType
    , backend ? "linux"
    , compiler ? libs.compiler
    , local_dev ? false
      # Record each PDU (spdk/pdu_record.h), beside the stack and its adapter with the recorder (frameworks/record) or
      # ntcp with its own.
    , latency_record ? false
    }:
    let
      stdenv = libs.selectStdenv { inherit compiler profiling build_type sanitizer; };
      poll_record = latency_record && backend != "ntcp";
      socketMuxPkg = socket-mux.makeSocketMux {
        inherit profiling tracepoint sanitizer build_type backend compiler local_dev poll_record;
        ntcp_poll_record = latency_record && backend == "ntcp";
      };
      nativeBatch = builtins.elem backend [ "iip" "fstack" "demikernel" ];
      nativeExecution = nativeBatch || builtins.elem backend [ "vpp" "gvisor" ];
      greenExecution = socketMuxPkg.requiresWorkerExecution && !nativeExecution;
      dpdk = socketMuxPkg.custom_dpdk;
      # ntcp's shim links its DPDK 26.03 whole (ntcp-mux.pc, every library in
      # --whole-archive): SPDK builds against that DPDK and links none of its own.
      dpdkFromStack = backend == "ntcp";
      # Older stacks expose their actual DPDK as an input rather than passthru
      # (as Knot, HAProxy, Manticore and Masstree select it).
      nativeDpdkInputs = pkgs.lib.unique (pkgs.lib.filter
        (dep: pkgs.lib.isDerivation dep && pkgs.lib.getName dep == pkgs.lib.getName socketMuxPkg.custom_dpdk)
        ((socketMuxPkg.backendLibs.buildInputs or [ ]) ++ (socketMuxPkg.backendLibs.propagatedBuildInputs or [ ])));
      custom_dpdk =
        if socketMuxPkg.backendLibs ? dpdk then socketMuxPkg.backendLibs.dpdk
        else if nativeDpdkInputs == [ ] then socketMuxPkg.custom_dpdk
        else assert builtins.length nativeDpdkInputs == 1; builtins.head nativeDpdkInputs;
      record = libs.buildType.follows {
        inherit build_type profiling;
        source = "CMAKE_BUILD_TYPE=${build_type}, CMake's flags of the type (benchmarks/spdk)";
      };
      # SPDK's mk/spdk.common.mk compiles -g always, -O0 with --enable-debug and
      # otherwise -O3 (its own -O2, raised in the spdk derivation's postPatch).
      spdkRecord = libs.buildType.fixed {
        opt = if pkgs.lib.toLower build_type == "debug" then "-O0" else "-O3";
        debug = true;
        source = "SPDK v23.05 mk/spdk.common.mk (-g, -O3 without --enable-debug: its -O2 raised), unstripped";
      };
      spdk = stdenv.mkDerivation {
        pname = "spdk";
        version = "23.05";
        # SPDK v23.05 and its isa-l submodule, vendored (upstream.json) with our changes;
        # the backend's execution and DPDK switches are configure flags (below).
        src = pkgs.lib.cleanSource ./upstream;
        NIX_ENFORCE_NO_NATIVE = 0;
        # ntcp's DPDK is static only: its libdpdk.pc requires (Requires.private) and
        # links the libraries the shim's own build has (stacks/ntcp dpdkStaticDeps).
        buildInputs = with pkgs; [ cunit dpdk libbsd numactl ncurses ]
          ++ pkgs.lib.optionals dpdkFromStack socketMuxPkg.backendLibs.buildInputs;
        propagatedBuildInputs = with pkgs; [ libuuid openssl liburing libaio ];
        nativeBuildInputs = with pkgs; [ git yasm pkg-config python3 ];
        dontStrip = true;
        # The build rule's -O3 for SPDK's -O2, and the native CPU's AVX-512: SPDK's
        # -mno-avx512f (upstream 1318b3e4, for Valgrind) beats the wrapper's -march.
        # The build rule has hardening off: SPDK's own -fstack-protector and
        # _FORTIFY_SOURCE=2 go (deps/libs/native's wrapper hook fails a compile with them).
        postPatch = "patchShebangs .\n" + ''
          substituteInPlace mk/spdk.common.mk \
            --replace-fail "COMMON_CFLAGS += -DNDEBUG -O2" "COMMON_CFLAGS += -DNDEBUG -O3" \
            --replace-fail "COMMON_CFLAGS += -mno-avx512f" "" \
            --replace-fail "COMMON_CFLAGS += -fstack-protector" "" \
            --replace-fail "COMMON_CFLAGS += -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=2" ""
        '' + pkgs.lib.optionalString (compiler == "clang") ''
          substituteInPlace mk/spdk.common.mk --replace-fail " -fno-shrink-wrap" ""
        '';
        enableParallelBuilding = true;
        configureFlags = [ "--with-dpdk=${dpdk}" "--disable-unit-tests" ]
          ++ pkgs.lib.optional (pkgs.lib.toLower build_type == "debug") "--enable-debug"
          ++ pkgs.lib.optional profiling "--enable-profiling"
          ++ pkgs.lib.optional (sanitizer == "address") "--enable-asan"
          ++ pkgs.lib.optional (sanitizer == "undefined") "--enable-ubsan"
          ++ pkgs.lib.optional (sanitizer == "thread") "--enable-tsan"
          ++ pkgs.lib.optional greenExecution "--enable-worker-execution"
          ++ pkgs.lib.optional nativeExecution "--enable-native-execution"
          ++ pkgs.lib.optional (dpdk.stackbenchDpdk.version == "26.03") "--enable-dpdk-26-03"
          ++ pkgs.lib.optional latency_record "--enable-pdu-record";
      };
    in
    stdenv.mkDerivation (finalAttrs: {
      pname = "spdk-userspace-${backend}" + pkgs.lib.optionalString latency_record "-record";
      version = "0.0.1";
      # Without the vendored SPDK tree (only the spdk derivation builds it) and
      # stock's patches (stock.nix).
      src = pkgs.lib.cleanSourceWith {
        src = libs.sourceOf ./.;
        filter = path: type: path != toString ./upstream && path != toString ./upstream.json
          && path != toString ./patches;
      };
      dontStrip = backend == "ix" || record.debug;
      stackbenchBackend = backend;
      socketMuxPkgs = socketMuxPkg;
      # The stack's runtime libraries and DPDK, which the guest needs beside the target.
      passthru = {
        inherit spdk backend custom_dpdk;
        inherit (socketMuxPkg) backendLibs;
        stackbenchBuild = record;
        stackbenchVariantBuild = libs.buildType.variant {
          inherit build_type;
          layers = socketMuxPkg.stackbenchLayers // {
            app = record;
            spdk = spdkRecord;
            dpdk = libs.buildType.recordOf dpdk;
          };
        };
      } // pkgs.lib.optionalAttrs (backend == "ntcp") {
        # Two reactors' utcp sockets over ntcp's in-process loopback-pair link,
        # each ending its owner, then mux_fini (tests/ntcp_owners.c); no NIC, no EAL:
        # nix build .#benchmarks.spdk.ntcp.tests.loopback
        tests.loopback = finalAttrs.finalPackage.overrideAttrs (old: {
          pname = "${old.pname}-loopback";
          doCheck = true;
          checkPhase = "ctest --output-on-failure --no-tests=error --verbose";
        });
      } // pkgs.lib.optionalAttrs (backend == "caladan") {
        # SIMULATED: utcp on doubles of socket-mux never leaves the NIC's queue
        # alone for longer than it lasts (tests/receive_between.c); no NIC, no EAL:
        # nix build .#benchmarks.spdk.caladan.tests.receive-between
        tests.receive-between = finalAttrs.finalPackage.overrideAttrs (old: {
          pname = "${old.pname}-receive-between";
          doCheck = true;
          checkPhase = "ctest --output-on-failure --no-tests=error --verbose --tests-regex '^receive-between$'";
        });
      };
      NIX_ENFORCE_NO_NATIVE = 0;
      buildInputs = [ pkgs.openssl spdk evalsync.cpp socketMuxPkg ];
      propagatedBuildInputs = [ socketMuxPkg.custom_dpdk spdk ];
      nativeBuildInputs = with pkgs; [ pkg-config bash cmake ninja ];
      cmakeFlags = [
        "-DCMAKE_BUILD_TYPE=${build_type}"
        "-DPROFILING=${if profiling then "ON" else "OFF"}"
        "-DSANITIZER=${sanitizer}"
        "-DSPDK_WORKER_EXECUTION=${if greenExecution then "ON" else "OFF"}"
        "-DSPDK_NATIVE_EXECUTION=${if nativeExecution then "ON" else "OFF"}"
        "-DSPDK_NATIVE_BATCH=${if nativeBatch then "ON" else "OFF"}"
        "-DSPDK_DPDK_FROM_STACK=${if dpdkFromStack then "ON" else "OFF"}"
      ] ++ pkgs.lib.optional latency_record "-DSPDK_PDU_RECORD=ON"
      ++ pkgs.lib.optional poll_record "-DSPDK_SOCKET_MARKS=${pkgs.lib.fileset.toSource {
        root = ../../frameworks/record;
        fileset = ../../frameworks/record/sb_marks.h;
      }}";
      doCheck = backend == "linux";
      checkPhase = "ctest --output-on-failure";
      # The target's whole-archived SPDK modules (the Malloc bdev, posix sock)
      # and, where the stack's library links DPDK, its whole-archived mlx5 PMD.
      doInstallCheck = true;
      installCheckPhase = ''
        runHook preInstallCheck
        nm $out/bin/nvmf_tgt_userspace > target.symbols
        # (rpc_bdev_malloc_create and posix_sock_create are file-local: t.)
        grep -q ' t rpc_bdev_malloc_create$' target.symbols || { echo "nvmf_tgt_userspace has no Malloc bdev module" >&2; exit 1; }
        grep -q ' t posix_sock_create$' target.symbols || { echo "nvmf_tgt_userspace has no posix sock module" >&2; exit 1; }
      '' + pkgs.lib.optionalString (backend == "ix") ''
        # utcp ends each IX owner on its reactor (socket-mux ix.c mux_ix_worker_fini,
        # IX's ix_close_wait). No IX runtime check runs here: IX's EAL needs an ethdev.
        grep -q ' T mux_ix_worker_fini$' target.symbols || { echo "nvmf_tgt_userspace has no IX owner end" >&2; exit 1; }
        grep -q ' [TU] ix_close_wait$' target.symbols || { echo "nvmf_tgt_userspace has no ix_close_wait" >&2; exit 1; }
      '' + pkgs.lib.optionalString dpdkFromStack ''
        grep -q ' T mlx5_' target.symbols || { echo "nvmf_tgt_userspace has no mlx5 PMD" >&2; exit 1; }
        # SPDK's virtio bdev, dropped beside DPDK's net_virtio (CMakeLists.txt).
        if grep -q ' t bdev_virtio_initialize$' target.symbols; then
          echo "nvmf_tgt_userspace links SPDK's virtio bdev beside DPDK's net_virtio" >&2
          exit 1
        fi
        if readelf -d $out/bin/nvmf_tgt_userspace | grep -E 'NEEDED.*librte_'; then
          echo "nvmf_tgt_userspace needs a DPDK shared object beside the stack's static DPDK" >&2
          exit 1
        fi
      '' + ''
        runHook postInstallCheck
      '';
      postInstall = pkgs.lib.optionalString local_dev ''
        mkdir -p $out/share/spdk
        cp -r . $out/share/spdk/build
        if [ -d "${socketMuxPkg}/share" ]; then
          cp -r ${socketMuxPkg}/share/* $out/share/
        fi
      '';
    });

  linux = makeSpdk { backend = "linux"; };
in
{
  inherit makeSpdk linux;
  # Upstream's nvmf_tgt on kernel TCP, against the linux variant's SPDK build (stock.nix).
  stock = import ./stock.nix { inherit pkgs libs linux; inherit (pkgs) lib; build_type = defaultBuildType; };
  default = makeSpdk { };
  gvisor = makeSpdk { backend = "gvisor"; };
  ix = makeSpdk { backend = "ix"; };
  mtcp = makeSpdk { backend = "mtcp"; };
  tas = makeSpdk { backend = "tas"; };
  caladan = makeSpdk { backend = "caladan"; };
  seastar = makeSpdk { backend = "seastar"; };
  vpp = makeSpdk { backend = "vpp"; };
  iip = makeSpdk { backend = "iip"; };
  fstack = makeSpdk { backend = "fstack"; };
  demikernel = makeSpdk { backend = "demikernel"; };
  lyco = makeSpdk { backend = "lyco"; };
  ntcp = makeSpdk { backend = "ntcp"; };
}
