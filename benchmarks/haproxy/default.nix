# build_type: the type of HAProxy and every socket-mux build (libs.buildType).
{ pkgs, libs, evalsync, socket-mux, build_type ? "Release" }:

let
  lib = pkgs.lib;
  # HAProxy's Makefile: OPT_CFLAGS (-O2) and ARCH_FLAGS (-g) are the build type's.
  makefileFlags = "HAProxy's Makefile with OPT_CFLAGS=${libs.buildType.opt build_type} ARCH_FLAGS=${lib.optionalString (libs.buildType.debug build_type) "-g"}";
  record = libs.buildType.follows {
    checked = true;
    inherit build_type;
    source = "${makefileFlags}, CMAKE_BUILD_TYPE=${build_type} for the link";
  };
  # Stock links with its Makefile; its compile commands (bear) are checked.
  stockRecord = libs.buildType.follows {
    checked = true;
    inherit build_type;
    source = "${makefileFlags}, linked by the Makefile (stock)";
  };
  # The objects' flags, as `make opts` prints them, against the record.
  checkCopts = ''
    COPTS="$COPTS" ${pkgs.python3}/bin/python3 -I -c 'import json, os; json.dump([dict(file="haproxy objects (make opts COPTS)", command="cc " + os.environ["COPTS"])], open("copts-commands.json", "w"))'
    ${libs.buildType.check { inherit record; files = [ "copts-commands.json" ]; }}
  '';
  version = "3.2.0";
  # The release vendored in upstream/ (upstream.json), with our changes for the
  # socket-mux variants; `source` is its pristine tree, which stock builds.
  upstream =
    let sources = (lib.importJSON ./upstream.json).sources; in
    assert lib.assertMsg (map (s: s.dir) sources == [ "upstream" ]) "benchmarks/haproxy/upstream.json: one source, upstream/";
    builtins.head sources;
  source = libs.fetchUpstream upstream;

  # Socket-mux backends by HAProxy port status. Only network engines with a
  # socket-mux adapter that can carry a TCP proxy are ever offered.
  implementedBackends = [ "linux" "gvisor" "tas" "vpp" "fstack" "seastar" "mtcp" "ix" "demikernel" "caladan" "ntcp" ];
  unsupportedBackends = [ "iip" ];
  # as Knot builds them; ntcp builds with GCC only (stacks/ntcp)
  gccBackends = [ "fstack" "ix" "demikernel" "caladan" "ntcp" ];
  backendStatus = backend:
    if builtins.elem backend implementedBackends then "implemented" else "unsupported";

  makeFlags = [
    "TARGET=linux-glibc"
    "CC=${pkgs.stdenv.cc.targetPrefix}cc"
    "IGNOREGIT=1"
    "USE_LIBCRYPT="
    "USE_CRYPT_H="
    "USE_SLZ="
    "OPT_CFLAGS=${libs.buildType.opt build_type}"
    "ARCH_FLAGS=${lib.optionalString (libs.buildType.debug build_type) "-g"}"
  ];
  meta = {
    homepage = "https://www.haproxy.org/";
    license = with lib.licenses; [ gpl2Plus lgpl21Only mit bsd2 ];
    platforms = lib.platforms.linux;
    mainProgram = "haproxy";
  };
  licensePostInstall = ''
    mkdir -p "$out/share/licenses/haproxy/upstream-source"
    cp LICENSE doc/gpl.txt doc/lgpl.txt "$out/share/licenses/haproxy/"
    # The source and headers contain additional MIT and BSD copyright and
    # permission notices; retain them verbatim alongside the license texts.
    find src include -type f \( -name '*.c' -o -name '*.h' \) \
      -exec cp --parents -t "$out/share/licenses/haproxy/upstream-source" {} +
  '';

  # Upstream HAProxy on kernel sockets, without any patch: the reference for
  # the baseline suite.
  stock =
    assert lib.assertMsg pkgs.stdenv.hostPlatform.isLinux "The HAProxy benchmark currently requires Linux";
    (libs.native.stdenv pkgs.stdenv).mkDerivation {
      pname = "haproxy-linux";
      inherit version;
      src = source;

      patches = [ ];

      nativeBuildInputs = [ pkgs.bear ];
      inherit makeFlags;
      buildFlags = [ "haproxy" ];
      # The default build phase's make, its compile commands recorded and
      # checked against the record.
      buildPhase = ''
        runHook preBuild
        local flagsArray=(-j$NIX_BUILD_CORES SHELL="$SHELL")
        concatTo flagsArray makeFlags makeFlagsArray buildFlags buildFlagsArray
        bear --output compile_commands.json -- make "''${flagsArray[@]}"
        ${libs.buildType.check { record = stockRecord; }}
        runHook postBuild
      '';
      installTargets = [ "install-bin" ];
      installFlags = [ "SBINDIR=${placeholder "out"}/bin" ];
      enableParallelBuilding = true;

      postInstall = licensePostInstall;
      dontStrip = stockRecord.debug;

      passthru = {
        inherit source;
        backend = "stock";
        stackbenchBackend = "stock";
        stackbenchBuild = stockRecord;
        stackbenchVariantBuild = libs.buildType.variant { inherit build_type; layers.app = stockRecord; };
      };
      meta = meta // { description = "Upstream HAProxy on Linux kernel sockets (benchmark baseline)"; };
    };

  # Our objects, which HAProxy's Makefile doesn't list: the socket-mux glue,
  # its poller and the configuration restrictions (upstream/src).
  socketMuxObjs = "src/net_mux.o src/ev_mux.o src/socket_mux_cfg.o";
  # No splice (socket-mux carries no pipes) and no kernel pollers: the
  # socket-mux poller is the only one.
  socketMuxMakeFlags = makeFlags ++ [ "USE_LINUX_SPLICE=" "USE_EPOLL=" "USE_POLL=" ];
  socketMuxDefine = backend: "-DUSE_SOCKET_MUX -DUSE_${lib.toUpper backend} -DSOCKET_MUX_USE_NOTIFICATION";

  # The F-Stack and Demikernel network-owner limit, as reported by the
  # validator.
  fstackOwnerRule = "'nbthread' above 1 (the number of network owners this backend runs)";
  # The owner identity check and the shard count rule of Seastar owners, as
  # reported.
  seastarOwnerRule = "[socket-mux:owner-identity]";
  seastarShardRule = "a number of Seastar shards ('--smp', every CPU by default) other than 'nbthread'";
  # The mTCP core count rule, as reported.
  mtcpCoreRule = "a number of mTCP cores ('num_cores' of the mTCP configuration) other than 'nbthread'";
  # The owner identity check of Caladan owners, each with a native
  # thread-local storage block of its own, as reported.
  caladanOwnerRule = "runs without a native thread-local storage block of its own";
  # Known deviations of a backend from Linux socket behaviour, each printed at
  # startup as [socket-mux:<id>] and listed in share/haproxy/build.json.
  # fin-for-reset: abortive closes (SO_LINGER {1,0}) end with an orderly FIN,
  # the engine having no operation sending a reset.
  knownDeviations = backend: lib.optional (builtins.elem backend [ "vpp" "seastar" ]) "fin-for-reset";

  # HAProxy's Makefile compiles everything with the socket-mux flags; the
  # final link (link/CMakeLists.txt) takes the backend libraries and link
  # options from the socket-mux package, as Knot and SPDK do. <define> adds
  # macros to test builds.
  makeSocketMuxHaproxy = { backend, compiler, define ? "", pname ? "haproxy-socket-mux-${backend}" }:
    let
      stdenv = libs.selectStdenv { inherit compiler build_type; };
      mux = socket-mux.makeSocketMux ({
        inherit backend compiler build_type;
        # as Knot: Seastar's allocator stays private to Seastar and its
        # adapter, HAProxy keeps the C library's
        seastarPrivateAllocator = backend == "seastar";
      } // lib.optionalAttrs (backend == "ix") {
        # The half-close cases declare tests/stacks' HALF_CLOSED_RECLAIMED
        # (tests/benchmarks/haproxy/host.py), which IX meets only with its
        # FIN_WAIT_2 timeout at stacks.HALF_CLOSED_SECONDS, 1 s, a
        # compile-time constant (tests/stacks/native.py REQUIRED_SETTINGS).
        ix_tcp_fin_wait_timeout_ms = 1000;
      });
      # Seastar and Caladan workers run behind the executor's libc wrappers
      # (the ordinary ones, link/CMakeLists.txt), which need every HAProxy
      # object compiled with the executor's worker options (no builtins for
      # the wrapped functions); the link checks them against the executor's.
      managedWorkers = backend == "seastar" || backend == "caladan";
      # Caladan's runtime defines a process-global cpu_map (libruntime.a,
      # kthread.c), as HAProxy does (src/cpu_topo.c): HAProxy's own one is
      # renamed, in every HAProxy object alike.
      symbolDefines = lib.optionalString (backend == "caladan") " -Dcpu_map=haproxy_cpu_map";
      # Older stacks expose their actual DPDK as an input rather than passthru.
      # Select by the mux's DPDK identity, including backend-specific options.
      nativeDpdkInputs = lib.unique (lib.filter
        (dep: lib.isDerivation dep && lib.getName dep == lib.getName mux.custom_dpdk)
        ((mux.backendLibs.buildInputs or [ ]) ++ (mux.backendLibs.propagatedBuildInputs or [ ])));
      custom_dpdk =
        if mux.backendLibs ? dpdk then mux.backendLibs.dpdk
        else if nativeDpdkInputs == [ ] then mux.custom_dpdk
        else assert builtins.length nativeDpdkInputs == 1; builtins.head nativeDpdkInputs;
      # schema 2, as Knot's: upstream.json's hash as is (schema 1 carried a
      # release_sha256 instead)
      buildInfo = {
        schema_version = 2;
        inherit backend version;
        upstream_hash = upstream.hash;
        backendLibs = if backend == "linux" then null else toString mux.backendLibs;
        custom_dpdk = toString custom_dpdk;
        known_deviations = knownDeviations backend;
      };
    in
    stdenv.mkDerivation {
      inherit pname version;
      src = ./upstream;

      nativeBuildInputs = [ pkgs.cmake pkgs.pkg-config ] ++ lib.optional (backend == "seastar") pkgs.python3;
      dontUseCmakeConfigure = true;
      # The joined socket-mux package propagates the executor and DPDK.
      buildInputs = [ mux evalsync.cpp ];

      makeFlags = socketMuxMakeFlags;
      preBuild = lib.optionalString managedWorkers ''
        cmake -S ${../worker-cflags} -B worker-cflags
      '' + ''
        makeFlagsArray+=(
          "DEFINE=${socketMuxDefine backend}${symbolDefines}${lib.optionalString (define != "") " ${define}"}"
          "EXTRA_OBJS=${socketMuxObjs}"${lib.optionalString managedWorkers " \"CFLAGS=$(<worker-cflags/worker-cflags)\""}
        )
      '';
      buildPhase = ''
        runHook preBuild
        local flagsArray=(-j$NIX_BUILD_CORES SHELL=$SHELL)
        concatTo flagsArray makeFlags makeFlagsArray
        # every object, without HAProxy's own final link
        make "''${flagsArray[@]}" LD=true haproxy
        eval "$(make -s "''${flagsArray[@]}" opts | grep -E '^(COPTS|LDOPTS|OPTIONS_OBJS|OBJS)=')"
        ${checkCopts}
        cmake -S ${./link} -B link -DCMAKE_BUILD_TYPE=${build_type} \
          -DHAPROXY_BACKEND=${backend} -DHAPROXY_SOURCE_DIR="$PWD" \
          -DHAPROXY_OBJS="$OPTIONS_OBJS $OBJS" -DHAPROXY_LDOPTS="$LDOPTS" -DHAPROXY_COPTS="$COPTS"
        cmake --build link -j$NIX_BUILD_CORES
        runHook postBuild
      '';
      installPhase = ''
        runHook preInstall
        install -Dm755 link/haproxy "$out/bin/haproxy"
        mkdir -p "$out/share/haproxy"
        printf '%s\n' ${lib.escapeShellArg (builtins.toJSON buildInfo)} > "$out/share/haproxy/build.json"
        runHook postInstall
      '';
      NIX_ENFORCE_NO_NATIVE = 0;
      # as Knot
      dontStrip = backend == "ix" || record.debug;

      postInstall = licensePostInstall + lib.concatMapStrings
        (deviation: ''
          # known deviation, reported at startup
          grep -qaF ${lib.escapeShellArg "[socket-mux:${deviation}]"} "$out/bin/haproxy"
        '')
        (knownDeviations backend) + lib.optionalString (backend == "fstack" || backend == "demikernel") ''
        # the ${backend} build runs exactly one network owner
        grep -qaF ${lib.escapeShellArg fstackOwnerRule} "$out/bin/haproxy"
      '' + lib.optionalString (backend == "mtcp") ''
        # the configuration runs one owner per mTCP core
        grep -qaF ${lib.escapeShellArg mtcpCoreRule} "$out/bin/haproxy"
      '' + lib.optionalString (backend == "caladan") ''
        # owners check that each one runs on a native thread-local
        # storage block of its own
        grep -qaF ${lib.escapeShellArg seastarOwnerRule} "$out/bin/haproxy"
        grep -qaF ${lib.escapeShellArg caladanOwnerRule} "$out/bin/haproxy"
      '' + lib.optionalString (backend == "seastar") ''
        # glibc allocation for HAProxy, Seastar's allocator private, the
        # executor's libc wrappers linked (static inspection, nothing runs)
        python3 -I ${./tests/check_allocator.py} "$out/bin/haproxy" src/*.o --private-seastar ${mux.backendLibs}
        # owners check that each one is the worker of its own shard, and
        # the configuration that there is one owner per shard
        grep -qaF ${lib.escapeShellArg seastarOwnerRule} "$out/bin/haproxy"
        grep -qaF ${lib.escapeShellArg seastarShardRule} "$out/bin/haproxy"
      '';

      passthru = {
        inherit backend source custom_dpdk;
        inherit (mux) backendLibs;
        knownDeviations = knownDeviations backend;
        stackbenchBackend = backend;
        stackbenchBuild = record;
        stackbenchVariantBuild = libs.buildType.variant {
          inherit build_type;
          layers = mux.stackbenchLayers // {
            app = record;
            dpdk = libs.buildType.recordOf custom_dpdk;
          };
        };
      };
      meta = meta // { description = "HAProxy running as socket-mux network owners (${backend} backend)"; };
    };

  makeHaproxy = { backend ? "linux", compiler ? (if backend == "seastar" then "clang" else "gcc") }:
    assert lib.assertMsg pkgs.stdenv.hostPlatform.isLinux "The HAProxy benchmark currently requires Linux";
    if backendStatus backend == "unsupported" then
      throw "'${backend}' is an unsupported HAProxy backend; HAProxy is never offered on ${lib.concatStringsSep ", " unsupportedBackends} or unknown backends (implemented: ${lib.concatStringsSep ", " implementedBackends})"
    else
      assert lib.assertMsg (compiler == "gcc" || !(builtins.elem backend gccBackends)) "HAProxy on ${backend} requires GCC";
      makeSocketMuxHaproxy { inherit backend compiler; };

  variants = lib.genAttrs implementedBackends (backend: makeHaproxy { inherit backend; });
  linux = variants.linux;

  # TEST BUILD: the Linux variant with the F-Stack and Demikernel
  # network-owner limit, so that the rule runs where neither can (contracts
  # "owners"). It reports how the controller entry and the executor returned.
  ownerLimitProbe = makeSocketMuxHaproxy {
    backend = "linux";
    compiler = "gcc";
    define = "-DSOCKET_MUX_MAX_OWNERS=1 -DNET_MUX_TEST_REPORT_EXIT";
    pname = "haproxy-socket-mux-linux-owner-limit-probe";
  };

  # TEST BUILD: the Linux variant with the mTCP core count rule for a
  # simulated configuration of two cores, so that the rule runs where mTCP
  # cannot (contracts "cores"). It reports how the controller entry and the
  # executor returned.
  mtcpCoreProbe = makeSocketMuxHaproxy {
    backend = "linux";
    compiler = "gcc";
    define = "-DNET_MUX_TEST_MTCP_CORES=2 -DNET_MUX_TEST_REPORT_EXIT";
    pname = "haproxy-socket-mux-linux-mtcp-core-probe";
  };

  # TEST BUILD: the Linux variant whose owners reserve their descriptor tables
  # for INT_MAX values, as on gVisor, so that the reservation, its lazy commit
  # and its release run where gVisor cannot (contracts "reservation").
  reservationProbe = makeSocketMuxHaproxy {
    backend = "linux";
    compiler = "gcc";
    define = "-DNET_MUX_TEST_FD_LIMIT=INT_MAX";
    pname = "haproxy-socket-mux-linux-reservation-probe";
  };

  # TEST BUILD: the Linux variant whose owner 1 reports that it runs on
  # another shard, so that the abort of a Seastar owner which is not the
  # worker of its own shard runs where Seastar cannot (tests.linux).
  ownerIdentityProbe = makeSocketMuxHaproxy {
    backend = "linux";
    compiler = "gcc";
    define = "-DNET_MUX_TEST_OWNER_MISMATCH=1";
    pname = "haproxy-socket-mux-linux-owner-identity-probe";
  };

  # TEST BUILD: the Linux variant whose owner 1, once it reported ready and
  # served until its stop, fails as an engine's worker teardown may (that of
  # the Linux engine never does), so that the controller's evalsync abort
  # after the measurement started runs where no engine fails (tests.linux).
  # It reports the join, the process's TCP sockets then, and how the
  # controller entry and the executor returned.
  ownerFailureProbe = makeSocketMuxHaproxy {
    backend = "linux";
    compiler = "gcc";
    define = "-DNET_MUX_TEST_OWNER_FAILURE=1 -DNET_MUX_TEST_REPORT_EXIT";
    pname = "haproxy-socket-mux-linux-owner-failure-probe";
  };

  # SIMULATION ONLY: the same patched HAProxy linked against a hermetic
  # socket-mux double instead of an engine, with ownership assertions
  # (DEBUG_STRICT=2) enabled. Used by the contract tests only. TEST OVERRIDES
  # exist for this build alone: the owners' descriptor range is the double's
  # handle range (tables indexed from a non-zero base, as on VPP), the
  # implicit HTTP/2 upgrade stays enabled, being the only path to
  # sock_drain(), the shard count rule of Seastar builds runs against the
  # double's simulated shards, the fin-for-reset notice of VPP and Seastar
  # builds is printed, and the controller entry's return is reported.
  wrappedLibcCalls = [
    "close"
    "shutdown"
    "bind"
    "connect"
    "listen"
    "accept"
    "accept4"
    "recv"
    "recvfrom"
    "recvmsg"
    "send"
    "sendto"
    "sendmsg"
    "setsockopt"
    "getsockopt"
    "getsockname"
    "getpeername"
    "read"
    "write"
    "readv"
    "writev"
    "epoll_ctl"
    "epoll_wait"
    "fcntl"
    "socket"
  ];
  ownerDouble = (libs.native.stdenv pkgs.stdenv).mkDerivation {
    pname = "haproxy-socket-mux-owner-double";
    inherit version;
    src = ./upstream;
    postPatch = ''
      cp ${./tests/owner_double.c} src/owner_double.c
    '';
    # socket-mux headers only: the double replaces every socket-mux and
    # executor symbol
    buildInputs = [ (socket-mux.makeSocketMux { backend = "linux"; }) evalsync.cpp ];
    makeFlags = socketMuxMakeFlags;
    preBuild = ''
      makeFlagsArray+=(
        "DEFINE=${socketMuxDefine "linux"} -DNET_MUX_TEST_FD_RANGE=haptest_fd_range -DSOCKET_MUX_TEST_KEEP_H2_UPGRADE -DNET_MUX_TEST_SHARDS -DSOCKET_MUX_TEST_FIN_FOR_RESET -DNET_MUX_TEST_REPORT_EXIT"
        "DEBUG=-DDEBUG_STRICT=2"
        "EXTRA_OBJS=${socketMuxObjs} src/owner_double.o"
        "ADDLIB=${lib.concatMapStringsSep " " (call: "-Wl,--wrap=${call}") wrappedLibcCalls} -levalsync -lpthread"
      )
    '';
    buildFlags = [ "haproxy" ];
    installPhase = ''
      runHook preInstall
      install -Dm755 haproxy "$out/bin/haproxy"
      runHook postInstall
    '';
    enableParallelBuilding = true;
    meta = meta // { description = "SIMULATION: patched HAProxy on a socket-mux test double"; };
  };

  evaluates = backend: (builtins.tryEval (makeHaproxy { inherit backend; }).drvPath).success;
  backendChecks =
    assert (makeHaproxy { }).drvPath == linux.drvPath;
    assert linux.drvPath != stock.drvPath;
    assert lib.all
      (backend: backendStatus backend == "implemented"
        && (makeHaproxy { inherit backend; }).drvPath == variants.${backend}.drvPath
        && variants.${backend}.backend == backend)
      implementedBackends;
    assert lib.all (backend: !(builtins.tryEval (makeHaproxy { inherit backend; compiler = "clang"; }).drvPath).success)
      gccBackends;
    # Seastar as Knot builds it: clang and Seastar's private allocator
    assert (makeHaproxy { backend = "seastar"; compiler = "clang"; }).drvPath == variants.seastar.drvPath;
    assert builtins.elem "-DSeastar_PRIVATE_ALLOCATOR=ON" variants.seastar.backendLibs.cmakeFlags;
    # resets downgraded to FINs on VPP and Seastar only
    assert lib.all
      (backend: variants.${backend}.knownDeviations
        == (if backend == "vpp" || backend == "seastar" then [ "fin-for-reset" ] else [ ]))
      implementedBackends;
    assert lib.all (backend: backendStatus backend == "unsupported" && !(evaluates backend)) (unsupportedBackends ++ [ "unknown" "lyco" "epoll_uring" ]);
    lib.concatMapStringsSep "\n" (backend: "${backend}: ${backendStatus backend}, evaluates=${lib.boolToString (evaluates backend)}")
      (implementedBackends ++ unsupportedBackends ++ [ "unknown" ]);

  tests = {
    baseline = pkgs.runCommand "haproxy-linux-baseline" { } ''
      ${pkgs.python3}/bin/python3 ${./tests/baseline.py} ${stock}/bin/haproxy
      touch "$out"
    '';
    sanity = pkgs.runCommand "haproxy-linux-sanity" { } ''
      bash ${./tests/sanity.sh} ${stock}/bin/haproxy ${./tests/fixtures}
      touch "$out"
    '';
    factory = builtins.seq backendChecks (pkgs.runCommand "haproxy-factory-sanity" { } ''touch "$out"'');
    contracts = pkgs.runCommand "haproxy-socket-mux-contracts"
      {
        nativeBuildInputs = [ pkgs.python3 pkgs.coreutils ];
      } ''
      echo "AC-8 backend evaluation (makeHaproxy):"
      printf '%s\n' ${lib.escapeShellArg backendChecks}
      echo "mtcp, ix, demikernel, caladan and ntcp cannot run in the Nix sandbox: their evidence here is their build"
      echo "and the TEST BUILD probes of their owner rules below, not real traffic."
      timeout 600 python3 -B ${./tests/contracts.py} ownership ${ownerDouble}/bin/haproxy
      timeout 300 python3 -B ${./tests/contracts.py} smoke ${linux}/bin/haproxy
      timeout 120 python3 -B ${./tests/contracts.py} h2 ${linux}/bin/haproxy ${stock}/bin/haproxy
      timeout 300 python3 -B ${./tests/contracts.py} reject ${linux}/bin/haproxy
      timeout 120 python3 -B ${./tests/contracts.py} owners ${ownerLimitProbe}/bin/haproxy ${lib.escapeShellArg fstackOwnerRule}
      timeout 120 python3 -B ${./tests/contracts.py} cores ${mtcpCoreProbe}/bin/haproxy ${lib.escapeShellArg mtcpCoreRule} 2
      timeout 300 python3 -B ${./tests/contracts.py} reservation ${reservationProbe}/bin/haproxy
      touch "$out"
    '';
    # Real Linux socket-mux variant with evalsync coordination; the gVisor
    # and Seastar builds only show their engine refusing to start without a
    # device, the identity probe a refused owner and the failure probe the
    # abort reported once an owner failed after the measurement started
    # (TEST BUILDS).
    linux = pkgs.runCommand "haproxy-linux-runtime"
      {
        nativeBuildInputs = [ pkgs.coreutils ];
      } ''
      timeout 900 ${evalsync.python}/bin/python -B ${./tests}/linux.py ${linux}/bin/haproxy \
        --gvisor ${variants.gvisor}/bin/haproxy \
        --seastar ${variants.seastar}/bin/haproxy \
        --owner-identity-probe ${ownerIdentityProbe}/bin/haproxy \
        --owner-failure-probe ${ownerFailureProbe}/bin/haproxy
      touch "$out"
    '';
  };
in
variants // {
  inherit stock source makeHaproxy tests ownerDouble ownerLimitProbe mtcpCoreProbe reservationProbe
    ownerIdentityProbe ownerFailureProbe;
  default = linux;
}
