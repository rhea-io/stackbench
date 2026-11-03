{ pkgs, libs, socket-mux }:

let
  lib = pkgs.lib;
  version = "3.2.0";
  source = pkgs.fetchurl {
    name = "haproxy-${version}.tar.gz";
    url = "https://codeload.github.com/haproxy/haproxy/tar.gz/refs/tags/v${version}";
    hash = "sha256-ZR4iuDbLhG+iLj6HeBYpr1lotOBzfVILvQANQ5EWjjo=";
  };

  # Socket-mux backends by HAProxy port status. Only network engines with a
  # socket-mux adapter that can carry a TCP proxy are ever offered.
  implementedBackends = [ "linux" ];
  plannedBackends = [ "gvisor" "tas" "vpp" "fstack" "seastar" ];
  unsupportedBackends = [ "iip" "mtcp" "ix" "demikernel" "caladan" ];
  backendStatus = backend:
    if builtins.elem backend implementedBackends then "implemented"
    else if builtins.elem backend plannedBackends then "not-implemented"
    else "unsupported";

  makeFlags = [
    "TARGET=linux-glibc"
    "CC=${pkgs.stdenv.cc.targetPrefix}cc"
    "IGNOREGIT=1"
    "USE_LIBCRYPT="
    "USE_CRYPT_H="
    "USE_SLZ="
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
    pkgs.stdenv.mkDerivation {
      pname = "haproxy-linux";
      inherit version;
      src = source;

      patches = [ ];

      inherit makeFlags;
      buildFlags = [ "haproxy" ];
      installTargets = [ "install-bin" ];
      installFlags = [ "SBINDIR=${placeholder "out"}/bin" ];
      enableParallelBuilding = true;

      postInstall = licensePostInstall;

      passthru = {
        inherit source;
        backend = "stock";
        stackbenchBackend = "stock";
      };
      meta = meta // { description = "Upstream HAProxy on Linux kernel sockets (benchmark baseline)"; };
    };

  # Owner-local descriptor tables, socket calls through socket-mux, the
  # socket-mux poller and the worker lifecycle, applied in this order.
  socketMuxPatches = [
    ./patches/01-owner-descriptor-tables.patch
    ./patches/02-socket-mux-calls.patch
    ./patches/03-owner-lifecycle.patch
  ];
  socketMuxSources = ''
    cp ${./src/net_mux.h} include/haproxy/net_mux.h
    cp ${./src/socket_mux_cfg.h} include/haproxy/socket_mux_cfg.h
    cp ${./src/net_mux.c} src/net_mux.c
    cp ${./src/ev_mux.c} src/ev_mux.c
    cp ${./src/socket_mux_cfg.c} src/socket_mux_cfg.c
  '';
  socketMuxObjs = "src/net_mux.o src/ev_mux.o src/socket_mux_cfg.o";
  # No splice (socket-mux carries no pipes) and no kernel pollers: the
  # socket-mux poller is the only one.
  socketMuxMakeFlags = makeFlags ++ [ "USE_LINUX_SPLICE=" "USE_EPOLL=" "USE_POLL=" ];
  socketMuxDefine = backend: "-DUSE_SOCKET_MUX -DUSE_${lib.toUpper backend} -DSOCKET_MUX_USE_NOTIFICATION";

  makeSocketMuxHaproxy = backend:
    let
      mux = socket-mux.makeSocketMux { inherit backend; };
    in
    pkgs.stdenv.mkDerivation {
      pname = "haproxy-socket-mux-${backend}";
      inherit version;
      src = source;
      patches = socketMuxPatches;
      postPatch = socketMuxSources;

      nativeBuildInputs = [ pkgs.pkg-config ];
      # The joined socket-mux package propagates the executor and DPDK.
      buildInputs = [ mux ];

      makeFlags = socketMuxMakeFlags;
      preBuild = ''
        makeFlagsArray+=(
          "DEFINE=${socketMuxDefine backend}"
          "EXTRA_OBJS=${socketMuxObjs}"
          "ADDLIB=-Wl,--undefined=stack_exec_backend_init -Wl,--start-group -lsocket_mux -lstack_executor -Wl,--end-group $(pkg-config --libs libdpdk) -lpthread"
        )
      '';
      buildFlags = [ "haproxy" ];
      installTargets = [ "install-bin" ];
      installFlags = [ "SBINDIR=${placeholder "out"}/bin" ];
      enableParallelBuilding = true;
      NIX_ENFORCE_NO_NATIVE = 0;

      postInstall = licensePostInstall;

      passthru = {
        inherit backend source;
        inherit (mux) backendLibs;
        stackbenchBackend = backend;
      };
      meta = meta // { description = "HAProxy running as socket-mux network owners (${backend} backend)"; };
    };

  makeHaproxy = { backend ? "linux" }:
    assert lib.assertMsg pkgs.stdenv.hostPlatform.isLinux "The HAProxy benchmark currently requires Linux";
    let status = backendStatus backend; in
    if status == "not-implemented" then
      throw "HAProxy on the '${backend}' socket-mux backend is not implemented yet (implemented: ${lib.concatStringsSep ", " implementedBackends})"
    else if status == "unsupported" then
      throw "'${backend}' is an unsupported HAProxy backend; HAProxy is never offered on ${lib.concatStringsSep ", " unsupportedBackends} or unknown backends (implemented: ${lib.concatStringsSep ", " implementedBackends}; planned: ${lib.concatStringsSep ", " plannedBackends})"
    else makeSocketMuxHaproxy backend;

  linux = makeHaproxy { };

  # SIMULATION ONLY: the same patched HAProxy linked against a hermetic
  # socket-mux double instead of an engine, with ownership assertions
  # (DEBUG_STRICT=2) enabled. Used by the contract tests only.
  wrappedLibcCalls = [
    "close" "shutdown" "bind" "connect" "listen" "accept" "accept4" "recv" "recvfrom" "recvmsg"
    "send" "sendto" "sendmsg" "setsockopt" "getsockopt" "getsockname" "getpeername" "read" "write"
    "readv" "writev" "epoll_ctl" "epoll_wait" "fcntl" "socket"
  ];
  ownerDouble = pkgs.stdenv.mkDerivation {
    pname = "haproxy-socket-mux-owner-double";
    inherit version;
    src = source;
    patches = socketMuxPatches;
    postPatch = socketMuxSources + ''
      cp ${./tests/owner_double.c} src/owner_double.c
    '';
    # headers only: the double replaces every socket-mux and executor symbol
    buildInputs = [ (socket-mux.makeSocketMux { backend = "linux"; }) ];
    makeFlags = socketMuxMakeFlags;
    preBuild = ''
      makeFlagsArray+=(
        "DEFINE=${socketMuxDefine "linux"}"
        "DEBUG=-DDEBUG_STRICT=2"
        "EXTRA_OBJS=${socketMuxObjs} src/owner_double.o"
        "ADDLIB=${lib.concatMapStringsSep " " (call: "-Wl,--wrap=${call}") wrappedLibcCalls} -lpthread"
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

  patchProbe = stock.overrideAttrs (old: {
    pname = "haproxy-source-patch-probe";
    patches = old.patches ++ [ ./tests/fixtures/source-probe.patch ];
    buildPhase = ''
      runHook preBuild
      grep -Fx '/* stackbench patch probe: transport */' src/proto_tcp.c
      grep -Fx '/* stackbench patch probe: poller */' src/ev_epoll.c
      grep -Fx '/* stackbench patch probe: worker */' src/mworker.c
      runHook postBuild
    '';
    installPhase = ''touch "$out"'';
    postInstall = "";
  });

  evaluates = backend: (builtins.tryEval (makeHaproxy { inherit backend; }).drvPath).success;
  backendChecks =
    assert (makeHaproxy { }).drvPath == linux.drvPath;
    assert (makeHaproxy { backend = "linux"; }).drvPath == linux.drvPath;
    assert linux.drvPath != stock.drvPath;
    assert lib.all (backend: backendStatus backend == "not-implemented" && !(evaluates backend)) plannedBackends;
    assert lib.all (backend: backendStatus backend == "unsupported" && !(evaluates backend)) (unsupportedBackends ++ [ "unknown" "lyco" "epoll_uring" ]);
    lib.concatMapStringsSep "\n" (backend: "${backend}: ${backendStatus backend}, evaluates=${lib.boolToString (evaluates backend)}")
      (implementedBackends ++ plannedBackends ++ unsupportedBackends ++ [ "unknown" ]);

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
    patches = patchProbe;
    contracts = pkgs.runCommand "haproxy-socket-mux-contracts" {
      nativeBuildInputs = [ pkgs.python3 pkgs.coreutils ];
    } ''
      echo "AC-8 backend evaluation (makeHaproxy):"
      printf '%s\n' ${lib.escapeShellArg backendChecks}
      timeout 600 python3 -B ${./tests/contracts.py} ownership ${ownerDouble}/bin/haproxy
      timeout 300 python3 -B ${./tests/contracts.py} smoke ${linux}/bin/haproxy
      timeout 300 python3 -B ${./tests/contracts.py} reject ${linux}/bin/haproxy
      touch "$out"
    '';
  };
in
{
  inherit linux stock source makeHaproxy tests ownerDouble;
  default = linux;
}
