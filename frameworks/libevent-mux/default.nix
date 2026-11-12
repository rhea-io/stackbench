{ pkgs, libs, ix, mtcp, tas, caladan, seastar, stack-executor, vpp ? null, iip ? null, fstack ? null, demikernel ? null, gvisor ? null, ntcp ? null }:

let
  makeLibeventMux =
    { backend ? "linux"
    , profiling ? false
    , build_type ? "RelWithDebInfo"
    , local_dev ? false
    , sanitizer ? ""
    , compiler ? "gcc"
    }:
    let
      executor = stack-executor.makeStackExecutor {
        inherit backend profiling build_type local_dev sanitizer compiler;
      };
      raw =
        if backend == "gvisor" then
          assert gvisor != null;
          gvisor.makeGvisor { inherit profiling build_type sanitizer compiler; }
        else if backend == "ix" then ix.makeIX { inherit profiling build_type sanitizer compiler; }
        else if backend == "mtcp" then mtcp.makeMTCP { inherit profiling build_type sanitizer compiler; }
        else if backend == "tas" then tas.makeTAS { inherit profiling build_type sanitizer compiler; }
        else if backend == "caladan" then caladan.makeCaladan { inherit profiling build_type sanitizer compiler; }
        else if backend == "seastar" then seastar.makeSeastar { inherit profiling build_type sanitizer compiler; }
        else if backend == "vpp" then
          if vpp == null then throw "libevent-mux: VPP dependency not supplied"
          else vpp.makeVPP { inherit profiling build_type sanitizer compiler; }
        else if backend == "iip" then
          if iip == null then throw "libevent-mux: IIP dependency not supplied"
          else iip.makeIIP { inherit profiling build_type sanitizer compiler; }
        else if backend == "fstack" then
          if fstack == null then throw "libevent-mux: F-Stack dependency not supplied"
          else fstack.makeFStack { inherit profiling build_type sanitizer compiler; }
        else if backend == "demikernel" then
          if demikernel == null then throw "libevent-mux: Demikernel dependency not supplied"
          else demikernel.makeDemikernel { inherit profiling build_type sanitizer compiler; }
        else if backend == "ntcp" then
          if ntcp == null then throw "libevent-mux: ntcp dependency not supplied"
          else ntcp.makeNtcp { inherit profiling build_type sanitizer compiler; }
        else if backend == "linux" then null
        else throw "Unsupported libevent-mux raw backend: ${backend}";
      stdenv = libs.selectStdenv { inherit compiler profiling build_type sanitizer; };
      deps = [ executor ] ++ pkgs.lib.optional (raw != null) raw
        ++ pkgs.lib.optional (backend == "iip") pkgs.numactl;
    in
    (pkgs.libevent.override { inherit stdenv; sslSupport = false; static = true; }).overrideAttrs (finalAttrs: old: {
      pname = "libevent-mux-${backend}";
      nativeBuildInputs = (old.nativeBuildInputs or [ ]) ++ [ pkgs.cmake pkgs.ninja pkgs.pkg-config ];
      buildInputs = (old.buildInputs or [ ]) ++ deps;
      propagatedBuildInputs = (old.propagatedBuildInputs or [ ]) ++ deps;
      patches = (old.patches or [ ]) ++ [ ./libevent-mux.patch ];
      postPatch = (old.postPatch or "") + ''
        cp ${./include/libevent_mux.h} include/libevent_mux.h
        cp -r ${./src} lem
        chmod -R u+w lem
        cp ${./cmake/LibeventMuxConfig.cmake.in} cmake/LibeventMuxConfig.cmake.in
        cat ${./cmake/libevent-mux.cmake} >> CMakeLists.txt
      '' + pkgs.lib.optionalString (backend == "ntcp") ''
        cp ${./cmake/FindNtcpMux.cmake} cmake/FindNtcpMux.cmake
      '';
      postFixup = (old.postFixup or "") + ''
        substituteInPlace "$dev/lib/pkgconfig/"*.pc \
          --replace-fail "includedir=$out/include" "includedir=$dev/include"
        substituteInPlace "$dev/lib/cmake/libevent/LibeventTargets-static.cmake" \
          --replace-fail "\''${_IMPORT_PREFIX}/include" "$dev/include"
      '';
      NIX_ENFORCE_NO_NATIVE = 0;
      dontStrip = backend == "ix" || pkgs.lib.toLower build_type == "debug";
      cmakeBuildType = build_type;
      cmakeFlags = [
        "-DEVENT__LIBRARY_TYPE=STATIC"
        "-DEVENT__DISABLE_OPENSSL=ON"
        "-DEVENT__DISABLE_TESTS=ON"
        "-DEVENT__DISABLE_SAMPLES=ON"
        "-DEVENT__DISABLE_BENCHMARK=ON"
        "-DLIBEVENT_MUX_BACKEND=${backend}"
        "-DLIBEVENT_MUX_EXECUTOR_PREFIX=${executor}"
      ];
      passthru = (old.passthru or { }) // { inherit executor; backendLibs = raw; }
        // pkgs.lib.optionalAttrs (backend == "ntcp") {
        # nix build .#frameworks.libevent-mux.ntcp.tests.loopback
        tests.loopback = ntcpLoopback { mux = finalAttrs.finalPackage; inherit stdenv build_type; };
      };
    });

  # A raw-stack event base end to end between two ntcp owner threads of one
  # process, joined by the shim's in-process datagram link ("io":
  # "loopback-pair"): no DPDK initialization, no hardware.
  ntcpLoopback = { mux, stdenv, build_type }:
    stdenv.mkDerivation {
      pname = "libevent-mux-ntcp-loopback";
      version = "0.0.1";
      src = pkgs.lib.cleanSource ./.;
      nativeBuildInputs = [ pkgs.cmake pkgs.ninja pkgs.pkg-config ];
      buildInputs = [ mux ];
      NIX_ENFORCE_NO_NATIVE = 0;
      cmakeDir = "../tests/ntcp";
      cmakeBuildType = build_type;
      doCheck = true;
      checkPhase = ''
        runHook preCheck
        ctest --output-on-failure --no-tests=error --verbose --output-log ctest.log
        runHook postCheck
      '';
      installPhase = ''
        runHook preInstall
        install -Dm644 ctest.log "$out/share/libevent-mux/ntcp-loopback/ctest.log"
        runHook postInstall
      '';
    };
in
{
  inherit makeLibeventMux;
  default = makeLibeventMux { };
  gvisor = makeLibeventMux { backend = "gvisor"; };
  linux = makeLibeventMux { backend = "linux"; };
  ix = makeLibeventMux { backend = "ix"; };
  mtcp = makeLibeventMux { backend = "mtcp"; };
  tas = makeLibeventMux { backend = "tas"; };
  caladan = makeLibeventMux { backend = "caladan"; };
  seastar = makeLibeventMux { backend = "seastar"; };
  vpp = makeLibeventMux { backend = "vpp"; };
  iip = makeLibeventMux { backend = "iip"; };
  fstack = makeLibeventMux { backend = "fstack"; };
  demikernel = makeLibeventMux { backend = "demikernel"; };
  ntcp = makeLibeventMux { backend = "ntcp"; };
}
