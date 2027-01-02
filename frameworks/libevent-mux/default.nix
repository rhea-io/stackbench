# build_type: the type of every build of this set without one of its own (libs.buildType).
{ pkgs, libs, ix, mtcp, tas, caladan, seastar, stack-executor, vpp ? null, iip ? null, fstack ? null, demikernel ? null, gvisor ? null, ntcp ? null, build_type ? "Release", defaultFixed ? false }:

let
  defaultBuildType = build_type;

  sbSettingsHeader = pkgs.lib.fileset.toSource {
    root = ../settings;
    fileset = ../settings/sb_settings.h;
  };

  makeLibeventMux =
    { backend ? "linux"
    , profiling ? false
    , build_type ? defaultBuildType
    , fixed ? defaultFixed
    , local_dev ? false
    , sanitizer ? ""
    , compiler ? libs.compiler
      # Link the recorder of receive bursts and lem_* calls (frameworks/record), off until SB_MARKS is set.
      # mTCP's network thread and the daemons of TAS and VPP (backendLibs) stamp their bursts themselves.
    , poll_record ? false
    }:
    let
      executor = stack-executor.makeStackExecutor ({
        inherit backend profiling build_type local_dev sanitizer compiler fixed;
      } // pkgs.lib.optionalAttrs poll_record { inherit poll_record; });
      stackArgs = { inherit profiling build_type sanitizer compiler; } // pkgs.lib.optionalAttrs fixed { inherit fixed; }
        // pkgs.lib.optionalAttrs poll_record { inherit poll_record; };
      raw =
        if backend == "gvisor" then
          assert gvisor != null;
          gvisor.makeGvisor stackArgs
        else if backend == "ix" then ix.makeIX stackArgs
        else if backend == "mtcp" then mtcp.makeMTCP stackArgs
        else if backend == "tas" then tas.makeTAS stackArgs
        else if backend == "caladan" then caladan.makeCaladan stackArgs
        else if backend == "seastar" then seastar.makeSeastar stackArgs
        else if backend == "vpp" then
          if vpp == null then throw "libevent-mux: VPP dependency not supplied"
          else vpp.makeVPP stackArgs
        else if backend == "iip" then
          if iip == null then throw "libevent-mux: IIP dependency not supplied"
          else iip.makeIIP stackArgs
        else if backend == "fstack" then
          if fstack == null then throw "libevent-mux: F-Stack dependency not supplied"
          else fstack.makeFStack stackArgs
        else if backend == "demikernel" then
          if demikernel == null then throw "libevent-mux: Demikernel dependency not supplied"
          else demikernel.makeDemikernel stackArgs
        else if backend == "ntcp" then
          if ntcp == null then throw "libevent-mux: ntcp dependency not supplied"
          else ntcp.makeNtcp { inherit profiling build_type sanitizer compiler; }
        else if backend == "linux" then null
        else throw "Unsupported libevent-mux raw backend: ${backend}";
      stdenv = libs.selectStdenv { inherit compiler profiling build_type sanitizer; };
      # These occupy three CPUs: their polling threads count their useful time (deps/useful-cpu).
      usefulCpu = builtins.elem backend [ "tas" "caladan" "vpp" ];
      deps = [ executor ] ++ pkgs.lib.optional (raw != null) raw;
      record = libs.buildType.follows {
        checked = !profiling;
        inherit build_type profiling;
        source = "CMAKE_BUILD_TYPE=${build_type}, CMake's flags of the type (nixpkgs libevent with frameworks/libevent-mux)";
      };
    in
    assert pkgs.lib.assertMsg (!poll_record || builtins.elem backend [ "demikernel" "fstack" "iip" "ix" "mtcp" "seastar" "tas" "vpp" ])
      "poll_record requires the demikernel, fstack, iip, ix, mtcp, seastar, tas or vpp backend";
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
        cp ${sbSettingsHeader}/sb_settings.h lem/sb_settings.h
        cp ${./cmake/LibeventMuxConfig.cmake.in} cmake/LibeventMuxConfig.cmake.in
        cat ${./cmake/libevent-mux.cmake} >> CMakeLists.txt
      '' + pkgs.lib.optionalString (backend == "ntcp") ''
        cp ${./cmake/FindNtcpMux.cmake} cmake/FindNtcpMux.cmake
      '' + pkgs.lib.optionalString usefulCpu ''
        cat ${./cmake/useful-cpu.cmake} >> CMakeLists.txt
      '' + pkgs.lib.optionalString poll_record ''
        cat >> CMakeLists.txt <<'EOF'
        include(${../record}/record.cmake)
        sb_record(event_core_static lem)
        sb_record(event_static lem)
        EOF
      '';
      postFixup = (old.postFixup or "") + ''
        substituteInPlace "$dev/lib/pkgconfig/"*.pc \
          --replace-fail "includedir=$out/include" "includedir=$dev/include"
        substituteInPlace "$dev/lib/cmake/libevent/LibeventTargets-static.cmake" \
          --replace-fail "\''${_IMPORT_PREFIX}/include" "$dev/include"
      '';
      NIX_ENFORCE_NO_NATIVE = 0;
      ${if fixed then "NIX_CFLAGS_COMPILE" else null} = "-DNETSTACKBENCH_FIXED";
      dontStrip = backend == "ix" || record.debug;
      cmakeBuildType = build_type;
      cmakeFlags = [
        "-DCMAKE_EXPORT_COMPILE_COMMANDS=ON"
        "-DEVENT__LIBRARY_TYPE=STATIC"
        "-DEVENT__DISABLE_OPENSSL=ON"
        "-DEVENT__DISABLE_TESTS=ON"
        "-DEVENT__DISABLE_SAMPLES=ON"
        "-DEVENT__DISABLE_BENCHMARK=ON"
        "-DLIBEVENT_MUX_BACKEND=${backend}"
        "-DLIBEVENT_MUX_EXECUTOR_PREFIX=${executor}"
      ] ++ pkgs.lib.optional usefulCpu "-DUSEFUL_CPU_DIR=${../../deps/useful-cpu}";
      postBuild = (old.postBuild or "") + pkgs.lib.optionalString (!profiling) ''
        ${libs.buildType.check { inherit record; }}
      '';
      passthru = (old.passthru or { }) // {
        inherit executor;
        backendLibs = raw;
        stackbenchBuild = record;
        # The layers it links: the executor, and ntcp's shim or the stack's own library.
        stackbenchLayers = {
          libevent_mux = record;
          stack_executor = libs.buildType.recordOf executor;
          shim = if backend == "ntcp" then libs.buildType.recordOf raw else null;
          stack = if raw == null || backend == "ntcp" then null else libs.buildType.recordOf raw;
        };
      }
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
      src = libs.sourceOf ./.;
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
