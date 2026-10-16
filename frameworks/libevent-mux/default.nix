{ pkgs, libs, ix, mtcp, tas, caladan, seastar, stack-executor, vpp ? null, iip ? null, fstack ? null, demikernel ? null, gvisor ? null }:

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
        else if backend == "linux" then null
        else throw "Unsupported libevent-mux raw backend: ${backend}";
      stdenv = libs.selectStdenv { inherit compiler profiling build_type sanitizer; };
      deps = [ executor ] ++ pkgs.lib.optional (raw != null) raw
        ++ pkgs.lib.optional (backend == "iip") pkgs.numactl;
    in
    (pkgs.libevent.override { inherit stdenv; sslSupport = false; static = true; }).overrideAttrs (old: {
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
      passthru = (old.passthru or { }) // { inherit executor; backendLibs = raw; };
    });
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
}
