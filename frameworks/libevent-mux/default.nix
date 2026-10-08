{ pkgs, socket-mux }:

let
  makeLibeventMux =
    { backend ? "linux"
    , profiling ? false
    , build_type ? "RelWithDebInfo"
    , local_dev ? false
    , sanitizer ? ""
    , compiler ? "gcc"
    , socketMuxPkg ? socket-mux.makeSocketMux {
        inherit backend profiling build_type local_dev sanitizer compiler;
      }
    }:
    (pkgs.libevent.override { sslSupport = false; static = true; }).overrideAttrs (old: {
      pname = "libevent-mux-${backend}";
      nativeBuildInputs = (old.nativeBuildInputs or [ ]) ++ [ pkgs.cmake pkgs.ninja pkgs.pkg-config ];
      buildInputs = (old.buildInputs or [ ]) ++ [ socketMuxPkg ];
      propagatedBuildInputs = (old.propagatedBuildInputs or [ ]) ++ [ socketMuxPkg ];
      patches = (old.patches or [ ]) ++ [ ./libevent-mux.patch ];
      postPatch = (old.postPatch or "") + ''
        cp ${./include/libevent_mux.h} include/libevent_mux.h
        cp ${./cmake/LibeventMuxConfig.cmake.in} cmake/LibeventMuxConfig.cmake.in
        cat ${./cmake/libevent-mux.cmake} >> CMakeLists.txt
      '';
      postFixup = (old.postFixup or "") + ''
        substituteInPlace "$dev/lib/pkgconfig/"*.pc \
          --replace-fail "includedir=$out/include" "includedir=$dev/include"
        substituteInPlace "$dev/lib/cmake/libevent/LibeventTargets-static.cmake" \
          --replace-fail "\''${_IMPORT_PREFIX}/include" "$dev/include"
      '';
      cmakeFlags = [
        "-DEVENT__LIBRARY_TYPE=STATIC"
        "-DEVENT__DISABLE_OPENSSL=ON"
        "-DEVENT__DISABLE_TESTS=ON"
        "-DEVENT__DISABLE_SAMPLES=ON"
        "-DEVENT__DISABLE_BENCHMARK=ON"
        "-DLIBEVENT_MUX_SOCKET_PREFIX=${socketMuxPkg}"
      ];
      passthru = (old.passthru or { }) // { inherit socketMuxPkg; };
    });
in
{
  inherit makeLibeventMux;
  default = makeLibeventMux { };
  linux = makeLibeventMux { backend = "linux"; };
  ix = makeLibeventMux { backend = "ix"; };
  mtcp = makeLibeventMux { backend = "mtcp"; };
  tas = makeLibeventMux { backend = "tas"; };
  caladan = makeLibeventMux { backend = "caladan"; };
}
