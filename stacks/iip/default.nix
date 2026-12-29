# Copyright (c) 2025-2026 Minhu Wang. SPDX-License-Identifier: MIT
{ pkgs, libs }:
let
  makeIIP =
    { build_type ? "RelWithDebInfo"
    , compiler ? "gcc"
    , profiling ? false
    , sanitizer ? ""
    , latency_trace ? false
    , fixed ? false
    }:
      assert pkgs.lib.assertMsg (builtins.elem build_type [ "Debug" "Release" "RelWithDebInfo" ])
        "iip: build_type must be Debug, Release or RelWithDebInfo";
      assert pkgs.lib.assertMsg (builtins.elem compiler [ "gcc" "clang" ])
        "iip: compiler must be gcc or clang";
      assert pkgs.lib.assertMsg (builtins.isBool profiling)
        "iip: profiling must be a boolean";
      assert pkgs.lib.assertMsg (sanitizer == "")
        "iip: sanitizer builds are not supported";
      let
        stdenv = libs.selectStdenv { inherit build_type compiler profiling sanitizer; };
        # Keep latency_trace in socket-mux. The shared DPDK trace patch requires 25.07.
        dpdk = libs.makeDPDK {
          version = "26.03";
          inherit build_type compiler profiling sanitizer;
        };
        # Vendored from github.com/yasukata/iip (iip/) and iip-dpdk (./) at the revs of upstream.json.
        revs = builtins.listToAttrs (map (s: { name = s.dir; value = s.rev; }) (pkgs.lib.importJSON ./upstream.json).sources);
        iipRev = revs.iip;
        shortRev = builtins.substring 0 7 iipRev;
        backendRev = revs.".";
        iipSource = pkgs.lib.cleanSource ./iip;
        backendSource = pkgs.lib.cleanSource ./.;
        cflags = (if build_type == "Debug" then "-O0 -g"
        else if build_type == "Release" then "-O3" else "-O2 -g")
        + pkgs.lib.optionalString fixed " -DNETSTACKBENCH_FIXED"
        + pkgs.lib.optionalString profiling " -g -fno-omit-frame-pointer -fno-optimize-sibling-calls";
      in
      stdenv.mkDerivation {
        pname = "iip";
        version = "0-unstable-${shortRev}";
        src = pkgs.lib.cleanSource ./.;
        dontConfigure = true;
        dontBuild = true; # Include-based engine; the caller supplies the callback macros.
        propagatedBuildInputs = [ dpdk ];
        installPhase = ''
          runHook preInstall
          install -Dm644 iip/main.c $out/include/iip/main.c
          install -Dm644 main.c $out/include/iip-dpdk/main.c
          install -Dm644 iip/LICENSE $out/share/licenses/iip/LICENSE
          install -Dm644 LICENSE $out/share/licenses/iip-dpdk/LICENSE
          mkdir -p $out/lib/pkgconfig
          cat > $out/lib/pkgconfig/iip.pc <<PC
          prefix=$out
          includedir=\''${prefix}/include
          iip_revision=${iipRev}
          backend_revision=${backendRev}
          Name: iip
          Description: Native include-based iip engine and DPDK backend
          Version: 0-${shortRev}
          Requires: libdpdk
          Cflags: -I\''${includedir} ${cflags} -UNDEBUG
          PC
          runHook postInstall
        '';
        passthru = {
          inherit dpdk iipSource backendSource;
          # The engine compiles inside its consumer, with iip.pc's Cflags.
          stackbenchBuild = libs.buildType.follows {
            inherit build_type profiling;
            source = "iip.pc Cflags ${cflags} (stacks/iip), applied to the consumer's compile";
          };
        };
        meta = {
          description = "Native include-based iip TCP/IP engine with DPDK backend";
          homepage = "https://github.com/yasukata/iip";
          license = pkgs.lib.licenses.asl20;
          platforms = [ "x86_64-linux" ];
        };
      };
in
{
  inherit makeIIP;
  default = makeIIP { };
}
