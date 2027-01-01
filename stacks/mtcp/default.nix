# Copyright (c) 2025-2026 Minhu Wang
# SPDX-License-Identifier: MIT

{ pkgs, libs }:

let
  makeMTCP =
    { fixed ? false
    , profiling ? false
    , tracepoint ? false
    , ethdev_record ? false
    , sanitizer ? ""
    , build_type ? "Release"
    , compiler ? "gcc"
    , local_dev ? false
    }:
    let
      fixedArgs = if fixed then "-DNETSTACKBENCH_FIXED=ON" else "-DNETSTACKBENCH_FIXED=OFF";
      profilingArgs = if profiling then "-DPROFILING=ON" else "";
      recordArgs = pkgs.lib.optionalString ethdev_record " -DCMAKE_C_FLAGS=-DSB_MTCP_ETHDEV_RECORD";
      sanitizerArgs = if sanitizer != "" then "-DSANITIZER=${sanitizer}" else "";

      selectedStdenv = libs.selectStdenv {
        inherit compiler profiling build_type sanitizer;
      };

      custom_dpdk = libs.makeDPDK {
        version = "26.03";
        inherit profiling build_type compiler sanitizer;
      };
    in
    selectedStdenv.mkDerivation rec {
      pname = if fixed then "mtcp-fixed" else "mtcp";
      version = "0.0.1";

      src = libs.sourceOf ./.;
      # Debug info of the debug-info types stays in the archives.
      dontStrip = profiling || libs.buildType.debug build_type;
      passthru.dpdk = custom_dpdk;
      passthru.stackbenchBuild = libs.buildType.follows {
        inherit build_type profiling;
        source = "CMAKE_BUILD_TYPE=${build_type}, authors' flags -DNETSTAT -DINFO -DDBGERR -DDBGCERR (stacks/mtcp)";
      };

      NIX_ENFORCE_NO_NATIVE = 0;

      buildInputs = with pkgs; [
        gmp
        rdma-core
        numactl
        custom_dpdk
      ];

      propagatedBuildInputs = with pkgs; [
        gmp
        custom_dpdk
      ];

      nativeBuildInputs = with pkgs; [
        bash
        cmake
        ninja
        pkg-config
        (python3.withPackages (ps: with ps; [ pyelftools meson ]))
      ];

      configurePhase = ''
        cmake -S . -B build -G Ninja -DCMAKE_BUILD_TYPE=${build_type} ${fixedArgs} ${profilingArgs} ${sanitizerArgs}${recordArgs} -DCMAKE_INSTALL_PREFIX=$out
      '';

      buildPhase = ''
        cmake --build build -j
      '';

      # A simulated client on both versions, whichever this one is.
      doCheck = true;
      checkPhase = ''
        python3 tests/spdk-case.py --cc "$CC" --dpdk ${custom_dpdk}
      '';

      installPhase = ''
        cmake --install build
      '' + pkgs.lib.optionalString local_dev ''
        mkdir -p $out/share/mtcp
        cp -r build $out/share/mtcp/build
      '';
    };

  defaultMTCP = makeMTCP { };
  fixedMTCP = makeMTCP { fixed = true; };
in
{
  inherit makeMTCP;
  default = defaultMTCP;
  fixed = fixedMTCP;
}
