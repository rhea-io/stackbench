# Copyright (c) 2025-2026 Minhu Wang
# SPDX-License-Identifier: MIT

{ pkgs, libs }:

let
  makeIX =
    { profiling ? false
    , sanitizer ? ""
    , build_type ? "Release"
    , compiler ? "gcc"
    , local_dev ? false
    }:
    let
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
      pname = "ix";
      version = "0.0.1";

      # StackBench's own tests (./tests) and change list are not part of the IX build.
      src = pkgs.lib.cleanSourceWith {
        src = libs.sourceOf ./.;
        filter = path: _type: path != toString ./tests;
      };
      dontStrip = profiling || libs.buildType.debug build_type;
      NIX_ENFORCE_NO_NATIVE = 0;

      buildInputs = with pkgs; [
        rdma-core
        numactl
        libconfig
        custom_dpdk
      ];

      propagatedBuildInputs = with pkgs; [
        custom_dpdk
        libconfig
        numactl
      ];

      nativeBuildInputs = with pkgs; [
        bash
        cmake
        ninja
        pkg-config
        rsync
        (python3.withPackages (ps: with ps; [ pyelftools meson ]))
      ];

      configurePhase = ''
        cmake -S . -B build -G Ninja -DCMAKE_BUILD_TYPE=${build_type} ${sanitizerArgs} -DCMAKE_INSTALL_PREFIX=$out
      '';

      buildPhase = ''
        cmake --build build -j$NIX_BUILD_CORES
      '';

      installPhase = ''
        cmake --install build
      '' + pkgs.lib.optionalString local_dev ''
        mkdir -p $out/share/ix
        cp -r build $out/share/ix/build
      '';

      passthru.dpdk = custom_dpdk;
      passthru.stackbenchBuild = libs.buildType.follows {
        inherit build_type profiling;
        source = "CMAKE_BUILD_TYPE=${build_type}, CMake's flags of the type (stacks/ix CMakeLists.txt)";
      };
    };
in
{
  inherit makeIX;
  default = makeIX { };
}
