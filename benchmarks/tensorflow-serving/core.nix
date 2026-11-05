# Stock TensorFlow Serving 2.21.0 model server and its tests.
#
# Bazel builds //tensorflow_serving/model_servers:tensorflow_model_server from
# source with Serving's release flags, using a Nix clang 18 instead of the
# hermetic rules_ml_toolchain one (Serving's own --config=clang_local). The
# "link" output keeps a relink kit: copies of every input of Bazel's final link,
# the recorded link command (tfs-relink), the compiler with the binary's ABI
# flags (tfs-cxx) and the gRPC, abseil and protobuf headers.
#
# Every local file is referenced individually, so editing other files of the
# benchmark never changes the Bazel derivations.
{ pkgs, lib }:

let
  version = "2.21.0";

  bazel = pkgs.bazel_7;
  llvm = pkgs.llvmPackages_18;
  stdenv = llvm.stdenv;
  buildBazelPackage = pkgs.buildBazelPackage.override { inherit stdenv; };

  src = pkgs.fetchFromGitHub {
    owner = "tensorflow";
    repo = "serving";
    rev = "75c8de0a8042f02ecbe6f95909bad8cd684a67f6";
    hash = "sha256-Jp9yxs9hcBKxuXSdaMuN/j6kKro8UpreBrRS8RVcX/8=";
  };

  target = "//tensorflow_serving/model_servers:tensorflow_model_server";

  # Serving's WORKSPACE fetches Boost 1.75.0 with new_git_repository and
  # recursive submodules, whose update exceeds Bazel's git timeout. This is the
  # same commit fetched by Nix, with Serving's own build file.
  boostSrc = pkgs.fetchgit {
    url = "https://github.com/boostorg/boost";
    rev = "b7b1371294b4bdfc8d85e49236ebced114bc1d8f";
    fetchSubmodules = true;
    hash = "sha256-CO1gqwhgxXDNBdK/q42MuBb/4cGtaKB5tgj2Fuawea4=";
  };
  boostRepo = pkgs.runCommand "tensorflow-serving-org-boost" { } ''
    mkdir $out
    for f in ${boostSrc}/*; do ln -s "$f" $out/; done
    cp ${src}/third_party/boost/BUILD $out/BUILD.bazel
    echo 'workspace(name = "org_boost")' > $out/WORKSPACE
  '';

  # Serving's release build (tools/docker/Dockerfile.devel), with the C++
  # toolchain switched to the local (Nix) compiler. These are the settings of
  # Serving's clang_local config, which names the hermetic-cc flag by a label
  # (@rules_ml_toolchain//cc_toolchain/config) that the pinned
  # rules_ml_toolchain no longer has; the flag lives in //common there.
  bazelFlags = [
    "--config=release"
    "--noincompatible_enable_cc_toolchain_resolution"
    "--noincompatible_enable_android_toolchain_resolution"
    "--@rules_ml_toolchain//common:enable_hermetic_cc=False"
    "--repo_env=USE_HERMETIC_CC_TOOLCHAIN=0"
    "--override_repository=org_boost=${boostRepo}"
  ];

  # python-build-standalone, which rules_python downloads as the hermetic
  # interpreter, expects /lib64/ld-linux-x86-64.so.2. Point its executables
  # at the Nix dynamic linker while they have to run.
  patchHermeticPython = ''
    for py in "$bazelOut"/external/python_*/bin/python3.*; do
      [ -f "$py" ] && [ ! -L "$py" ] || continue
      case "$(head -c 4 "$py" | od -An -c | tr -d ' ')" in
        177ELF) patchelf --set-interpreter "$(cat "$NIX_CC/nix-support/dynamic-linker")" "$py" ;;
      esac
    done
  '';

  stock = buildBazelPackage {
    pname = "tensorflow-serving";
    inherit version src bazel bazelFlags;

    bazelTargets = [ target ];
    removeRulesCC = false;
    dontAddBazelOpts = true;

    # tools/gen_status_stamp.sh (the workspace status command) starts with
    # #!/bin/bash, which the sandbox lacks.
    postPatch = ''
      patchShebangs tools
    '';

    # Serving's libevent genrule runs autogen.sh, configure and make; XLA's
    # embed_gpu_specs genrule runs xxd and TFLite's configuration_schema perl.
    nativeBuildInputs = [
      pkgs.python3
      pkgs.patchelf
      pkgs.which
      pkgs.autoconf
      pkgs.automake
      pkgs.libtool
      pkgs.xxd
      pkgs.perl
    ];

    fetchAttrs = {
      nativeBuildInputs = [
        pkgs.python3
        pkgs.patchelf
        pkgs.git
        pkgs.which
      ];

      PYTHONDONTWRITEBYTECODE = "1";

      # The first pass stops when pip_parse runs the hermetic interpreter.
      # Patch it, finish the fetch, then restore the downloaded bytes so the
      # output holds no store references.
      buildPhase = ''
        runHook preBuild
        fetch() {
          BAZEL_USE_CPP_ONLY_TOOLCHAIN=1 USER=homeless-shelter bazel \
            --batch --output_base="$bazelOut" --output_user_root="$bazelUserRoot" \
            build --nobuild --curses=no --loading_phase_threads=1 \
            ${lib.concatStringsSep " " bazelFlags} ${target}
        }
        fetch || true
        mkdir -p "$NIX_BUILD_TOP/pristine"
        for py in "$bazelOut"/external/python_*/bin/python3.*; do
          [ -f "$py" ] && [ ! -L "$py" ] || continue
          rel=''${py#"$bazelOut"/}
          mkdir -p "$NIX_BUILD_TOP/pristine/$(dirname "$rel")"
          cp -p "$py" "$NIX_BUILD_TOP/pristine/$rel"
        done
        ${patchHermeticPython}
        fetch
        (cd "$NIX_BUILD_TOP/pristine" && find . -type f | while read -r f; do
          cp -p "$f" "$bazelOut/$f"
        done)
        runHook postBuild
      '';

      hash = "sha256-rdDhnfAcwp3k38i1CTx0QVb5xTpr7+bIL4HYCdYdj2g=";
    };

    # At most 24 concurrent actions and a fixed RAM budget, independent of the
    # host's size.
    #
    # The build phase's Bazel carries nixpkgs' hack that takes every existing
    # repository directory as up to date. With repository fetches on worker
    # threads, a fetch that Skyframe restarts sees its own half-written
    # directory, takes it as cached and loses it, so repositories that the
    # fixed-output tarball leaves out (local_config_android, ...) end up with
    # a marker and no directory. Fetching on the Skyframe thread avoids that.
    #
    # ML_WHEEL_TYPE=release is TensorFlow's own default (its .bazelrc, which
    # Bazel does not read for an external repository). Without it, the version
    # suffix TF compiles in is "-dev0+selfbuilt" instead of "".
    #
    # Bazel's local toolchain compiles C++ with the clang (not clang++)
    # wrapper, which adds libstdc++'s include directories only in C++ mode;
    # "-x c++" selects it, as in nixpkgs' TensorFlow build.
    bazelBuildFlags = [
      "--local_resources=cpu=24"
      "--local_resources=memory=48000"
      "--experimental_worker_for_repo_fetching=off"
      "--repo_env=ML_WHEEL_TYPE=release"
      "--cxxopt=-x"
      "--cxxopt=c++"
      "--host_cxxopt=-x"
      "--host_cxxopt=c++"
    ];

    buildAttrs = {
      outputs = [ "out" "link" ];
      # The multiple-outputs fixup moves every include/ to outputInclude,
      # which would otherwise be out; the headers belong to the kit.
      outputInclude = "link";
      # Bazel's toolchain sets the compile and link flags; the binary and the
      # kit's objects are kept exactly as Bazel wrote them.
      hardeningDisable = [ "all" ];
      dontStrip = true;
      dontPatchELF = true;

      # rules_python's py_binary stubs start with #!/usr/bin/env python3,
      # which the sandbox lacks. The fetched tf_wheel_version_suffix was
      # generated without ML_WHEEL_TYPE; Bazel regenerates it (no download)
      # with the build's --repo_env.
      preBuild = ''
        ${patchHermeticPython}
        rm -rf "$bazelOut/external/tf_wheel_version_suffix" \
          "$bazelOut/external/@tf_wheel_version_suffix.marker"
        substituteInPlace "$bazelOut/external/rules_python/python/private/py_runtime_info.bzl" \
          --replace-fail '"#!/usr/bin/env python3"' '"#!${pkgs.python3}/bin/python3"'
      '';

      # Record the final link and a gRPC-consuming compile of the binary from
      # the analysed action graph, and copy the link's inputs into the kit.
      postBuild = ''
        query() {
          BAZEL_USE_CPP_ONLY_TOOLCHAIN=1 USER=homeless-shelter bazel \
            --batch --output_base="$bazelOut" --output_user_root="$bazelUserRoot" \
            "$@" --curses=no $bazelFlags $bazelBuildFlags
        }
        execroot=$(query info execution_root)
        query aquery --output=jsonproto --include_param_files \
          'mnemonic("CppLink", ${target})' > "$NIX_BUILD_TOP/link.json"
        query aquery --output=jsonproto --include_param_files \
          'mnemonic("CppCompile", //tensorflow_serving/model_servers:tensorflow_model_server_main_lib)' \
          > "$NIX_BUILD_TOP/compile.json"
      '';

      installPhase = ''
        runHook preInstall
        install -Dm755 bazel-bin/tensorflow_serving/model_servers/tensorflow_model_server \
          $out/bin/tensorflow_model_server

        python3 ${./bazel/relink-kit.py} "$execroot" \
          "$NIX_BUILD_TOP/link.json" "$NIX_BUILD_TOP/compile.json" $link
        cc=$(< $link/share/link-cc)
        mkdir -p $link/bin
        substitute ${./bazel/tfs-relink.sh} $link/bin/tfs-relink \
          --subst-var-by shell ${pkgs.bash}/bin/bash \
          --subst-var-by kit $link
        substitute ${./bazel/tfs-cxx.sh} $link/bin/tfs-cxx \
          --subst-var-by shell ${pkgs.bash}/bin/bash \
          --subst-var-by kit $link \
          --subst-var-by cxx "$(dirname "$cc")/clang++"
        chmod +x $link/bin/*
        runHook postInstall
      '';
    };

    meta.platforms = [ "x86_64-linux" ];
  };

  # Replays the link, then relinks with a --wrap=main hook compiled by tfs-cxx
  # against the kit's gRPC headers: the way the variant installs its engine.
  relink-kit = pkgs.runCommand "tensorflow-serving-relink-kit-test" { } ''
    kit=${stock.link}
    cd "$TMPDIR"
    mkdir -p $out

    check_version() {
      grep -F 'TensorFlow ModelServer: ${version}' "$1"
      grep -F 'TensorFlow Library: ${version}' "$1"
    }

    $kit/bin/tfs-relink plain
    ./plain --version > plain.log 2>&1
    cat plain.log
    check_version plain.log
    rm plain

    $kit/bin/tfs-cxx -O2 -c ${./bazel/relink-test/hook.cc} -o hook.o
    $kit/bin/tfs-relink hooked -Wl,--wrap=main hook.o
    ./hooked --version > hooked.log 2>&1
    cat hooked.log
    grep -F 'tfs-relink-hook: SetEventEngineFactory at 0x' hooked.log
    check_version hooked.log
    rm hooked

    cp plain.log hooked.log $out/
  '';
in
{
  inherit stock;
  tests = { inherit relink-kit; };
}
