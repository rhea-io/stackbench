# Stock TensorFlow Serving 2.21.0 model server and its tests.
#
# Bazel builds //tensorflow_serving/model_servers:tensorflow_model_server from
# source with Serving's release flags, using a Nix clang 18 instead of the
# hermetic rules_ml_toolchain one (Serving's own --config=clang_local), and Nix's
# Python instead of the python-build-standalone interpreter rules_python would
# download. The "link" output keeps a relink kit: copies of every input of
# Bazel's final link, the recorded link command and environment (tfs-relink),
# the compiler with the binary's ABI flags (tfs-cxx) and the gRPC, abseil and
# protobuf headers. The derivation that runs Bazel (build) records the data;
# stock writes the scripts.
#
# Every local file is referenced individually, so editing other files of the
# benchmark never changes the Bazel derivations.
# libs: deps/libs, for the CPU of its compiles (libs.native).
{ pkgs, lib, libs }:

let
  version = "2.21.0";

  bazel = pkgs.bazel_7;
  llvm = pkgs.llvmPackages_18;
  stdenv = libs.native.stdenv llvm.stdenv;
  buildBazelPackage = pkgs.buildBazelPackage.override { inherit stdenv; };

  # Serving's .bazelrc selects HERMETIC_PYTHON_VERSION=3.10, for which
  # TensorFlow has a requirements lock.
  python = pkgs.python310;

  src = pkgs.fetchFromGitHub {
    owner = "tensorflow";
    repo = "serving";
    rev = "75c8de0a8042f02ecbe6f95909bad8cd684a67f6";
    hash = "sha256-Jp9yxs9hcBKxuXSdaMuN/j6kKro8UpreBrRS8RVcX/8=";
  };

  target = "//tensorflow_serving/model_servers:tensorflow_model_server";

  # Serving's WORKSPACE fetches Boost 1.75.0 with new_git_repository and
  # recursive submodules, whose update exceeds Bazel's git timeout. This is the
  # same commit fetched by Nix, with Serving's own build file. The recursive
  # fetch alone does not reproduce: a non-header submodule (tools/litre)
  # sometimes comes back empty. The output keeps only libs/, whose headers
  # Serving's BUILD globs, and the licence; a libs/ submodule that came back
  # missing or empty fails the fetch by name instead of as a hash mismatch.
  boostSrc = pkgs.fetchgit {
    name = "boost-1.75.0-headers-b7b1371";
    url = "https://github.com/boostorg/boost";
    rev = "b7b1371294b4bdfc8d85e49236ebced114bc1d8f";
    fetchSubmodules = true;
    postFetch = ''
      submodules=$(git config --file "$out/.gitmodules" --get-regexp '^submodule\..*\.path$')
      while read -r key path; do
        if [[ $path == libs/* ]] && [ -z "$(ls -A "$out/$path" 2>/dev/null)" ]; then
          echo "Boost submodule $path came back missing or empty" >&2
          exit 1
        fi
      done <<< "$submodules"
      find "$out" -mindepth 1 -maxdepth 1 ! -name libs ! -name LICENSE_1_0.txt \
        -exec rm -rf {} +
    '';
    hash = "sha256-wKHV3RsoSuVZl8yKNFIXxg77/6/PLP3JJv25yTiDYUA=";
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
    "--repo_env=HERMETIC_PYTHON_VERSION=${python.pythonVersion}"
    "--override_repository=${pythonRuntimeRepo}=${pythonRuntime}"
  ];

  # Serving's WORKSPACE calls TensorFlow's python_init_toolchains(), whose
  # python_register_toolchains() names a python-build-standalone download per
  # platform. The x86_64 Linux one is replaced by this repository, which
  # defines the same toolchain targets (python_runtimes, py_cc_toolchain,
  # py_exec_tools_toolchain) for Nix's interpreter with rules_python's own
  # local-runtime macro, as its local_runtime_repo would generate them.
  # "python" is the interpreter the host repository (pip_parse's and TF's
  # python_configure's interpreter) links to; pip_parse runs it with the host
  # repository as PYTHONHOME, so lib/ is the interpreter's.
  pythonRuntimeRepo =
    "python_${lib.replaceStrings [ "." ] [ "_" ] python.pythonVersion}_x86_64-unknown-linux-gnu";
  pythonRuntime = pkgs.runCommand "tensorflow-serving-python-runtime" { } ''
    mkdir $out
    ln -s ${python}/bin/python${python.pythonVersion} $out/python
    ln -s ${python}/include/python${python.pythonVersion} $out/include
    ln -s ${python}/lib $out/lib
    touch $out/WORKSPACE $out/REPO.bazel
    ${python.interpreter} -I - > $out/BUILD.bazel <<'EOF'
    import sys
    v = sys.version_info
    assert f"{v.major}.{v.minor}" == "${python.pythonVersion}"
    print(f"""# Nix's Python {v.major}.{v.minor}.{v.micro} as Bazel's Python toolchain.
    load("@rules_python//python/private:local_runtime_repo_setup.bzl", "define_local_runtime_toolchain_impl")

    define_local_runtime_toolchain_impl(
        name = "local_runtime",
        major = "{v.major}",
        minor = "{v.minor}",
        micro = "{v.micro}",
        abi_flags = "{sys.abiflags}",
        os = "@platforms//os:linux",
        implementation_name = "{sys.implementation.name}",
        interpreter_path = "${python}/bin/python${python.pythonVersion}",
        interface_library = None,
        libraries = ["lib/libpython${python.pythonVersion}.so"],
        defines = [],
        abi3_interface_library = None,
        abi3_libraries = ["lib/libpython3.so"],
        additional_dlls = [],
    )""")
    EOF
  '';

  # Lists the Python repositories and fails if rules_python created a
  # python-build-standalone one (it marks them with STANDALONE_INTERPRETER).
  checkPythonRepos = ''
    echo "Python repositories:"
    ls -ld "$bazelOut"/external/*python*/
    if find "$bazelOut/external/" -maxdepth 2 -name STANDALONE_INTERPRETER | grep .; then
      echo "a python-build-standalone interpreter was fetched" >&2
      exit 1
    fi
  '';

  # Bazel's build. It keeps the recorded data of its final link and of a
  # gRPC-consuming compile (link, see bazel/relink-kit.py) and the environment
  # those actions ran in (record); stock turns them into the relink kit.
  build = buildBazelPackage {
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
      python
      pkgs.which
      pkgs.autoconf
      pkgs.automake
      pkgs.libtool
      pkgs.xxd
      pkgs.perl
    ];

    fetchAttrs = {
      nativeBuildInputs = [
        python
        pkgs.git
        pkgs.which
      ];

      PYTHONDONTWRITEBYTECODE = "1";

      buildPhase = ''
        runHook preBuild
        BAZEL_USE_CPP_ONLY_TOOLCHAIN=1 USER=homeless-shelter bazel \
          --batch --output_base="$bazelOut" --output_user_root="$bazelUserRoot" \
          build --nobuild --curses=no --loading_phase_threads=1 \
          ${lib.concatStringsSep " " bazelFlags} ${target}
        ${checkPythonRepos}
        runHook postBuild
      '';

      hash = "sha256-R1fPkvU39jiKSpo3zNk5VArpqXDlEo5WI+AfBqUU3pM=";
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
      # Only the build itself is renamed: the fetch derivation keeps its name
      # (tensorflow-serving-<version>-deps.tar.gz) and hash.
      name = "tensorflow-serving-build-${version}";
      outputs = [ "out" "link" "record" ];
      # The multiple-outputs fixup moves every include/ to outputInclude,
      # which would otherwise be out; the headers belong to the kit. It would
      # also make out propagate outputInclude, which puts the kit data and its
      # toolchain into out's closure; nothing is propagated.
      outputInclude = "link";
      propagatedBuildOutputs = [ ];
      # Bazel's toolchain sets the compile and link flags; the binary and the
      # kit's objects are kept exactly as Bazel wrote them.
      hardeningDisable = [ "all" ];
      dontStrip = true;
      dontPatchELF = true;

      # rules_python's py_binary stubs start with #!/usr/bin/env python3,
      # which the sandbox lacks. The fetched tf_wheel_version_suffix was
      # generated without ML_WHEEL_TYPE; Bazel regenerates it (no download)
      # with the build's --repo_env.
      #
      # The build rule has hardening off (deps/libs/native's wrapper hook fails a
      # compile with it): Bazel's local toolchain (cc_configure) adds
      # -fstack-protector to every compile and -D_FORTIFY_SOURCE=1 to -c opt's.
      # A --nobuild run generates @local_config_cc, whose toolchain config then
      # drops those two flags; nixpkgs' Bazel takes the existing repository as
      # up to date, so the build compiles with the edited config.
      preBuild = ''
        rm -rf "$bazelOut/external/tf_wheel_version_suffix" \
          "$bazelOut/external/@tf_wheel_version_suffix.marker"
        substituteInPlace "$bazelOut/external/rules_python/python/private/py_runtime_info.bzl" \
          --replace-fail '"#!/usr/bin/env python3"' '"#!${python}/bin/python3"'

        BAZEL_USE_CPP_ONLY_TOOLCHAIN=1 USER=homeless-shelter bazel \
          --batch --output_base="$bazelOut" --output_user_root="$bazelUserRoot" \
          build --nobuild --curses=no $bazelFlags $bazelBuildFlags ${target}
        substituteInPlace "$bazelOut/external/local_config_cc/BUILD" \
          --replace-fail '"-fstack-protector",' "" \
          --replace-fail '"-D_FORTIFY_SOURCE=1",' ""
        if grep -E -e '-fstack-protector|-D_FORTIFY_SOURCE' "$bazelOut/external/local_config_cc/BUILD"; then
          echo "Bazel's local toolchain still adds hardening flags" >&2
          exit 1
        fi
      '';

      # Record the final link and a gRPC-consuming compile of the binary from
      # the analysed action graph, and copy the link's inputs into the kit.
      # nixpkgs' Bazel passes its own environment on to the actions it runs
      # (aquery shows only what it adds), so record that environment too, as
      # buildBazelPackage started Bazel.
      postBuild = ''
        ${checkPythonRepos}
        BAZEL_USE_CPP_ONLY_TOOLCHAIN=1 USER=homeless-shelter env -0 > "$NIX_BUILD_TOP/bazel-env"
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
          "$NIX_BUILD_TOP/link.json" "$NIX_BUILD_TOP/compile.json" \
          "$NIX_BUILD_TOP/bazel-env" $link $record
        runHook postInstall
      '';
    };

    meta.platforms = [ "x86_64-linux" ];
  };

  # The stock binary (out, Bazel's own) and the relink kit (link). No Bazel
  # runs here, so the kit's scripts change without rebuilding TensorFlow. The
  # kit replays the recorded commands in the environment of Bazel's actions,
  # trimmed by bazel/replay-env.py to what the compiler and linker wrappers
  # read: it runs outside a Nix build, on any directory, and its closure is
  # the toolchain's.
  stock = pkgs.runCommand "tensorflow-serving-${version}"
    {
      outputs = [ "out" "link" ];
      exportReferencesGraph = [ "toolchain-graph" stdenv.cc ];
      passthru = {
        inherit build version boostSrc;
        # Bazel's flags are the core's own: a build type of TF Serving's would
        # rebuild TensorFlow. Bazel's local toolchain in -c opt compiles -O2 -g0
        # (-DNDEBUG, the kit's cxxflags); the binary has no DWARF.
        stackbenchBuild = {
          build_type = null;
          opt = "-O2";
          debug = false;
          source = "Bazel -c opt (local toolchain -O2 -g0) with Serving's --config=release (-mavx -msse4.2)";
          # Bazel writes no compile commands to check.
          checked = false;
        };
      };
      meta.platforms = [ "x86_64-linux" ];
    } ''
    mkdir -p $out/bin $link/bin $link/share
    ln -s ${build.out}/bin/tensorflow_model_server $out/bin/tensorflow_model_server

    # The link inputs (1.5 GiB) stay in the build's output.
    ln -s ${build.link}/root $link/root
    cp -r ${build.link}/include $link/include
    cp ${build.link}/cxxflags $link/cxxflags
    cp ${build.link}/share/link-head ${build.link}/share/link-tail \
      ${build.link}/share/link-cc $link/share/
    ${python.interpreter} -I ${./bazel/replay-env.py} toolchain-graph ${build.out} \
      ${build.link} ${build.record} $link/share

    cc=$(< $link/share/link-cc)
    substitute ${./bazel/tfs-relink.sh} $link/bin/tfs-relink \
      --subst-var-by shell ${pkgs.bash}/bin/bash \
      --subst-var-by env ${pkgs.coreutils}/bin/env \
      --subst-var-by kit $link
    substitute ${./bazel/tfs-cxx.sh} $link/bin/tfs-cxx \
      --subst-var-by shell ${pkgs.bash}/bin/bash \
      --subst-var-by env ${pkgs.coreutils}/bin/env \
      --subst-var-by kit $link \
      --subst-var-by cxx "$(dirname "$cc")/clang++"
    chmod +x $link/bin/*
  '';

  # Replays the link in a caller environment polluted with Nix compiler and
  # linker wrapper variables and requires the bytes Bazel wrote, checks that
  # tfs-cxx ignores the caller's NIX_CFLAGS_COMPILE, then relinks with a
  # --wrap=main hook compiled by tfs-cxx against the kit's gRPC headers: the
  # way the variant installs its engine. The replay environment must not
  # enforce the wrappers' purity (which rejects the caller's paths outside a
  # Nix build), and the kit's closure must hold neither Bazel nor a JDK.
  relink-kit = pkgs.runCommand "tensorflow-serving-relink-kit-test"
    {
      exportReferencesGraph = [ "kit-graph" stock.link ];
    } ''
    kit=${stock.link}
    cd "$TMPDIR"
    mkdir -p $out

    for env in link-env compile-env; do
      if tr '\0' '\n' < $kit/share/$env | grep -E '^(NIX_ENFORCE_PURITY|NIX_BUILD_TOP)='; then
        echo "share/$env ties the replay to the Nix build" >&2
        exit 1
      fi
    done
    grep '^/nix/store/' kit-graph | sort -u > kit-closure
    if grep -E '^/nix/store/[a-z0-9]{32}-.*(bazel|jdk|zulu|temurin|graalvm)' kit-closure; then
      echo "the kit's closure holds Bazel or a JDK" >&2
      exit 1
    fi

    check_version() {
      grep -F 'TensorFlow ModelServer: ${version}' "$1"
      grep -F 'TensorFlow Library: ${version}' "$1"
    }

    pollute() {
      NIX_LDFLAGS='-L/nonexistent -rpath /nonexistent' \
      NIX_HARDENING_ENABLE='pie fortify stackprotector' \
      NIX_CFLAGS_COMPILE='-DPOLLUTED=1' \
      NIX_CFLAGS_LINK='-Wl,-rpath,/nonexistent' \
      NIX_DONT_SET_RPATH=1 \
      NIX_CC_WRAPPER_TARGET_HOST_${stdenv.cc.suffixSalt}=1 \
      NIX_BINTOOLS_WRAPPER_TARGET_HOST_${stdenv.cc.suffixSalt}=1 \
      "$@"
    }

    pollute $kit/bin/tfs-relink plain
    cmp plain ${stock}/bin/tensorflow_model_server
    echo "the replay is byte-identical to the Bazel-built binary"
    ./plain --version > plain.log 2>&1
    cat plain.log
    check_version plain.log
    rm plain

    printf '#ifdef POLLUTED\n#error the caller environment reached the compiler\n#endif\n' > polluted.cc
    # The control: the same environment does reach the bare compiler wrapper:
    # its hardening, which the wrapper's hook (deps/libs/native) refuses, and,
    # without that, its defines.
    if pollute ${stdenv.cc}/bin/clang++ -fsyntax-only polluted.cc 2> control.log; then
      echo "the polluted environment does not reach ${stdenv.cc}" >&2
      exit 1
    fi
    grep -F 'stackbench: compiler hardening' control.log
    if pollute env NIX_HARDENING_ENABLE= ${stdenv.cc}/bin/clang++ -fsyntax-only polluted.cc 2> control.log; then
      echo "the polluted environment does not reach ${stdenv.cc}" >&2
      exit 1
    fi
    grep -F 'the caller environment reached the compiler' control.log
    pollute $kit/bin/tfs-cxx -fsyntax-only polluted.cc

    $kit/bin/tfs-cxx -O2 -c ${./bazel/relink-test/hook.cc} -o hook.o
    $kit/bin/tfs-relink hooked -Wl,--wrap=main hook.o
    ./hooked --version > hooked.log 2>&1
    cat hooked.log
    grep -F 'tfs-relink-hook: SetEventEngineFactory at 0x' hooked.log
    check_version hooked.log
    rm hooked

    cp plain.log hooked.log kit-closure $out/
  '';

  # The derivations that run Bazel hold only its recorded data: the kit's
  # scripts are written by stock, so editing them reruns no Bazel build.
  relink-kit-placement = pkgs.runCommand "tensorflow-serving-relink-kit-placement-test" { } ''
    for drv in ${builtins.unsafeDiscardOutputDependency build.drvPath} \
        ${builtins.unsafeDiscardOutputDependency build.deps.drvPath}; do
      if grep -F -e tfs-relink -e tfs-cxx $drv; then
        echo "$drv runs Bazel and mentions the kit's scripts" >&2
        exit 1
      fi
    done
    touch $out
  '';

  # The binary's closure holds neither the relink kit nor the compiler
  # toolchain it references.
  stock-closure = pkgs.runCommand "tensorflow-serving-stock-closure-test"
    {
      exportReferencesGraph = [ "graph" stock.out ];
    } ''
    grep '^/nix/store/' graph | sort -u > closure
    cat closure
    for path in ${stock.link} ${build.link} ${build.record} \
        ${stdenv.cc} ${stdenv.cc.cc} ${stdenv.cc.bintools} \
        ${stdenv.cc.bintools.bintools} ${lib.getDev stdenv.cc.libc}; do
      if grep -qxF "$path" closure; then
        echo "$path is in the closure of ${stock.out}" >&2
        exit 1
      fi
    done
    cp closure $out
  '';
in
{
  inherit stock;
  tests = { inherit relink-kit relink-kit-placement stock-closure; };
}
