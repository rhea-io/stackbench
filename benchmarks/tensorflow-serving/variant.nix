# makeVariant { backend } builds TensorFlow Serving on the socket-mux EventEngine.
#
# No Bazel runs here: the variant re-links the stock build's retained link
# inputs (core.stock.link, the relink kit) with the engine. The engine's C++
# is compiled once, with the kit's compiler and ABI flags, for every backend;
# only the final link takes a backend's owner core.
{ pkgs, lib, core, engine, model, client }:

let
  version = "2.21.0";
  kit = core.stock.link;
  dataset = import ./model/dataset.nix { inherit pkgs; };

  # Runs a kit tool without any NIX_* variable of the compiler wrappers
  # (NIX_CFLAGS_COMPILE*, NIX_LDFLAGS*, NIX_HARDENING_ENABLE*, roles, ...), so
  # every path and flag of a compile or link is passed explicitly. NIX_STORE
  # stays: the wrappers take it as the store prefix, not as flags. Before
  # using it, a build sets poisoned wrapper flags that fail any compile or
  # link they would reach (in a stdenv with a C compiler, whose wrapper role
  # variables make the kit's wrappers read them).
  withoutWrapperEnv = ''
    withoutWrapperEnv() {
      local unset=() name
      for name in "''${!NIX_@}"; do
        case $name in
          NIX_STORE) ;;
          NIX_*) unset+=(-u "$name") ;;
        esac
      done
      env "''${unset[@]}" "$@"
    }
    export NIX_CFLAGS_COMPILE="-include /tfs-variant/leaked-NIX_CFLAGS_COMPILE.h"
    export NIX_LDFLAGS="-L/tfs-variant/leaked-NIX_LDFLAGS -ltfs-variant-leaked-NIX_LDFLAGS"
  '';

  # The engine's backend-neutral C++ (engine.cxxSources) and the --wrap=main
  # hook, compiled once with the kit's tfs-cxx. tfs_owner.h is the same
  # header for every backend, so the linux owner core supplies it here and
  # these objects serve every backend's link. No -g, as for Bazel's objects:
  # debug information would name the kit's headers, and so keep the kit in
  # the variant's runtime closure.
  engineObjects = pkgs.runCommandCC "tensorflow-serving-engine-objects-${version}" { } ''
    ${withoutWrapperEnv}
    compile() {
      withoutWrapperEnv ${kit}/bin/tfs-cxx -O2 -Wall -Wextra -Werror \
        -I${engine.cxxSources} -I${engine.ownerCore { backend = "linux"; }}/include \
        -c "$1" -o "$out/lib/tfs-engine/$2.o"
    }
    mkdir -p "$out/lib/tfs-engine"
    for source in ${engine.cxxSources}/*.cc; do
      compile "$source" "$(basename "$source" .cc)"
    done
    compile ${./variant/hook.cc} hook
    ls "$out/lib/tfs-engine"
  '';

  makeVariant = { backend }:
    let
      ownerCore = engine.ownerCore { inherit backend; };
    in
    pkgs.stdenv.mkDerivation {
      pname = "tensorflow-serving-${backend}";
      inherit version;
      dontUnpack = true;
      nativeBuildInputs = [ pkgs.patchelf ];

      # Link order:
      # - PRE (before the recorded inputs): -Wl,--wrap=main and the engine
      #   objects. Plain objects are always linked, and their references to
      #   gRPC and abseil (SetEventEngineFactory, ...) are undefined when gold
      #   reaches the recorded --start-lib groups, which then supply them.
      # - POST (after every recorded input): libtfs_owner.a, which only the
      #   engine objects use, followed by its ldflags (socket-mux, the stack
      #   executor and their libraries, in their dependency order). The
      #   ldflags turn on --as-needed for their shared libraries;
      #   --push-state/--pop-state restore the recorded link's -no-as-needed
      #   for the libraries the compiler driver appends (libstdc++, libc...).
      buildPhase = ''
        runHook preBuild
        ${withoutWrapperEnv}
        read -ra ownerLdflags < ${ownerCore}/share/tfs-owner/ldflags
        mkdir -p "$out/bin"
        withoutWrapperEnv ${kit}/bin/tfs-relink "$out/bin/tensorflow_model_server" \
          -Wl,--wrap=main ${engineObjects}/lib/tfs-engine/*.o \
          -- ${ownerCore}/lib/libtfs_owner.a \
          -Wl,--push-state "''${ownerLdflags[@]}" -Wl,--pop-state
        runHook postBuild
      '';

      doInstallCheck = true;
      installCheckPhase = ''
        runHook preInstallCheck
        bin=$out/bin/tensorflow_model_server

        "$bin" --version > version.log 2>&1
        cat version.log
        grep -F 'TensorFlow ModelServer: ${version}' version.log
        grep -F 'TensorFlow Library: ${version}' version.log

        # The interpreter, the run path and every needed library are in the store.
        interpreter=$(patchelf --print-interpreter "$bin")
        [[ $interpreter == "$NIX_STORE"/* && -e $interpreter ]]
        IFS=: read -ra runpath <<< "$(patchelf --print-rpath "$bin")"
        for dir in "''${runpath[@]}"; do
          [[ $dir == "$NIX_STORE"/* ]] || { echo "run path outside the store: $dir" >&2; exit 1; }
        done
        for needed in $(patchelf --print-needed "$bin"); do
          found=
          for dir in "''${runpath[@]}"; do
            [[ -e $dir/$needed ]] && { found=$dir/$needed; break; }
          done
          [[ -n $found ]] || { echo "$needed is not in the run path" >&2; exit 1; }
          echo "NEEDED $needed: $found"
        done

        # The engine refuses to start TF Serving's main (which would print the
        # version and exit 0).
        status=0
        TFS_ENGINE_OWNERS=0 "$bin" --version > zero-owners.log 2>&1 || status=$?
        cat zero-owners.log
        [[ $status == 2 ]] || { echo "TFS_ENGINE_OWNERS=0 exited with $status, not 2" >&2; exit 1; }
        grep -F 'TFS_ENGINE_OWNERS' zero-owners.log
        runHook postInstallCheck
      '';

      # Kept exactly as linked: unstripped, with the linker's run path.
      dontStrip = true;
      dontPatchELF = true;
      # The kit is a build input only.
      disallowedReferences = [ kit ];

      passthru = { inherit backend ownerCore engineObjects; };
      meta = {
        description = "TensorFlow Serving ${version} on the socket-mux EventEngine (${backend})";
        platforms = [ "x86_64-linux" ];
        mainProgram = "tensorflow_model_server";
      };
    };

  checkPython = pkgs.python3.withPackages (ps: [ ps.tensorflow ps.numpy ]);

  linux = makeVariant { backend = "linux"; };
in
{
  inherit makeVariant;

  tests = {
    linux-smoke = pkgs.runCommand "tensorflow-serving-test-linux-smoke"
      {
        nativeBuildInputs = [ checkPython pkgs.grpcurl ];
        env = {
          TF_CPP_MIN_LOG_LEVEL = "1";
          CUDA_VISIBLE_DEVICES = "";
        };
      } ''
      export HOME=$TMPDIR
      set -o pipefail
      python3 -I ${./variant/check_smoke.py} linux \
        ${linux}/bin/tensorflow_model_server ${model.model} \
        ${client.client}/bin/tfs-ranking-load \
        ${client.client}/share/tensorflow-serving/predict.protoset ${dataset} 2>&1 | tee smoke.log
      grep -q '^linux smoke ok$' smoke.log
      install -Dm644 smoke.log "$out/smoke.log"
    '';
  };
}
