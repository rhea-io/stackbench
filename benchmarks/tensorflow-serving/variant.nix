# makeVariant { backend } builds TensorFlow Serving on the socket-mux EventEngine.
#
# No Bazel runs here: the variant re-links the stock build's retained link
# inputs (core.stock.link, the relink kit) with the engine. The engine's C++
# is compiled once, with the kit's compiler and ABI flags, for every backend;
# only the final link takes a backend's owner core.
{ pkgs, lib, libs, core, engine, model, client, build_type }:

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
  # header for every backend and comes from its source alone
  # (engine.ownerInclude), so these objects depend on no owner-core,
  # socket-mux or stack build and serve every backend's link. The build
  # type's optimisation, but no -g in any type, as for Bazel's objects:
  # debug information would name the kit's headers, and so keep the kit in
  # the variant's runtime closure.
  engineRecord = libs.buildType.follows
    {
      inherit build_type;
      source = "tfs-cxx ${libs.buildType.opt build_type}, never -g: debug info would keep the relink kit in the closure (tensorflow-serving variant.nix)";
    } // { debug = false; };
  engineObjects = pkgs.runCommandCC "tensorflow-serving-engine-objects-${version}" { } ''
    ${withoutWrapperEnv}
    compile() {
      withoutWrapperEnv ${kit}/bin/tfs-cxx ${engineRecord.opt} -Wall -Wextra -Werror \
        -I${engine.cxxSources} -I${engine.ownerInclude} \
        -c "$1" -o "$out/lib/tfs-engine/$2.o"
    }
    mkdir -p "$out/lib/tfs-engine"
    for source in ${engine.cxxSources}/*.cc; do
      compile "$source" "$(basename "$source" .cc)"
    done
    compile ${./variant/hook.cc} hook
    ls "$out/lib/tfs-engine"
  '';

  # Backend link settings appended after the owner core's ldflags.
  # - caladan: gold cannot parse Caladan's base.ld (INSERT AFTER .data, which
  #   places its .perthread section), so this link runs lld 18 (the kit's
  #   LLVM; ClickHouse links Caladan with lld too). --ld-path overrides the
  #   recorded -fuse-ld=gold; lld also takes the recorded --start-lib groups.
  #   -z nostart-stop-gc keeps gold's treatment of sections only referenced
  #   through __start_/__stop_ symbols under --gc-sections.
  linkArgs = {
    caladan = [
      "--ld-path=${pkgs.llvmPackages_18.bintools}/bin/ld.lld"
      "-Wl,-z,nostart-stop-gc"
    ];
  };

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
      # - The recorded link exports every TF symbol (-rdynamic). A symbol
      #   that a stack's shared library also defines would interpose on that
      #   library's own: Seastar's libstdc++ regex code (new string ABI) would
      #   run TF's old-ABI instantiations of the same names and abort in a
      #   static constructor, Seastar's protobuf and Boost code would run TF's
      #   protobuf, and the libraries of the DPDK drivers EAL loads at run
      #   time (OpenSSL's libcrypto, ...) TF's BoringSSL. A version script
      #   keeps exactly those TF and engine symbols (the stock binary's
      #   exports and the engine objects' definitions) local to the
      #   executable; TF still binds to them itself. The stack's own static
      #   code (socket-mux, the executor) keeps sharing its definitions with
      #   its libraries.
      # - A static stack archive's undefined reference to a symbol TF defines
      #   binds to TF's at link time. The only one, F-Stack's RAND_bytes
      #   (OpenSSL's prototype, BoringSSL's differs), is renamed by the owner
      #   core to a shim that calls BoringSSL's on purpose (engine.nix).
      # - The recorded run path names the Bazel build's lib directory, which
      #   does not exist; it is dropped, so that the Bazel build is not in
      #   the variant's runtime closure.
      buildPhase = ''
        runHook preBuild
        ${withoutWrapperEnv}
        read -ra ownerLdflags < ${ownerCore}/share/tfs-owner/ldflags
        bash ${./variant/stack-symbols.sh} ${ownerCore}/share/tfs-owner/ldflags stack-libraries > stack-symbols
        { nm -D --defined-only ${core.stock}/bin/tensorflow_model_server
          nm -g --defined-only ${engineObjects}/lib/tfs-engine/*.o; } |
          awk 'NF == 3 { sub(/@.*/, "", $3); print $3 }' | LC_ALL=C sort -u > tf-exports
        LC_ALL=C comm -12 stack-symbols tf-exports > hidden
        hideArgs=()
        if [[ -s hidden ]]; then
          { echo '{ local:'; sed 's/.*/  "&";/' hidden; echo '};'; } > hidden.map
          hideArgs=("-Wl,--version-script,$PWD/hidden.map")
        fi
        echo "TF symbols kept local, also defined by the stack's libraries: $(wc -l < hidden)"
        mkdir -p "$out/bin"
        withoutWrapperEnv ${kit}/bin/tfs-relink "$out/bin/tensorflow_model_server" \
          -Wl,--wrap=main ${engineObjects}/lib/tfs-engine/*.o \
          -- ${ownerCore}/lib/libtfs_owner.a \
          -Wl,--push-state "''${ownerLdflags[@]}" -Wl,--pop-state \
          ${lib.escapeShellArgs (linkArgs.${backend} or [ ])} "''${hideArgs[@]}"
        bin=$out/bin/tensorflow_model_server
        IFS=: read -ra runpath <<< "$(patchelf --print-rpath "$bin")"
        kept=()
        for dir in "''${runpath[@]}"; do
          if [[ -d $dir ]]; then
            kept+=("$dir")
          else
            echo "run path: dropping $dir, which does not exist"
          fi
        done
        if ((''${#kept[@]} != ''${#runpath[@]})); then
          # as linked: DT_RUNPATH or DT_RPATH
          force=()
          if readelf -d "$bin" | grep -qF '(RPATH)'; then force=(--force-rpath); fi
          patchelf "''${force[@]}" --set-rpath "$(IFS=:; echo "''${kept[*]}")" "$bin"
        fi
        runHook postBuild
      '';

      doInstallCheck = true;
      installCheckPhase = ''
        runHook preInstallCheck
        bin=$out/bin/tensorflow_model_server
        test -x "$bin"
      '' + lib.optionalString (backend == "linux") ''
        # Only Linux's controller starts without the stack's hardware.
        "$bin" --version > version.log 2>&1
        cat version.log
        grep -F 'TensorFlow ModelServer: ${version}' version.log
        grep -F 'TensorFlow Library: ${version}' version.log
      '' + ''

        # The interpreter, the run path and every needed library are in the store.
        interpreter=$(patchelf --print-interpreter "$bin")
        [[ $interpreter == "$NIX_STORE"/* && -e $interpreter ]]
        IFS=: read -ra runpath <<< "$(patchelf --print-rpath "$bin")"
        for dir in "''${runpath[@]}"; do
          [[ $dir == "$NIX_STORE"/* ]] || { echo "run path outside the store: $dir" >&2; exit 1; }
          [[ -d $dir ]] || { echo "run path entry $dir does not exist" >&2; exit 1; }
        done
        for needed in $(patchelf --print-needed "$bin"); do
          found=
          # A library without a soname is needed by its absolute path
          # (gVisor's, Demikernel's).
          if [[ $needed == /* ]]; then
            [[ $needed == "$NIX_STORE"/* && -e $needed ]] && found=$needed
          fi
          for dir in "''${runpath[@]}"; do
            [[ -z $found && -e $dir/$needed ]] && { found=$dir/$needed; break; }
          done
          [[ -n $found ]] || { echo "$needed is not in the run path" >&2; exit 1; }
          echo "NEEDED $needed: $found"
        done

        # No TF or engine definition the binary exports interposes on a stack
        # library's own (stack-symbols and tf-exports of the build phase).
        nm -D --defined-only "$bin" | awk 'NF == 3 { sub(/@.*/, "", $3); print $3 }' | LC_ALL=C sort -u |
          LC_ALL=C comm -12 - stack-symbols | LC_ALL=C comm -12 - tf-exports > interposing
        if [[ -s interposing ]]; then
          echo "exported symbols interposing on the stack's libraries:" >&2
          head -50 interposing >&2
          exit 1
        fi

        # Those libraries include every DPDK driver EAL loads: the pmds-*
        # directory next to the stack's librte_eal.so. A static EAL (ntcp's
        # librte_eal.a) loads none: its drivers are linked in.
        eal=$(tr ' ,' '\n\n' < ${ownerCore}/share/tfs-owner/ldflags | { grep -E '^/.*/librte_eal\.so' || true; } | sort -u)
        if [[ -n $eal ]]; then
          [[ $(wc -l <<< "$eal") == 1 ]] || { echo "more than one EAL: $eal" >&2; exit 1; }
          drivers=0
          for pmd in "$(dirname "$eal")"/dpdk/pmds-*/*.so; do
            [[ -e $pmd ]] || continue
            grep -qxF "$(readlink -f "$pmd")" stack-libraries ||
              { echo "DPDK driver $pmd is not among the stack's libraries" >&2; exit 1; }
            drivers=$((drivers + 1))
          done
          ((drivers > 0)) || { echo "no DPDK driver next to $eal" >&2; exit 1; }
          echo "DPDK drivers among the stack's libraries: $drivers"
        fi
      '' + lib.optionalString (backend == "fstack") ''

        # F-Stack's randomness is BoringSSL's, through the owner core's shim
        # (engine.nix): no F-Stack object references RAND_bytes, F-Stack's
        # ff_arc4rand calls the shim, the shim the executable's own
        # (BoringSSL's) RAND_bytes, and OpenSSL's libcrypto.so is not needed.
        if nm -A -u ${ownerCore}/lib/libfstack-tfs.a | grep -E ' RAND_bytes$'; then
          echo "an F-Stack object still references RAND_bytes" >&2; exit 1
        fi
        nm -S --defined-only "$bin" > symbols
        # (local if libcrypto.so's are hidden, see the build phase)
        [[ $(grep -cE ' [Tt] RAND_bytes$' symbols) == 1 ]] || { echo "not one RAND_bytes definition" >&2; exit 1; }
        disassemble() {
          local address size
          read -r address size < <(awk -v name="$1" '($3 == "T" || $3 == "t") && $4 == name { print $1, $2 }' symbols)
          [[ -n $address ]] || { echo "$1 is not defined" >&2; return 1; }
          objdump -d --no-show-raw-insn --start-address=$((16#$address)) \
            --stop-address=$((16#$address + 16#$size)) "$bin" | tee "$1.s"
        }
        disassemble ff_arc4rand > /dev/null
        grep -E '(call|jmp) +[0-9a-f]+ <tfs_fstack_RAND_bytes>$' ff_arc4rand.s
        disassemble tfs_fstack_RAND_bytes
        grep -E '(call|jmp) +[0-9a-f]+ <RAND_bytes>$' tfs_fstack_RAND_bytes.s
        if patchelf --print-needed "$bin" | grep -F libcrypto; then
          echo "libcrypto.so is needed" >&2; exit 1
        fi
      '' + ''

        # The engine refuses to start TF Serving's main (which would print the
        # version and exit 0).
        status=0
        TFS_ENGINE_OWNERS=0 "$bin" --version > zero-owners.log 2>&1 || status=$?
        cat zero-owners.log
        [[ $status == 2 ]] || { echo "TFS_ENGINE_OWNERS=0 exited with $status, not 2" >&2; exit 1; }
        grep -F 'TFS_ENGINE_OWNERS' zero-owners.log
        status=0
        TFS_ENGINE_CPU_BASE=-1 "$bin" --version > bad-cpu-base.log 2>&1 || status=$?
        cat bad-cpu-base.log
        [[ $status == 2 ]] || { echo "TFS_ENGINE_CPU_BASE=-1 exited with $status, not 2" >&2; exit 1; }
        grep -F 'TFS_ENGINE_CPU_BASE' bad-cpu-base.log
        runHook postInstallCheck
      '';

      # Kept as linked: unstripped, with the linker's run path less the
      # directories that do not exist.
      dontStrip = true;
      dontPatchELF = true;
      # The kit is a build input only; the Bazel build is not needed.
      disallowedReferences = [ kit core.stock.build ];

      passthru = {
        inherit backend ownerCore engineObjects;
        stackbenchVariantBuild = libs.buildType.variant {
          inherit build_type;
          layers = ownerCore.mux.stackbenchLayers // {
            app = libs.buildType.recordOf core.stock;
            engine = engineRecord;
            owner_core = libs.buildType.recordOf ownerCore;
            dpdk = libs.buildType.recordOf ownerCore.dpdk;
          };
        };
      };
      meta = {
        description = "TensorFlow Serving ${version} on the socket-mux EventEngine (${backend})";
        platforms = [ "x86_64-linux" ];
        mainProgram = "tensorflow_model_server";
      };
    };

  checkPython = pkgs.python3.withPackages (ps: [ ps.tensorflow ps.numpy ]);

  linux = makeVariant { backend = "linux"; };

  # Native API symbols each backend's socket-mux adapter calls (nm -C); one
  # referenced from a shared library counts.
  adapterSymbols = {
    linux = "mux_epoll_wait";
    gvisor = "gvisor_";
    ix = "ix_";
    mtcp = "mtcp_";
    tas = "tas_";
    caladan = "tcp_readv2|tcp_dial_nonblocking|tcp_qclose";
    seastar = "seastar::";
    vpp = "vppcom_";
    iip = "iip_";
    fstack = "ff_";
    demikernel = "demi_";
    ntcp = "ntcp_mux_";
  };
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

    # Every backend's binary carries the engine, its main hook, socket-mux
    # and its backend's native API (static inspection, nothing runs).
    adapter-symbols = pkgs.runCommand "tensorflow-serving-test-adapter-symbols"
      { nativeBuildInputs = [ pkgs.binutils ]; }
      (''
        set -o pipefail
        check() {
          local backend=$1 bin=$2 pattern=$3 symbol
          nm -C "$bin" > symbols
          for symbol in tfs_engine_main __wrap_main mux_epoll_wait; do
            grep -qE " $symbol(\(|$)" symbols || { echo "$backend: no $symbol" >&2; exit 1; }
          done
          echo "$backend: $(grep -cE " ($pattern)" symbols) symbols matching $pattern"
          grep -qE " ($pattern)" symbols || { echo "$backend: no $pattern symbol" >&2; exit 1; }
        }
      '' + lib.concatMapStrings
        (backend: ''
          check ${backend} ${makeVariant { inherit backend; }}/bin/tensorflow_model_server ${lib.escapeShellArg adapterSymbols.${backend}} | tee -a summary
        '')
        (import ./backends.nix) + ''
        install -Dm644 summary "$out/summary"
      '');
  };
}
