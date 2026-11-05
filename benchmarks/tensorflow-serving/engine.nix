# gRPC EventEngine over socket-mux: ownerCore { backend } builds it, cxxSources are its sources.
{ pkgs, lib, libs, socket-mux }:

let
  stdenv = libs.selectStdenv { build_type = "RelWithDebInfo"; };

  # The C owner core for one socket-mux backend. Only these C sources see the
  # socket-mux headers, USE_<BACKEND> and worker-only compile options; they
  # export tfs_owner.h. share/tfs-owner/ldflags holds the absolute link
  # arguments a final link appends after libtfs_owner.a.
  buildOwnerCore = { backend, sanitize ? "" }:
    let
      mux = socket-mux.makeSocketMux {
        inherit backend;
        # as HAProxy and Knot: Seastar's allocator stays private to Seastar
        seastarPrivateAllocator = backend == "seastar";
      };
    in
    stdenv.mkDerivation {
      pname = "tfs-owner-core-${backend}${lib.optionalString (sanitize != "") "-sanitized"}";
      version = "0.1.0";
      src = lib.cleanSource ./engine/owner;
      nativeBuildInputs = [ pkgs.cmake pkgs.ninja pkgs.pkg-config ];
      # The joined socket-mux package propagates the executor and DPDK.
      buildInputs = [ mux ];
      dontUseCmakeConfigure = true;
      configurePhase = ''
        runHook preConfigure
        cmake -S . -B build -G Ninja \
          -DTFS_BACKEND=${lib.escapeShellArg backend} \
          -DTFS_SANITIZE=${lib.escapeShellArg sanitize} \
          -DSocketMux_DIR=${mux}/lib/socketmux
        runHook postConfigure
      '';
      buildPhase = ''
        runHook preBuild
        cmake --build build -j$NIX_BUILD_CORES
        runHook postBuild
      '';
      installPhase = ''
        runHook preInstall
        install -Dm644 tfs_owner.h "$out/include/tfs_owner.h"
        install -Dm644 build/libtfs_owner.a "$out/lib/libtfs_owner.a"
        # Absolute paths only: -l<name> is resolved here, with the search path
        # of this link, GNU ld scripts are replaced by the libraries they name,
        # and every shared library directory becomes a run path.
        searchDirs=()
        for flag in $NIX_LDFLAGS; do
          case $flag in -L/*) searchDirs+=("''${flag#-L}") ;; esac
        done
        resolve() {
          local name=$1 dir candidate
          for dir in "''${searchDirs[@]}"; do
            if [[ $name == :* ]]; then
              candidate="$dir/''${name#:}"
              [[ -e $candidate ]] && { echo "$candidate"; return; }
            else
              for candidate in "$dir/lib$name.so" "$dir/lib$name.a"; do
                [[ -e $candidate ]] && { echo "$candidate"; return; }
              done
            fi
          done
          echo "ldflags: cannot resolve -l$name" >&2
          return 1
        }
        args=()
        declare -A runpaths=()
        library() {
          local path=$1 token
          case $path in
            -l*) path=$(resolve "''${path#-l}") ;;
            /*) ;;
            *) path=$(resolve ":$path") ;;
          esac
          test -e "$path" || { echo "ldflags: missing $path" >&2; return 1; }
          if [[ $(head -c 4 "$path" | tr -d '\177') == ELF || $(head -c 7 "$path") == '!<arch>' ]]; then
            [[ $path != *.so* ]] || runpaths["$(dirname "$path")"]=1
            args+=("$path")
            return
          fi
          # A GNU ld script: its INPUT and GROUP members, AS_NEEDED ones included.
          for token in $(tr '\n' ' ' < "$path" | sed -E 's:/\*([^*]|\*+[^*/])*\*+/::g; s/OUTPUT_FORMAT *\([^)]*\)//g; s/(GROUP|INPUT|AS_NEEDED)//g; s/[()]/ /g'); do
            library "$token"
          done
        }
        while IFS= read -r arg; do
          case $arg in
            "") ;;
            -L[^/]* | -Wl,-L[^/]* | -Wl,--dependency-file*)
              echo "ldflags: relative argument $arg" >&2; exit 1 ;;
            -l* | /*) library "$arg" ;;
            -*) args+=("$arg") ;;
            *) echo "ldflags: relative path $arg" >&2; exit 1 ;;
          esac
        done < build/ldflags
        for dir in "''${!runpaths[@]}"; do args+=("-Wl,-rpath,$dir"); done
        mkdir -p "$out/share/tfs-owner"
        echo "''${args[*]}" > "$out/share/tfs-owner/ldflags"
        echo "ldflags: $(cat "$out/share/tfs-owner/ldflags")"
        runHook postInstall
      '';
      # Keep debug information for profiling the final binaries.
      dontStrip = true;
      passthru = { inherit backend mux sanitize; };
      meta.description = "Owner core of the TensorFlow Serving EventEngine on socket-mux (${backend})";
    };

  # The owner core's C unit tests in the sandbox (loopback only):
  # - linux: the real socket-mux Linux backend with 2 owners, linked with
  #   libtfs_owner.a and share/tfs-owner/ldflags alone;
  # - fake: SIMULATION, a checking socket-mux double (tests/fake.c) under the
  #   real executor, with yielding and busy-poll owners;
  # - header: a C++ consumer of tfs_owner.h;
  # each again with the owner core and tests under ASan and UBSan.
  ownerCoreTests =
    let
      plain = buildOwnerCore { backend = "linux"; };
      sanitized = buildOwnerCore { backend = "linux"; sanitize = "address,undefined"; };
      sanitizerFlags = "-fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer";
    in
    stdenv.mkDerivation {
      name = "tfs-owner-core-tests";
      src = lib.cleanSource ./engine/tests;
      nativeBuildInputs = [ pkgs.jq ];
      dontConfigure = true;
      buildPhase = ''
        runHook preBuild
        set -o pipefail
        # <dir> <owner core> <extra compile flags...>
        build() {
          local dir=$1 core=$2
          shift 2
          local ldflags executor
          read -ra ldflags < "$core/share/tfs-owner/ldflags"
          executor=$(printf '%s\n' "''${ldflags[@]}" | grep '/libstack_executor\.a$')
          executor=$(dirname "$(dirname "$executor")")
          mkdir -p "$dir"
          # No socket-mux header or backend define: tfs_owner.h only.
          cc -std=gnu11 -O1 -g -Wall -Wextra -Werror "$@" -I"$core/include" suite.c \
            "$core/lib/libtfs_owner.a" "''${ldflags[@]}" -o "$dir/linux"
          c++ -std=c++17 -O1 -Wall -Wextra -Werror -pedantic "$@" -I"$core/include" header.cc \
            "$core/lib/libtfs_owner.a" "''${ldflags[@]}" -o "$dir/header"
          cc -std=gnu11 -O1 -g -Wall -Wextra -Werror "$@" -DUSE_LINUX \
            -I"${plain.mux}/include" -I"$executor/include" -c fake.c -o "$dir/fake.o"
          cc -std=gnu11 -O1 -g -Wall -Wextra -Werror "$@" -I"$core/include" suite.c "$dir/fake.o" \
            "$core/lib/libtfs_owner.a" "$executor/lib/libstack_executor.a" \
            -Wl,--wrap=stack_worker_capabilities,--wrap=stack_worker_yield -pthread -o "$dir/fake"
        }
        build plain ${plain}
        build sanitized ${sanitized} ${sanitizerFlags}
        runHook postBuild
      '';
      doCheck = true;
      checkPhase = ''
        runHook preCheck
        export ASAN_OPTIONS=detect_leaks=1:abort_on_error=1:strict_string_checks=1
        export UBSAN_OPTIONS=halt_on_error=1:print_stacktrace=1
        mkdir -p logs
        # <label> <binary> <owners> [VAR=value...]
        run() {
          local label=$1 binary=$2 owners=$3
          shift 3
          local stats="$TMPDIR/stats-$label/stats.json"
          mkdir -p "$(dirname "$stats")"
          echo "=== $label: $binary $owners owners $*"
          env "$@" timeout 600 "$binary" "$owners" "$stats" 2>&1 | tee "logs/$label.log"
          grep -q '^PASS all ' "logs/$label.log"
          jq -e --argjson owners "$owners" '
            .backend == "linux" and (.owners | length) == $owners and
            all(.owners[]; (keys == ["accepted", "connected", "received_bytes", "sent_bytes"]) and
                           all(.[]; type == "number" and . >= 0))' "$stats" > /dev/null
          echo "PASS $label stats file: $(cat "$stats")"
        }
        plain/header | tee logs/header.log
        run linux plain/linux 2
        run fake-yield plain/fake 2 TFS_FAKE_BUSY_POLL=0
        run fake-busy-poll plain/fake 3 TFS_FAKE_BUSY_POLL=1
        sanitized/header | tee logs/header-asan-ubsan.log
        run linux-asan-ubsan sanitized/linux 2
        run fake-asan-ubsan sanitized/fake 2 TFS_FAKE_BUSY_POLL=0
        grep -l 'fake owner rules' logs/fake-*.log | wc -l | grep -qx 3
        runHook postCheck
      '';
      installPhase = ''
        runHook preInstall
        mkdir -p "$out"
        cp -r logs "$out/"
        grep -h '^PASS' logs/*.log > "$out/summary"
        runHook postInstall
      '';
    };
in
{
  ownerCore = { backend }: buildOwnerCore { inherit backend; };
  # The gRPC-facing C++ part: tfs_engine.h and the sources a host compiles
  # once for every backend with its own compiler, public gRPC and abseil
  # headers and the owner core's tfs_owner.h.
  cxxSources = builtins.path { path = ./engine/cpp; name = "tfs-engine-cxx"; };
  tests = {
    owner-core = ownerCoreTests;
  };
}
