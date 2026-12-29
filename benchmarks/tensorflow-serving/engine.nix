# gRPC EventEngine over socket-mux: ownerCore { backend } builds it, cxxSources are its sources.
{ pkgs, lib, libs, socket-mux, build_type }:

let
  # These backends follow the tree's compiler. The others always use Clang.
  treeCompilerBackends = [ "caladan" "fstack" "demikernel" "ix" "ntcp" ];
  compilerFor = backend: if builtins.elem backend treeCompilerBackends then libs.compiler else "clang";
  # TF Serving is a clang PIE; GCC's archives (socket-mux, the executor, the
  # owner core) are not PIC unless asked (IX's link is non-PIE, ix.ld).
  picBackends = [ "caladan" "fstack" "demikernel" "ntcp" ];
  stdenvFor = backend: libs.selectStdenv { compiler = compilerFor backend; build_type = "RelWithDebInfo"; };

  # tfs_owner.h alone: what the backend-neutral C++ engine compiles against,
  # without any owner-core, socket-mux or stack build.
  ownerInclude = builtins.path {
    path = ./engine/owner;
    name = "tfs-owner-include";
    filter = path: _: baseNameOf path == "tfs_owner.h";
  };

  # The socket-mux package of a backend, with ClickHouse's arguments (the
  # other large C++ application with a C owner core), so that the stacks
  # it built are reused.
  muxFor = backend: socket-mux.makeSocketMux {
    inherit backend;
    compiler = compilerFor backend;
    inherit build_type;
    # as HAProxy, Knot and ClickHouse: Seastar's allocator stays private to
    # Seastar
    seastarPrivateAllocator = backend == "seastar";
    pic = builtins.elem backend picBackends;
  };

  # The C owner core for one socket-mux backend. Only these C sources see the
  # socket-mux headers, USE_<BACKEND> and worker-only compile options; they
  # export tfs_owner.h. share/tfs-owner/ldflags holds the absolute link
  # arguments a final link appends after libtfs_owner.a.
  buildOwnerCore = { backend, sanitize ? "" }:
    let
      mux = muxFor backend;
      pic = builtins.elem backend picBackends;
      stdenv = stdenvFor backend;
      record = libs.buildType.follows {
        checked = true;
        inherit build_type;
        source = "CMAKE_BUILD_TYPE=${build_type}, CMake's flags of the type (tensorflow-serving engine/owner)";
      };
      # F-Stack's archive is not PIC; TF Serving is a PIE. As ClickHouse:
      # the same F-Stack rebuilt with -fPIC, found first by pkg-config.
      picFstack = mux.backendLibs.overrideAttrs (old: {
        pname = "fstack-pic";
        env = (old.env or { }) // {
          NIX_CFLAGS_COMPILE = "${old.env.NIX_CFLAGS_COMPILE or ""} -fPIC";
        };
      });
      # The DPDK the stack itself was built with, as HAProxy selects it: the
      # stack's own (passthru or input) where it has one, else socket-mux's.
      nativeDpdkInputs = lib.unique (lib.filter
        (dep: lib.isDerivation dep && lib.getName dep == lib.getName mux.custom_dpdk)
        ((mux.backendLibs.buildInputs or [ ]) ++ (mux.backendLibs.propagatedBuildInputs or [ ])));
      dpdk =
        if mux.backendLibs ? dpdk then mux.backendLibs.dpdk
        else if nativeDpdkInputs == [ ] then mux.custom_dpdk
        else assert builtins.length nativeDpdkInputs == 1; builtins.head nativeDpdkInputs;
    in
    stdenv.mkDerivation {
      pname = "tfs-owner-core-${backend}${lib.optionalString (sanitize != "") "-sanitized"}";
      version = "0.1.0";
      src = lib.cleanSource ./engine/owner;
      nativeBuildInputs = [ pkgs.cmake pkgs.ninja pkgs.pkg-config ];
      # The joined socket-mux package propagates the executor and DPDK.
      buildInputs = [ mux ] ++ lib.optional (backend == "fstack") picFstack;
      dontUseCmakeConfigure = true;
      configurePhase = ''
        runHook preConfigure
      '' + lib.optionalString (backend == "fstack") ''
        export PKG_CONFIG_PATH="${picFstack}/lib/pkgconfig:''${PKG_CONFIG_PATH-}"
      '' + ''
        cmake -S . -B build -G Ninja \
          -DTFS_BACKEND=${lib.escapeShellArg backend} \
          -DTFS_SANITIZE=${lib.escapeShellArg sanitize} \
          -DCMAKE_BUILD_TYPE=${build_type} -DCMAKE_EXPORT_COMPILE_COMMANDS=ON \
          -DSocketMux_DIR=${mux}/lib/socketmux${lib.optionalString pic " -DCMAKE_POSITION_INDEPENDENT_CODE=ON"}
        runHook postConfigure
      '';
      buildPhase = ''
        runHook preBuild
        cmake --build build -j$NIX_BUILD_CORES
        ${libs.buildType.check { inherit record; files = [ "build/compile_commands.json" ]; }}
        runHook postBuild
      '';
      installPhase = ''
        runHook preInstall
        # the header the backend-neutral engine objects were compiled with
        cmp tfs_owner.h ${ownerInclude}/tfs_owner.h
        install -Dm644 tfs_owner.h "$out/include/tfs_owner.h"
        install -Dm644 build/libtfs_owner.a "$out/lib/libtfs_owner.a"
      '' + lib.optionalString pic ''
        # A PIE cannot hold 32-bit absolute relocations.
        ${libs.picRelocations { inherit build_type; compiler = compilerFor backend; archive = "build/libtfs_owner.a"; }}
        if grep -m 5 -E 'R_X86_64_32S? ' relocations.txt; then
          echo "libtfs_owner.a is not PIC" >&2
          exit 1
        fi
      '' + ''
        # Absolute paths only: -l<name> is resolved here, with the search path
        # of this link, GNU ld scripts are replaced by the libraries they name,
        # and every shared library directory becomes a run path.
        searchDirs=()
        # the link's own -L directories first (ntcp's static DPDK is named
        # there only), as the linker searches them: the wrappers append the
        # environment's after the link's arguments
        while IFS= read -r flag; do
          case $flag in -L/* | -Wl,-L/*) searchDirs+=("''${flag#*-L}") ;; esac
        done < build/ldflags
        # then the environment's, with the compiler wrapper's own (libstdc++
        # for a C++ executor)
        for flag in $NIX_LDFLAGS $(cat "$NIX_CC"/nix-support/{cc,libcxx}-ldflags 2>/dev/null); do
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
          # the compiler driver's own directories (the C library's, by -B)
          if [[ $name == :* ]]; then
            candidate=$($CC -print-file-name="''${name#:}")
            [[ $candidate == /* && -e $candidate ]] && { echo "$candidate"; return; }
          else
            for candidate in "lib$name.so" "lib$name.a"; do
              candidate=$($CC -print-file-name="$candidate")
              [[ $candidate == /* && -e $candidate ]] && { echo "$candidate"; return; }
            done
          fi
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
        echo "recorded link arguments:"
        cat build/ldflags
        # Options whose argument is the next one (a linker script after -T,
        # a linker option after -Xlinker) keep it as it is.
        operand=0
        while IFS= read -r arg; do
          if ((operand)); then
            operand=0
            case $arg in
              /* | -*) args+=("$arg"); continue ;;
              *) echo "ldflags: relative operand $arg" >&2; exit 1 ;;
            esac
          fi
          case $arg in
            "") ;;
            -T | -Xlinker) args+=("$arg"); operand=1 ;;
            -L[^/]* | -Wl,-L[^/]* | -Wl,--dependency-file*)
              echo "ldflags: relative argument $arg" >&2; exit 1 ;;
            -l* | /*) library "$arg" ;;
            -*) args+=("$arg") ;;
            *) echo "ldflags: relative path $arg" >&2; exit 1 ;;
          esac
        done < build/ldflags
        for dir in "''${!runpaths[@]}"; do args+=("-Wl,-rpath,$dir"); done
        mkdir -p "$out/share/tfs-owner"
      '' + lib.optionalString (backend == "fstack") ''
        # F-Stack's ff_arc4rand calls OpenSSL's RAND_bytes(unsigned char *,
        # int), which TF Serving's static BoringSSL also defines, as
        # RAND_bytes(uint8_t *, size_t). The link would bind F-Stack to
        # BoringSSL's silently (and --as-needed drop libcrypto.so). Instead,
        # the archive's reference is renamed to tfs_fstack_RAND_bytes, a shim
        # with OpenSSL's prototype that calls BoringSSL's (fstack_rand.c): it
        # keeps the binary on one CSPRNG, already initialized by gRPC, and
        # without libcrypto.so.
        archive=${picFstack}/lib/libfstack.a
        objcopy -D --redefine-sym RAND_bytes=tfs_fstack_RAND_bytes "$archive" "$out/lib/libfstack-tfs.a"
        nm -A -u "$out/lib/libfstack-tfs.a" > fstack-undefined
        if grep -E ' RAND_bytes$' fstack-undefined; then
          echo "ldflags: an F-Stack object still references RAND_bytes" >&2; exit 1
        fi
        grep -E ':ff_host_interface\.o: +U tfs_fstack_RAND_bytes$' fstack-undefined
        install -Dm644 build/CMakeFiles/tfs_fstack_rand.dir/fstack_rand.c.o "$out/lib/tfs-fstack-rand.o"
        nm "$out/lib/tfs-fstack-rand.o" | grep -E ' T tfs_fstack_RAND_bytes$'
        replaced=0
        for i in "''${!args[@]}"; do
          if [[ ''${args[i]} == *,"$archive",* ]]; then
            args[i]=''${args[i]/"$archive"/"$out/lib/libfstack-tfs.a"}
            replaced=$((replaced + 1))
          fi
        done
        ((replaced == 1)) || { echo "ldflags: $archive is not linked exactly once as a whole archive" >&2; exit 1; }
        if grep -qF "$archive" <<< "''${args[*]}"; then
          echo "ldflags: $archive is still linked" >&2; exit 1
        fi
        args+=("$out/lib/tfs-fstack-rand.o")
      '' + lib.optionalString (backend == "ix") ''
        # IX links non-PIE with its own script (-no-pie -T ix.ld), whose image
        # starts at 0x70000000. TF Serving's image (about 570 MB) would then
        # cross 2 GiB, beyond the 32-bit absolute relocations of IX's non-PIC
        # objects. As ClickHouse: the same script from 0x40000000 (non-DUNE IX
        # only, below the sandbox boundary that matters to DUNE).
        script=${mux.backendLibs}/share/ix.ld
        sed 's/SEGMENT_START("text-segment", 0x70000000)/SEGMENT_START("text-segment", 0x40000000)/g' \
          "$script" > "$out/share/tfs-owner/ix-native.ld"
        ! cmp -s "$script" "$out/share/tfs-owner/ix-native.ld" || { echo "ldflags: IX's image base changed" >&2; exit 1; }
        ! grep -q 0x70000000 "$out/share/tfs-owner/ix-native.ld"
        replaced=0
        for i in "''${!args[@]}"; do
          if [[ ''${args[i]} == "$script" && ''${args[i-1]} == -T ]]; then
            args[i]=$out/share/tfs-owner/ix-native.ld
            replaced=1
          fi
        done
        ((replaced)) || { echo "ldflags: IX no longer links with -T $script" >&2; exit 1; }
      '' + ''
        # One DPDK only, the stack's: the shared EAL and its drivers.
        for arg in "''${args[@]}"; do
          for path in $(grep -oE '/nix/store/[a-z0-9]{32}-dpdk(-[^/]*)?/' <<< "$arg"); do
            [[ $path == ${dpdk}/ ]] || { echo "ldflags: $arg is not from the stack's DPDK ${dpdk}" >&2; exit 1; }
          done
        done
        echo "''${args[*]}" > "$out/share/tfs-owner/ldflags"
        echo "ldflags: $(cat "$out/share/tfs-owner/ldflags")"
        runHook postInstall
      '';
      # Keep debug information for profiling the final binaries.
      dontStrip = true;
      passthru = { inherit backend mux sanitize dpdk; stackbenchBuild = record; } // lib.optionalAttrs (backend == "fstack") { inherit picFstack; };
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
      stdenv = stdenvFor "linux";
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

  # SIGTERM on the ntcp owner core in the sandbox (tests/ntcp_stop.c), over
  # ntcp's in-process loopback-pair link with 2 and 3 owners on its shared
  # address and the link's peer as one more owner: the process exits 0,
  # mux_fini returned 0 and the status file has every owner finished, with
  # counters; the stats file has every owner's connections.
  ownerCoreNtcpStop =
    let
      stdenv = stdenvFor "ntcp";
      core = buildOwnerCore { backend = "ntcp"; };
    in
    stdenv.mkDerivation {
      name = "tfs-owner-core-ntcp-stop";
      src = lib.cleanSource ./engine/tests;
      nativeBuildInputs = [ pkgs.jq ];
      dontConfigure = true;
      buildPhase = ''
        runHook preBuild
        read -ra ldflags < ${core}/share/tfs-owner/ldflags
        cc -std=gnu11 -O1 -g -Wall -Wextra -Werror -I${core}/include \
          ntcp_stop.c ${core}/lib/libtfs_owner.a "''${ldflags[@]}" -Wl,--wrap=mux_fini -pthread -o ntcp-stop
        runHook postBuild
      '';
      doCheck = true;
      checkPhase = ''
        runHook preCheck
        mkdir -p logs
        # <owners>
        stop() {
          local owners=$1 dir=$TMPDIR/stop-$1 pid rc=0
          mkdir -p "$dir"
          echo "{\"io\": \"loopback-pair\", \"address\": \"198.18.0.1\", \"owners\": $owners,
            \"peer\": \"198.18.0.2\", \"prefix_len\": 24, \"mtu\": 1500, \"max_connections\": 256,
            \"rmem_max\": 212992, \"wmem_max\": 212992,
            \"status\": \"$dir/status.json\"}" > "$dir/ntcp.json"
          NTCP_MUX_CONFIG=$dir/ntcp.json ./ntcp-stop "$owners" "$dir/stats.json" > "logs/$owners.log" 2>&1 &
          pid=$!
          for _ in $(seq 600); do
            grep -q '^READY ' "logs/$owners.log" && break
            kill -0 "$pid" 2> /dev/null || break
            sleep 0.1
          done
          grep -q '^READY ' "logs/$owners.log" || { cat "logs/$owners.log"; echo "$owners owners: not ready" >&2; exit 1; }
          kill -TERM "$pid"
          wait "$pid" || rc=$?
          cat "logs/$owners.log"
          [[ $rc == 0 ]] || { echo "$owners owners: exit status $rc after SIGTERM" >&2; exit 1; }
          grep -qx 'ntcp-stop: mux_fini 0' "logs/$owners.log"
          grep -qx 'tfs-owner: SIGTERM: owners and backend ended' "logs/$owners.log"
          jq -e --argjson owners "$owners" '
            (.members | length) == $owners + 1 and
            all(.members[]; .state == "finished" and .counters != null)' "$dir/status.json" > /dev/null
          jq -e --argjson owners "$owners" '
            .backend == "ntcp" and (.owners | length) == $owners + 1 and
            all(.owners[:$owners][]; .connected >= 1) and .owners[$owners].accepted >= $owners' \
            "$dir/stats.json" > /dev/null
          echo "PASS ntcp-stop $owners owners and the peer: exit 0, mux_fini 0, $((owners + 1)) members finished" |
            tee -a "logs/$owners.log"
        }
        stop 2
        stop 3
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
  # The directory of tfs_owner.h, the header every owner core installs.
  inherit ownerInclude;
  # The gRPC-facing C++ part: tfs_engine.h and the sources a host compiles
  # once for every backend with its own compiler, public gRPC and abseil
  # headers and the owner core's tfs_owner.h.
  cxxSources = builtins.path { path = ./engine/cpp; name = "tfs-engine-cxx"; };
  tests = {
    owner-core = ownerCoreTests;
    owner-core-ntcp-stop = ownerCoreNtcpStop;
  };
}
