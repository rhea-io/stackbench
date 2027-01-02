# build_type: the type of every build of this set without one of its own (libs.buildType).
{ pkgs, libs, caladan, seastar, iip ? null, fstack ? null, demikernel ? null, build_type ? "Release", fixedStacks ? [ ] }:
let
  defaultBuildType = build_type;
  # The Caladan worker-TLS checks link the executor under socket-mux, the
  # provider HAProxy runs on; only those checks evaluate this.
  socket-mux = import ../socket-mux {
    inherit pkgs libs caladan seastar;
    ix = null;
    mtcp = null;
    tas = null;
    stack-executor = { inherit makeStackExecutor; };
    build_type = defaultBuildType;
  };
  makeStackExecutor =
    { backend ? "linux"
    , profiling ? false
    , build_type ? defaultBuildType
    , fixed ? false
    , local_dev ? false
    , sanitizer ? ""
    , compiler ? libs.compiler
    , seastarPrivateAllocator ? false
      # The adapter's poll_record: the Seastar linked here must be the adapter's. The other recorded
      # stacks give this archive only their DPDK, which poll_record leaves alone, or nothing.
    , poll_record ? false
      # The adapter's record_frames, which changes F-Stack's DPDK: a program must link one DPDK alone.
    , record_frames ? false
      # -fPIC archives, for consumers that link a PIE with another compiler
      # than this one (Manticore's clang searchd on GCC-built backends).
    , pic ? false
    , ...
    }:
      assert pkgs.lib.assertMsg (!fixed || builtins.elem backend fixedStacks) "${backend} has no fixed version";
      assert pkgs.lib.assertMsg (!seastarPrivateAllocator || backend == "seastar")
        "Private Seastar allocator is only available for the Seastar backend";
      let
        fixes = pkgs.lib.optionalAttrs fixed { inherit fixed; };
        seastarLib = seastar.makeSeastar (fixes // {
          inherit profiling sanitizer build_type compiler;
          privateAllocator = seastarPrivateAllocator;
        } // pkgs.lib.optionalAttrs poll_record { inherit poll_record; });
        stdenv = libs.selectStdenv { inherit compiler profiling build_type sanitizer; };
        record = libs.buildType.follows {
          checked = !profiling;
          inherit build_type profiling;
          source = "CMAKE_BUILD_TYPE=${build_type}, CMake's flags of the type (frameworks/stack-executor)";
        };
        caladanLib = caladan.makeCaladan (fixes // { inherit profiling sanitizer build_type compiler; });
        backendLibs = pkgs.lib.optional (backend == "caladan") caladanLib
          ++ pkgs.lib.optional (backend == "seastar") seastarLib
          ++ pkgs.lib.optional (backend == "iip")
          (
            assert iip != null;
            (iip.makeIIP { inherit profiling sanitizer build_type compiler; }).dpdk
          )
          ++ pkgs.lib.optional (backend == "fstack")
          (
            assert fstack != null;
            (fstack.makeFStack (fixes // { inherit profiling sanitizer build_type compiler; }
              // pkgs.lib.optionalAttrs record_frames { inherit record_frames; })).dpdk
          )
          ++ pkgs.lib.optional (backend == "demikernel")
          (
            assert demikernel != null;
            (demikernel.makeDemikernel (fixes // { inherit profiling sanitizer build_type compiler; })).dpdk
          );
        # Per-worker TLS blocks on Caladan (tests/worker_tls_*.c), with this
        # configuration's toolchain:
        # - SIMULATED: the donor module on native pthreads, carrier threads
        #   switching blocks with WRFSBASE; fails without FSGSBASE.
        # - The pre-runtime contract of the real executor archive under the
        #   socket-mux provider; the runtime is never started.
        # - Static: worker_tls_entry reads no %fs, has no stack canary and keeps
        #   its order (tests/worker_tls_entry.awk): preemption off around
        #   Caladan's thread_set_fsbase, attach, the body, detach, and the done
        #   store last. Caladan's archives read no %fs and have no canaries.
        # The LIVE probe (bin/worker-tls-probe) needs iokerneld, ksched and a
        # runtime config; it is installed, never run here.
        workerTlsTests = executor:
          let
            mux = socket-mux.makeSocketMux {
              backend = "caladan";
              inherit profiling sanitizer build_type compiler local_dev;
            };
          in
          stdenv.mkDerivation {
            pname = "stack-executor-caladan-worker-tls";
            version = "0.0.1";
            src = libs.sourceOf ./.;
            nativeBuildInputs = [ pkgs.cmake pkgs.ninja pkgs.pkg-config ];
            # The joined socket-mux package propagates this executor and Caladan.
            buildInputs = [ executor mux ];
            NIX_ENFORCE_NO_NATIVE = 0;
            cmakeDir = "../tests";
            cmakeBuildType = build_type;
            doCheck = true;
            checkPhase = ''
              runHook preCheck
              ctest --output-on-failure --no-tests=error --verbose --output-log ctest.log
              archive=${executor}/lib/libstack_executor.a
              ${pkgs.binutils}/bin/objdump -dr --no-show-raw-insn "$archive" > executor.dis
              awk '/^[0-9a-f]+ <[^>]*>:$/ { on = $2 == "<worker_tls_entry>:" } on' executor.dis > entry.dis
              echo "STATIC: worker_tls_entry in $archive"
              cat entry.dis
              if [ ! -s entry.dis ] || grep -E '%fs:|__stack_chk_fail' entry.dis; then
                echo "worker_tls_entry is missing, reads %fs or checks a stack canary" >&2
                exit 1
              fi
              awk -f ../tests/worker_tls_entry.awk entry.dis
              ${pkgs.binutils}/bin/nm -u "$archive" > undefined.txt
              grep -E '^[[:space:]]*U thread_set_fsbase$' undefined.txt
              ${pkgs.binutils}/bin/nm --defined-only ${caladanLib}/lib/libruntime.a > runtime.txt 2> /dev/null
              grep -E ' T thread_set_fsbase$' runtime.txt
              for lib in libbase.a libnet.a libruntime.a; do
                ${pkgs.binutils}/bin/objdump -dr --no-show-raw-insn ${caladanLib}/lib/$lib > caladan.dis
                tls=$(grep -cE '%fs:|__stack_chk_fail' caladan.dis || true)
                echo "STATIC: Caladan $lib: $tls %fs/canary references"
                [ "$tls" -eq 0 ]
              done
              echo "PASS worker-tls: SIMULATED donor test, pre-runtime contract and static checks; live probe not run"
              runHook postCheck
            '';
            installPhase = ''
              runHook preInstall
              install -Dm755 worker_tls_probe "$out/bin/worker-tls-probe"
              install -Dm644 ctest.log "$out/share/stack-executor/worker-tls/ctest.log"
              install -Dm644 entry.dis "$out/share/stack-executor/worker-tls/worker_tls_entry.dis"
              runHook postInstall
            '';
          };
        # Executor lifecycle and flag checks (tests/) with a provider stub, no
        # network stack. linux/mtcp: run here. fstack/demikernel: only the spawn flag
        # checks (<backend>_lifecycle flags, ctest label no_eal) run here; they
        # never initialise EAL. Everything else needs a real EAL without
        # hugepages, PCI or NIC, which reads host CPU topology, unavailable in
        # the Nix build sandbox: the lifecycle modes, including the group-start
        # flag checks, and getopt_handoff are built here and only bin/run-tests
        # runs them, outside it.
        lifecycleTests = executor:
          let sandboxed = builtins.elem backend [ "linux" "mtcp" ]; in
          stdenv.mkDerivation {
            pname = "stack-executor-${backend}-lifecycle";
            version = "0.0.1";
            src = libs.sourceOf ./.;
            nativeBuildInputs = [ pkgs.cmake pkgs.ninja pkgs.pkg-config ]
              ++ pkgs.lib.optional (!sandboxed) pkgs.python3;
            buildInputs = [ executor ];
            NIX_ENFORCE_NO_NATIVE = 0;
            cmakeDir = "../tests";
            cmakeBuildType = build_type;
            doCheck = true;
            checkPhase = ''
              runHook preCheck
              ctest --output-on-failure --no-tests=error --verbose --output-log ctest.log \
                ${pkgs.lib.optionalString (!sandboxed) "-L '^no_eal$'"}
              runHook postCheck
            '';
            installPhase = ''
              runHook preInstall
              install -Dm644 ctest.log "$out/share/stack-executor/lifecycle/ctest.log"
            '' + pkgs.lib.optionalString (!sandboxed) ''
              install -Dm755 -t "$out/bin" getopt_handoff ${backend}_lifecycle
              install -Dm755 run-tests "$out/bin/run-tests"
            '' + ''
              runHook postInstall
            '';
          };
      in
      stdenv.mkDerivation (finalAttrs: {
        pname = "stack-executor-${backend}${pkgs.lib.optionalString pic "-pic"}";
        version = "0.0.1";
        src = libs.sourceOf ./.;
        nativeBuildInputs = [ pkgs.cmake pkgs.ninja pkgs.pkg-config ];
        propagatedBuildInputs = backendLibs;
        stackbench_backend = backend;
        ${if fixed then "NIX_CFLAGS_COMPILE" else null} = "-DNETSTACKBENCH_FIXED";
        passthru = {
          requiresWorkerExecution = builtins.elem backend [ "caladan" "seastar" "iip" "fstack" "demikernel" "gvisor" ];
          stackbenchBuild = record;
        } // pkgs.lib.optionalAttrs (backend == "caladan") {
          # Kept out of doCheck: nix build .#frameworks.stack-executor.caladan.tests.worker-tls
          tests.worker-tls = workerTlsTests finalAttrs.finalPackage;
        } // pkgs.lib.optionalAttrs (builtins.elem backend [ "linux" "mtcp" "fstack" "demikernel" ]) {
          # nix build .#frameworks.stack-executor.<backend>.tests.lifecycle
          tests.lifecycle = lifecycleTests finalAttrs.finalPackage;
        };
        NIX_ENFORCE_NO_NATIVE = 0;
        dontStrip = backend == "ix" || record.debug;
        cmakeBuildType = build_type;
        cmakeFlags = [
          "-DCMAKE_EXPORT_COMPILE_COMMANDS=ON"
          "-DBACKEND=${backend}"
          "-DPROFILING=${if profiling then "ON" else "OFF"}"
          "-DSANITIZER=${sanitizer}"
        ] ++ pkgs.lib.optional pic "-DCMAKE_POSITION_INDEPENDENT_CODE=ON";
        postBuild = pkgs.lib.optionalString (!profiling) ''
          ${libs.buildType.check { inherit record; }}
        '';
        postInstall = pkgs.lib.optionalString seastarPrivateAllocator ''
          for archive in "$out"/lib*/libstack_executor.a; do
            test -f "$archive" || continue
            ${pkgs.binutils}/bin/objcopy --redefine-syms=${seastarLib.nativeAllocatorSymbols} "$archive"
          done
        '' + pkgs.lib.optionalString local_dev ''
          mkdir -p $out/share/stack-executor
          cp -r . $out/share/stack-executor/build
        '' + pkgs.lib.optionalString pic ''
          # A PIE cannot hold 32-bit absolute relocations.
          for archive in "$out"/lib*/*.a; do
            ${libs.picRelocations { inherit compiler build_type; archive = ''"$archive"''; }}
            if grep -m 5 -E 'R_X86_64_32S? ' relocations.txt; then
              echo "$archive is not PIC" >&2
              exit 1
            fi
          done
        '';
      });
in
{
  inherit makeStackExecutor;
  default = makeStackExecutor { };
  gvisor = makeStackExecutor { backend = "gvisor"; };
  linux = makeStackExecutor { backend = "linux"; };
  ix = makeStackExecutor { backend = "ix"; };
  mtcp = makeStackExecutor { backend = "mtcp"; };
  tas = makeStackExecutor { backend = "tas"; };
  caladan = makeStackExecutor { backend = "caladan"; };
  seastar = makeStackExecutor { backend = "seastar"; };
  iip = makeStackExecutor { backend = "iip"; };
  fstack = makeStackExecutor { backend = "fstack"; };
  demikernel = makeStackExecutor { backend = "demikernel"; };
  vpp = makeStackExecutor { backend = "vpp"; };
  ntcp = makeStackExecutor { backend = "ntcp"; };
  rdma = makeStackExecutor { backend = "rdma"; };
}
