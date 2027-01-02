{ pkgs, libs }:

let
  makeTAS =
    { profiling ? false
    , tracepoint ? false
    , sanitizer ? ""
    , build_type ? "RelWithDebInfo"
    , compiler ? "gcc"
    , local_dev ? false
    , fixed ? false
      # Stamp every receive burst of tas-dp (frameworks/record/sb_rounds.c).
    , poll_record ? false
    }:
    let
      profilingArgs = if profiling then "-DPROFILING=ON" else "";
      sanitizerArgs = if sanitizer != "" then "-DSANITIZER=${sanitizer}" else "";
      fixedArgs = if fixed then "-DNETSTACKBENCH_FIXED=ON" else "";
      # These three files alone: an edit to their neighbours doesn't rebuild TAS.
      recordArgs = pkgs.lib.optionalString poll_record " -DSB_ROUNDS_DIR=${pkgs.lib.fileset.toSource {
        root = ../../frameworks/record;
        fileset = pkgs.lib.fileset.unions [
          ../../frameworks/record/sb_rounds.c
          ../../frameworks/record/sb_rounds.h
          ../../frameworks/record/sb_burst_times.h
        ];
      }}";

      selectedStdenv = libs.selectStdenv {
        inherit compiler profiling build_type sanitizer;
      };

      custom_dpdk = libs.makeDPDK {
        version = "26.03";
        inherit profiling build_type compiler sanitizer;
      };

      configureTAS = extraArgs: ''
        cmake -S . -B build -G Ninja -DCMAKE_BUILD_TYPE=${build_type} -DUSEFUL_CPU=ON ${profilingArgs} ${sanitizerArgs} ${fixedArgs}${recordArgs} ${extraArgs}
      '';

      # SIMULATED regression tests (tests/CMakeLists.txt, run with ctest):
      # libtas against in-memory queues and stubbed kernel/NIC hooks, built with
      # this configuration's toolchain, build type, profiling flags and sanitizer.
      # The test sources and the TAS sources they compile directly (libtas conn.c
      # and init.c) are compiled with -fsanitize=<sanitizer> like the package's
      # own targets; the check fails if build/compile_commands.json is missing or
      # empty, lists no test-target compile command, or has any test-target
      # compile command without it. UBSan reports abort the test. No DPDK EAL,
      # hugepages, NIC or running TAS is needed. Fails if any registered test
      # fails or none is registered.
      simulatedTests = tas: tas.overrideAttrs (_old: {
        pname = if fixed then "tas-fixed-simulated-tests" else "tas-simulated-tests";
        configurePhase = configureTAS "-DTAS_TESTS=ON";
        doCheck = true;
        checkPhase = ''
          runHook preCheck
          echo "SIMULATED: hardware-free TAS regression tests (in-memory queues, stubbed kernel/NIC hooks); not real-backend evidence"
        '' + pkgs.lib.optionalString (sanitizer != "") ''
          if [ ! -f build/compile_commands.json ] || [ ! -s build/compile_commands.json ]; then
            echo "build/compile_commands.json is missing or empty; cannot verify test targets are compiled with -fsanitize=${sanitizer}" >&2
            exit 1
          fi
          total=$(grep -c '"command".*tests/CMakeFiles/' build/compile_commands.json || true)
          missing=$(grep '"command".*tests/CMakeFiles/' build/compile_commands.json | grep -cvF -- '-fsanitize=${sanitizer}' || true)
          echo "test-target compile commands with -fsanitize=${sanitizer}: $((total - missing)) of $total"
          if [ "''${total:-0}" -eq 0 ] || [ "$missing" -ne 0 ]; then
            echo "test targets are not compiled with -fsanitize=${sanitizer}" >&2
            exit 1
          fi
        '' + ''
          UBSAN_OPTIONS=halt_on_error=1:print_stacktrace=1 ctest --test-dir build --output-on-failure --no-tests=error --output-log ctest.log
          runHook postCheck
        '';
        installPhase = ''
          install -Dm644 ctest.log "$out/share/tas/simulated-tests.log"
        '';
        passthru = { };
      });
    in
    selectedStdenv.mkDerivation (finalAttrs: {
      pname = if fixed then "tas-fixed" else "tas";
      version = "0.0.1";

      src = libs.sourceOf ./.;
      # Debug info of the debug-info types stays in the archives.
      dontStrip = profiling || libs.buildType.debug build_type;
      NIX_ENFORCE_NO_NATIVE = 0;

      buildInputs = with pkgs; [
        rdma-core
        libhugetlbfs
        custom_dpdk
      ];

      propagatedBuildInputs = [
        custom_dpdk
      ];

      nativeBuildInputs = with pkgs; [
        bash
        cmake
        ninja
        pkg-config
        rsync
        (python3.withPackages (ps: with ps; [ pyelftools meson ]))
      ];

      configurePhase = configureTAS "-DCMAKE_INSTALL_PREFIX=$out";

      buildPhase = ''
        cmake --build build -j
      '';

      installPhase = ''
        cmake --install build
      '' + pkgs.lib.optionalString local_dev ''
        mkdir -p $out/share/tas
        cp -r build $out/share/tas/build
      '';

      passthru.dpdk = custom_dpdk;
      # Kept out of doCheck so every TAS configuration builds as before:
      # nix build .#stacks.tas.default.tests.simulated
      passthru.tests.simulated = simulatedTests finalAttrs.finalPackage;
      passthru.stackbenchBuild = libs.buildType.fixed {
        opt = "-O3";
        debug = profiling || libs.buildType.debug build_type;
        source = "TAS CMakeLists.txt fixes -O3 -DNDEBUG, debug info follows CMAKE_BUILD_TYPE=${build_type}";
      };
    });
in
{
  inherit makeTAS;
  default = makeTAS { };
  fixed = makeTAS { fixed = true; };
}
