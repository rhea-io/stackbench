{ pkgs, libs }:

let
  makeTAS =
    { profiling ? false
    , tracepoint ? false
    , sanitizer ? ""
    , build_type ? "RelWithDebInfo"
    , compiler ? "gcc"
    , local_dev ? false
    , latency_trace ? false
    }:
    let
      profilingArgs = if profiling then "-DPROFILING=ON" else "";
      tracepointArgs = if tracepoint then "-DTRACEPOINT=ON" else "";
      sanitizerArgs = if sanitizer != "" then "-DSANITIZER=${sanitizer}" else "";

      selectedStdenv = libs.selectStdenv {
        inherit compiler profiling build_type sanitizer;
      };

      dpdk_option = "-Ddisable_libs=flow_classify";
      custom_dpdk = libs.makeDPDK {
        inherit profiling build_type compiler sanitizer dpdk_option latency_trace;
      };

      configureTAS = extraArgs: ''
        cmake -S . -B build -G Ninja -DCMAKE_BUILD_TYPE=${build_type} -DUSEFUL_CPU=ON ${profilingArgs} ${tracepointArgs} ${sanitizerArgs} ${extraArgs}
      '';

      # SIMULATED regression tests (tests/CMakeLists.txt, run with ctest):
      # libtas and the slow-path connection lists against in-memory queues and
      # stubbed kernel/NIC hooks, built with this configuration's toolchain,
      # build type, profiling flags and sanitizer. The test sources and the
      # TAS sources they compile directly (libtas conn.c and init.c, slow-path
      # appif_ctx.c, cc.c and tcp.c) are compiled with -fsanitize=<sanitizer>
      # like the package's own targets; the check fails if
      # build/compile_commands.json is missing or empty, lists no test-target
      # compile command, or has any test-target compile command without it.
      # UBSan reports abort the test. No DPDK EAL, hugepages, NIC or running
      # TAS is needed. Fails if any registered test fails or none is
      # registered.
      simulatedTests = tas: tas.overrideAttrs (_old: {
        pname = "tas-simulated-tests";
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
      pname = "tas";
      version = "0.0.1";

      src = pkgs.lib.cleanSource ./.;
      # Debug info of the debug-info types stays in the archives.
      dontStrip = profiling || libs.buildType.debug build_type;
      NIX_ENFORCE_NO_NATIVE = 0;

      buildInputs = with pkgs; [
        rdma-core
        libhugetlbfs
        custom_dpdk
      ];

      propagatedBuildInputs = with pkgs; [
        lttng-ust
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
      passthru.stackbenchBuild = libs.buildType.follows {
        inherit build_type profiling;
        source = "CMAKE_BUILD_TYPE=${build_type}, CMake's flags of the type (stacks/tas CMakeLists.txt)";
      };
    });
in
{
  inherit makeTAS;
  default = makeTAS { };
}
