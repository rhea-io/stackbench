{ pkgs, libs }:

let
  makeTAS =
    { profiling ? false
    , tracepoint ? false
    , sanitizer ? ""
    , build_type ? "RelWithDebInfo"
    , compiler ? "gcc"
    , local_dev ? false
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
        inherit profiling build_type compiler sanitizer dpdk_option;
      };

      configureTAS = extraArgs: ''
        cmake -S . -B build -G Ninja -DCMAKE_BUILD_TYPE=${build_type} ${profilingArgs} ${tracepointArgs} ${sanitizerArgs} ${extraArgs}
      '';

      # SIMULATED regression tests (tests/CMakeLists.txt, run with ctest):
      # libtas and the slow-path connection lists against in-memory queues and
      # stubbed kernel/NIC hooks, built with this configuration's toolchain and
      # build type. In a sanitizer configuration the test binaries only link
      # the sanitizer runtime (allocation and libc interceptors); the test
      # sources and the TAS sources they compile directly are not
      # instrumented, so a passing sanitizer variant is not sanitizer evidence
      # for that code. No DPDK EAL, hugepages, NIC or running TAS is needed.
      # Fails if any registered test fails or none is registered.
      simulatedTests = tas: tas.overrideAttrs (_old: {
        pname = "tas-simulated-tests";
        configurePhase = configureTAS "-DTAS_TESTS=ON";
        doCheck = true;
        checkPhase = ''
          runHook preCheck
          echo "SIMULATED: hardware-free TAS regression tests (in-memory queues, stubbed kernel/NIC hooks); not real-backend evidence"
          ctest --test-dir build --output-on-failure --no-tests=error --output-log ctest.log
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
      dontStrip = if pkgs.lib.strings.toLower build_type == "debug" || profiling then true else false;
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

      # Kept out of doCheck so every TAS configuration builds as before:
      # nix build .#stacks.tas.default.tests.simulated
      passthru.tests.simulated = simulatedTests finalAttrs.finalPackage;
    });
in
{
  inherit makeTAS;
  default = makeTAS { };
}
