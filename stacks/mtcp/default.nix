{ pkgs, libs }:

let
  makeMTCP =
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

      custom_dpdk = libs.makeDPDK {
        inherit profiling build_type compiler sanitizer latency_trace;
      };
    in
    selectedStdenv.mkDerivation rec {
      pname = "mtcp";
      version = "0.0.1";

      src = pkgs.lib.cleanSource ./.;
      # Debug info of the debug-info types stays in the archives.
      dontStrip = profiling || libs.buildType.debug build_type;
      passthru.dpdk = custom_dpdk;
      passthru.stackbenchBuild = libs.buildType.follows {
        inherit build_type profiling;
        source = "CMAKE_BUILD_TYPE=${build_type}, CMake's flags of the type (stacks/mtcp CMakeLists.txt)";
      };

      NIX_ENFORCE_NO_NATIVE = 0;

      buildInputs = with pkgs; [
        gmp
        rdma-core
        numactl
        custom_dpdk
      ];

      propagatedBuildInputs = with pkgs; [
        gmp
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

      configurePhase = ''
        cmake -S . -B build -G Ninja -DCMAKE_BUILD_TYPE=${build_type} ${profilingArgs} ${tracepointArgs} ${sanitizerArgs} -DCMAKE_INSTALL_PREFIX=$out
      '';

      buildPhase = ''
        cmake --build build -j
      '';

      installPhase = ''
        cmake --install build
      '' + pkgs.lib.optionalString local_dev ''
        mkdir -p $out/share/mtcp
        cp -r build $out/share/mtcp/build
      '';
    };

  defaultMTCP = makeMTCP { };

  # Headers only: the simulated tests compile production sources themselves.
  testDPDK = libs.makeDPDK {
    profiling = false;
    build_type = "RelWithDebInfo";
    compiler = "gcc";
    sanitizer = "";
  };

  offlineTests =
    let
      selectedStdenv = defaultMTCP.stdenv;
      dpdk = testDPDK;
    in
    selectedStdenv.mkDerivation {
      pname = "mtcp-offline-tests";
      version = "0.0.1";

      src = pkgs.lib.cleanSource ./.;
      nativeBuildInputs = [ pkgs.python3 ];
      buildInputs = defaultMTCP.buildInputs;
      dontConfigure = true;

      buildPhase = ''
        runHook preBuild
        export TMPDIR="$NIX_BUILD_TOP/mtcp-tests-tmp"
        mkdir -p "$TMPDIR"
        for script in send-notification closing-send fin-wait-rx fin-epoll signal-handlers rx-checksum window-scale; do
          echo "Running $script"
          timeout --kill-after=10s 300s python3 -u "tests/$script.py" \
            --dpdk-sdk ${dpdk} --cc ${selectedStdenv.cc}/bin/cc
        done
        runHook postBuild
      '';

      installPhase = ''
        mkdir -p "$out"
        touch "$out/passed"
      '';
    };

  # Simulated NIC and peer around the production engine and API; the script
  # always builds with AddressSanitizer and UndefinedBehaviorSanitizer.
  halfCloseTests = defaultMTCP.stdenv.mkDerivation {
    pname = "mtcp-half-close-tests";
    version = "0.0.1";

    src = pkgs.lib.cleanSource ./.;
    nativeBuildInputs = [ pkgs.python3 ];
    buildInputs = defaultMTCP.buildInputs;
    dontConfigure = true;

    buildPhase = ''
      runHook preBuild
      export TMPDIR="$NIX_BUILD_TOP/mtcp-tests-tmp"
      mkdir -p "$TMPDIR"
      timeout --kill-after=10s 600s python3 -u tests/half-close.py \
        --dpdk-sdk ${testDPDK} --cc ${defaultMTCP.stdenv.cc}/bin/cc
      runHook postBuild
    '';

    installPhase = ''
      mkdir -p "$out"
      touch "$out/passed"
    '';
  };
in
{
  inherit makeMTCP;
  default = defaultMTCP;
  tests.offline = offlineTests;
  tests.half-close = halfCloseTests;
}
