# build_type: the type of every build of this set without one of its own (libs.buildType).
{ pkgs, libs, evalsync, socket-mux, build_type ? "Release" }:
let
  defaultBuildType = build_type;

  makeSpdk =
    { profiling ? false
    , tracepoint ? false
    , sanitizer ? ""
    , build_type ? defaultBuildType
    , backend ? "linux"
    , compiler ? "gcc"
    , local_dev ? false
    }:
    let
      stdenv = libs.selectStdenv { inherit compiler profiling build_type sanitizer; };
      socketMuxPkg = socket-mux.makeSocketMux {
        inherit profiling tracepoint sanitizer build_type backend compiler local_dev;
      };
      nativeBatch = builtins.elem backend [ "iip" "fstack" "demikernel" ];
      nativeExecution = nativeBatch || builtins.elem backend [ "vpp" "gvisor" ];
      greenExecution = socketMuxPkg.requiresWorkerExecution && !nativeExecution;
      dpdk = socketMuxPkg.custom_dpdk;
      record = libs.buildType.follows {
        inherit build_type profiling;
        source = "CMAKE_BUILD_TYPE=${build_type}, CMake's flags of the type (benchmarks/spdk)";
      };
      # SPDK's mk/spdk.common.mk compiles -g always, -O2 unless --enable-debug (-O0).
      spdkRecord = libs.buildType.fixed {
        opt = if pkgs.lib.toLower build_type == "debug" then "-O0" else "-O2";
        debug = true;
        source = "SPDK v23.05 mk/spdk.common.mk (-g, -O2 without --enable-debug), unstripped";
      };
      spdk = stdenv.mkDerivation {
        pname = "spdk";
        version = "23.05";
        src = pkgs.fetchFromGitHub {
          owner = "spdk";
          repo = "spdk";
          rev = "v23.05";
          hash = "sha256-9fcmPx6PS5KlrHa+wL8SaCkK5mENmBDHir9X5ohiKHE=";
          fetchSubmodules = true;
        };
        patches = [
          ./patches/0001-add-support-for-profiling-build.patch
          ./patches/0002-replace-spdk_init-with-spdk_env_dpdk_post_init.patch
          ./patches/0003-nvmf-tcp-add-one-accept-poller-per-qpair.patch
          ./patches/0004-add-support-for-external-DPDK-initialization-in.patch
          ./patches/0005-current-dpdk-and-external-init.patch
          ./patches/0006-support-exact-dpdk-24.11.0-and-25.07.0.patch
          ./patches/0007-count-enabled-eal-cores.patch
        ] ++ pkgs.lib.optionals greenExecution [
          ./patches/0008-worker-execution.patch
          ./patches/0009-worker-controller-bootstrap.patch
        ] ++ pkgs.lib.optionals nativeExecution [
          ./patches/0010-native-reactor-lifecycle.patch
        ];
        NIX_ENFORCE_NO_NATIVE = 0;
        buildInputs = with pkgs; [ cunit dpdk libbsd numactl ncurses ];
        propagatedBuildInputs = with pkgs; [ libuuid openssl liburing libaio ];
        nativeBuildInputs = with pkgs; [ git yasm pkg-config python3 ];
        dontStrip = true;
        postPatch = "patchShebangs .\n" + pkgs.lib.optionalString (compiler == "clang") ''
          substituteInPlace mk/spdk.common.mk --replace-fail " -fno-shrink-wrap" ""
        '';
        enableParallelBuilding = true;
        configureFlags = [ "--with-dpdk=${dpdk}" "--disable-unit-tests" ]
          ++ pkgs.lib.optional (pkgs.lib.toLower build_type == "debug") "--enable-debug"
          ++ pkgs.lib.optional profiling "--enable-profiling"
          ++ pkgs.lib.optional (sanitizer == "address") "--enable-asan"
          ++ pkgs.lib.optional (sanitizer == "undefined") "--enable-ubsan"
          ++ pkgs.lib.optional (sanitizer == "thread") "--enable-tsan";
      };
    in
    stdenv.mkDerivation {
      pname = "spdk-userspace-${backend}";
      version = "0.0.1";
      src = pkgs.lib.cleanSource ./.;
      dontStrip = backend == "ix" || record.debug;
      stackbenchBackend = backend;
      socketMuxPkgs = socketMuxPkg;
      passthru = {
        inherit spdk;
        stackbenchBuild = record;
        stackbenchVariantBuild = libs.buildType.variant {
          inherit build_type;
          layers = socketMuxPkg.stackbenchLayers // {
            app = record;
            spdk = spdkRecord;
            dpdk = libs.buildType.recordOf dpdk;
          };
        };
      };
      NIX_ENFORCE_NO_NATIVE = 0;
      buildInputs = [ pkgs.openssl spdk evalsync.cpp socketMuxPkg ];
      propagatedBuildInputs = [ socketMuxPkg.custom_dpdk spdk ];
      nativeBuildInputs = with pkgs; [ pkg-config bash cmake ninja ];
      cmakeFlags = [
        "-DCMAKE_BUILD_TYPE=${build_type}"
        "-DPROFILING=${if profiling then "ON" else "OFF"}"
        "-DSANITIZER=${sanitizer}"
        "-DSPDK_WORKER_EXECUTION=${if greenExecution then "ON" else "OFF"}"
        "-DSPDK_NATIVE_EXECUTION=${if nativeExecution then "ON" else "OFF"}"
        "-DSPDK_NATIVE_BATCH=${if nativeBatch then "ON" else "OFF"}"
      ];
      doCheck = backend == "linux";
      checkPhase = "ctest --output-on-failure";
      postInstall = pkgs.lib.optionalString local_dev ''
        mkdir -p $out/share/spdk
        cp -r . $out/share/spdk/build
        if [ -d "${socketMuxPkg}/share" ]; then
          cp -r ${socketMuxPkg}/share/* $out/share/
        fi
      '';
    };
in
{
  inherit makeSpdk;
  default = makeSpdk { };
  linux = makeSpdk { backend = "linux"; };
  gvisor = makeSpdk { backend = "gvisor"; };
  ix = makeSpdk { backend = "ix"; };
  mtcp = makeSpdk { backend = "mtcp"; };
  tas = makeSpdk { backend = "tas"; };
  caladan = makeSpdk { backend = "caladan"; };
  seastar = makeSpdk { backend = "seastar"; };
  vpp = makeSpdk { backend = "vpp"; };
  iip = makeSpdk { backend = "iip"; };
  fstack = makeSpdk { backend = "fstack"; };
  demikernel = makeSpdk { backend = "demikernel"; };
  lyco = makeSpdk { backend = "lyco"; };
}
