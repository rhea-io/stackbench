# selectStdenv, intel-ipsec-mb: deps/libs's, of its machine (native).
{ pkgs, selectStdenv, intel-ipsec-mb }:
{ version ? "25.07"
, profiling ? false
, build_type ? "RelWithDebInfo"
, dpdk_option ? ""
, sanitizer ? ""
, compiler ? "gcc"
, latency_trace ? false
}:
let
  profilingOption = if profiling then "ON" else "OFF";
  # A copy of a script, so no compiler: the hardening gate takes a derivation
  # of ours whose stdenv has one for a compile of the build rule.
  dpdk_configure_script = pkgs.stdenvNoCC.mkDerivation {
    pname = "dpdk-configure-script";
    version = "0.1.0";
    src = pkgs.lib.fileset.toSource {
      root = ./.;
      fileset = ./configure_dpdk.sh;
    };
    installPhase = ''
      mkdir -p $out/bin
      cp ./configure_dpdk.sh $out/bin/configure_dpdk.sh
    '';
  };

  selectedStdenv = selectStdenv {
    inherit compiler profiling sanitizer build_type;
  };
  buildType = import ../build-type { inherit pkgs; };
  # configure_dpdk.sh: meson buildtype release (-O3) or debugoptimized (-O2 -g).
  mesonBuildType = { Release = "release"; RelWithDebInfo = "debugoptimized"; }.${build_type} or "debug";
  record = buildType.follows {
    checked = !profiling;
    inherit build_type profiling;
    source = "meson -Dbuildtype=${mesonBuildType} (deps/libs/dpdk)";
  };
  legacy = version == "25.07";
  # The CPU DPDK compiles for: dpdk_option's, else DPDK's default (platform native gives
  # cpu_instruction_set native, config/meson.build).
  machineOption = builtins.match ".*-D(cpu_instruction_set|machine)=([^ ]+).*" dpdk_option;
  machine = if machineOption == null then "native" else builtins.elemAt machineOption 1;
in
assert pkgs.lib.assertMsg (!latency_trace || legacy) "DPDK latency tracing requires version 25.07";
selectedStdenv.mkDerivation ({
  name = "dpdk";
  src = {
    "25.07" = pkgs.fetchFromGitHub {
      repo = "dpdk";
      owner = "DPDK";
      rev = "v${version}";
      sha256 = "sha256-AXEQ2R+S/MrdEkYGwfiKN4sPWlzn6vyE+ZA4wqOqf4k=";
    };
    "26.03" = pkgs.fetchzip {
      url = "https://fast.dpdk.org/rel/dpdk-${version}.tar.xz";
      hash = "sha256-i1+wRbypbSldicGXSe4YXI3NbDA9K0rYdy+R8XX2aXs=";
    };
  }.${version};

  patches =
    if legacy then [
      ./patches/rpath.patch
      ./patches/pmdinfogen-deduplicate.patch
      ./patches/e1000-ledctl-mmio.patch
      ./patches/virtio-packed-tx.patch
      ./patches/packed-indirect-id.patch
      ./patches/vfio-user-map-capacity.patch
      ./patches/mlx5-rx-mempool-range.patch
      ./patches/mlx5-stats-fail-loud.patch
    ] ++ pkgs.lib.optional latency_trace ./patches/stackbench-latency-trace.patch else [
      ./patches/mlx5-stats-fail-loud.patch
      ./patches/virtio-packed-tx.patch
      ./patches/packed-indirect-id.patch
      ./patches/vfio-user-map-capacity-26.03.patch
      ./patches/mlx5-rx-mempool-range-26.03.patch
    ];

  # disable all hardening and enable native binary for performance benchmarking
  NIX_ENFORCE_NO_NATIVE = 0;
  hardeningDisable = [ "all" ];

  dontStrip = record.debug;

  buildInputs = with pkgs; [
    numactl
  ];

  nativeBuildInputs = with pkgs; [
    bash
    ninja
    pkg-config
    dpdk_configure_script
    (pkgs.python3.withPackages (ps: with ps; [ pyelftools meson ]))
  ];

  propagatedBuildInputs = with pkgs; [
    intel-ipsec-mb
    rdma-core
    libarchive
    libbsd
    jansson
    openssl
    libpcap
    libelf
    libnl
  ];

  configurePhase = ''
    bash configure_dpdk.sh meson $(pwd) $(pwd)/build $out "" "${build_type}" "${profilingOption}" "${dpdk_option}" ON "${sanitizer}" "${compiler}"
  '';

  buildPhase = ''
    meson compile -C $(pwd)/build
  '' + pkgs.lib.optionalString (!profiling) ''
    ${buildType.check { inherit record; files = [ "build/compile_commands.json" ]; }}
  '';

  passthru = {
    stackbenchBuild = record;
    # What the DPDK gate (tests/provenance/dpdk-gate.nix) checks beside the patches.
    stackbenchDpdk = { inherit version machine; buildtype = mesonBuildType; };
  } // pkgs.lib.optionalAttrs legacy {
    # The latency tracer's userspace unit test (trace/test_stackbench_trace.c, which #includes
    # stackbench_trace.c against a mock of the DPDK API it uses): no NIC, no DPDK build.
    tests.trace = pkgs.stdenv.mkDerivation {
      name = "dpdk-stackbench-trace-test";
      src = pkgs.lib.fileset.toSource {
        root = ./trace;
        fileset = ./trace;
      };
      hardeningDisable = [ "all" ];
      dontConfigure = true;
      buildPhase = ''
        runHook preBuild
        $CC -std=gnu11 -UNDEBUG -Wall -Wextra -Werror -I. test_stackbench_trace.c -o test_stackbench_trace
        runHook postBuild
      '';
      doCheck = true;
      checkPhase = ''
        runHook preCheck
        ./test_stackbench_trace > test.log 2>&1 || { cat test.log; exit 1; }
        cat test.log
        grep -q '^PASS: all stackbench_trace unit tests succeeded$' test.log
        runHook postCheck
      '';
      installPhase = ''
        install -Dm644 test.log $out/share/stackbench_trace_test.log
      '';
    };
  };

  installPhase = ''
    meson install -C $(pwd)/build
  '';
} // pkgs.lib.optionalAttrs (legacy && latency_trace) {
  postPatch = ''
    install -m 644 ${./trace/stackbench_trace.h} lib/ethdev/stackbench_trace.h
    install -m 644 ${./trace/stackbench_trace.c} lib/ethdev/stackbench_trace.c
  '';
})
