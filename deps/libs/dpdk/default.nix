# selectStdenv, intel-ipsec-mb: deps/libs's, of its machine (native).
{ pkgs, selectStdenv, intel-ipsec-mb }:
{ version ? "25.07"
, profiling ? false
, build_type ? "RelWithDebInfo"
, dpdk_option ? ""
, sanitizer ? ""
, compiler ? "gcc"
  # The recorder of every frame (frameworks/record/sb_frames.h) in 26.03, off at run time without SB_FRAMES.
, record_frames ? false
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
selectedStdenv.mkDerivation {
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
    (if legacy then [
      ./patches/rpath.patch
      ./patches/pmdinfogen-deduplicate.patch
      ./patches/e1000-ledctl-mmio.patch
      ./patches/virtio-packed-tx.patch
      ./patches/packed-indirect-id.patch
      ./patches/vfio-user-map-capacity.patch
      ./patches/mlx5-rx-mempool-range.patch
      ./patches/mlx5-stats-fail-loud.patch
    ] else [
      ./patches/mlx5-stats-fail-loud.patch
      ./patches/virtio-packed-tx.patch
      ./patches/packed-indirect-id.patch
      ./patches/vfio-user-map-capacity-26.03.patch
      ./patches/mlx5-rx-mempool-range-26.03.patch
    ]) ++ pkgs.lib.optional record_frames ./patches/record-frames-26.03.patch;
  ${if record_frames then "NIX_CFLAGS_COMPILE" else null} = "-I${pkgs.lib.fileset.toSource {
    root = ../../../frameworks/record;
    fileset = ../../../frameworks/record/sb_frames.h;
  }}";

  # disable all hardening and enable native binary for performance benchmarking
  NIX_ENFORCE_NO_NATIVE = 0;
  hardeningDisable = [ "all" ];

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
  };

  installPhase = ''
    meson install -C $(pwd)/build
    rm -r "$out/bin"
  '';
}
