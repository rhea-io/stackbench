{ pkgs }: { profiling ? false
          , build_type ? "RelWithDebInfo"
          , dpdk_option ? ""
          , sanitizer ? ""
          , compiler ? "gcc"
          }:
let
  profilingOption = if profiling then "ON" else "OFF";
  dpdk_configure_script = pkgs.stdenv.mkDerivation {
    pname = "dpdk-configure-script";
    version = "0.1.0";
    src = ./.;
    installPhase = ''
      mkdir -p $out/bin
      cp ./configure_dpdk.sh $out/bin/configure_dpdk.sh
    '';
  };

  # Use centralized stdenv selection logic
  selectStdenv = import ../select-stdenv { inherit pkgs; };
  selectedStdenv = selectStdenv {
    inherit compiler profiling sanitizer build_type;
  };
in
selectedStdenv.mkDerivation {
  name = "dpdk";
  src = pkgs.fetchFromGitHub {
    repo = "dpdk";
    owner = "DPDK";
    rev = "v25.07";
    sha256 = "sha256-AXEQ2R+S/MrdEkYGwfiKN4sPWlzn6vyE+ZA4wqOqf4k=";
  };

  patches = [
    ./patches/rpath.patch
    ./patches/pmdinfogen-deduplicate.patch
    ./patches/e1000-ledctl-mmio.patch
    ./patches/virtio-packed-tx.patch
    ./patches/packed-indirect-id.patch
    ./patches/vfio-user-map-capacity.patch
    ./patches/mlx5-rx-mempool-range.patch
  ];

  # disable all hardening and enable native binary for performance benchmarking
  NIX_ENFORCE_NO_NATIVE = 0;
  hardeningDisable = [ "all" ];

  dontStrip = pkgs.lib.strings.toLower build_type == "debug" || profiling;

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
    (import ../intel-ipsec-mb { inherit pkgs; })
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
  '';

  installPhase = ''
    meson install -C $(pwd)/build
  '';
}
