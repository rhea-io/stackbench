{ pkgs ? import <nixpkgs> { }, profiling ? false, build_type ? "RelWithDebInfo", dpdk_option ? "" }:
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
in
pkgs.stdenv.mkDerivation rec {
  pname = "dpdk";
  version = if profiling then "22.11-custom-profiling" else "22.11-custom";

  src = pkgs.fetchFromGitHub {
    repo = "dpdk";
    owner = "DPDK";
    rev = "v22.11";
    sha256 = "sha256-E5TcMTm3G0iVK9yqPw2jm8J6HLy8UPCIy9kOC2K6Jvo=";
  };

  patches = [
    ./patches/rpath.patch
  ];

  dontStrip = if pkgs.lib.strings.toLower build_type == "debug" || profiling then true else false;

  buildInputs = with pkgs; [
    numactl
    rdma-core
    libpcap
  ];

  nativeBuildInputs = with pkgs; [
    bash
    ninja
    dpdk_configure_script
    (pkgs.python3.withPackages (ps: with ps; [ pyelftools meson ]))
  ];

  configurePhase = ''
    bash configure_dpdk.sh meson $(pwd) $(pwd)/build $out "" "${build_type}" "${profilingOption}" "${dpdk_option}" ON
  '';

  buildPhase = ''
    meson compile -C $(pwd)/build
  '';

  installPhase = ''
    meson install -C $(pwd)/build
  '';
}
