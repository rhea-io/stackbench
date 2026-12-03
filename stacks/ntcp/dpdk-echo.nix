# ntcp's dpdk_echo example, from the ntcp input as ntcp builds it, on the
# shim's Rust platform, DPDK and libraries: what it learns of a device's mlx5
# PMD holds for the shim's.
{ pkgs, ntcp, stdenv, rustPlatform, buildInputs, shim, optLevel, debugLevel, rustflags, build }:
rustPlatform.buildRustPackage {
  pname = "ntcp-dpdk-echo";
  version = "0.0.1";

  src = ntcp.outPath;

  cargoLock = {
    lockFile = "${ntcp}/Cargo.lock";
  };

  # cargo build -p ntcp-io-dpdk --release --features native,static --example dpdk_echo
  cargoBuildFlags = [ "-p" "ntcp-io-dpdk" "--example" "dpdk_echo" ];
  buildFeatures = [ "native" "static" ];

  nativeBuildInputs = [ pkgs.pkg-config ];
  inherit buildInputs;

  # ntcp's own CI tests the example; this only builds it.
  doCheck = false;

  # The shim's optimisation and debug-info levels.
  CARGO_PROFILE_RELEASE_OPT_LEVEL = optLevel;
  CARGO_PROFILE_RELEASE_DEBUG = debugLevel;
  RUSTFLAGS = rustflags;
  dontStrip = debugLevel != "0";

  installPhase = ''
    runHook preInstall
    install -Dm755 target/${stdenv.hostPlatform.rust.rustcTargetSpec}/release/examples/dpdk_echo "$out/bin/dpdk_echo"
    runHook postInstall
  '';

  passthru = {
    stackbenchVariantBuild = build;
    backendLibs = shim;
    custom_dpdk = shim.dpdk;
  };
  meta = {
    description = "ntcp's closed-loop echo client on a DPDK port, with DPDK ${shim.dpdk.version} and mlx5 linked statically";
    homepage = "https://github.com/minhuw/ntcp";
    license = pkgs.lib.licenses.mit;
    platforms = [ "x86_64-linux" ];
    mainProgram = "dpdk_echo";
  };
}
