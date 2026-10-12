{ pkgs }:
# Upstream rust-toolchain; component hashes from the dated Rust release manifest.
assert pkgs.stdenv.hostPlatform.system == "x86_64-linux";
let
  component = name: hash: pkgs.fetchurl {
    url = "https://static.rust-lang.org/dist/2023-03-28/${name}-nightly-x86_64-unknown-linux-gnu.tar.xz";
    sha256 = hash;
  };
in
pkgs.stdenv.mkDerivation {
  pname = "demikernel-rust-toolchain";
  version = "nightly-2023-03-28";
  srcs = [
    (component "rustc" "a3a549015f3edce6e518506360eec0f0fb42a2b8507807f9ce79addf9b82fc03")
    (component "cargo" "24a1ee5eac2fcee2b01671182a86efb77a968a2926221b0251b3ea1a82ece09f")
    (component "rust-std" "4ff0fa10f6dff98c62b0edd1c3d0ebfba3de3b2c6f33f1c6bcb323eb833d87c7")
  ];
  sourceRoot = ".";
  nativeBuildInputs = [ pkgs.autoPatchelfHook ];
  buildInputs = [ pkgs.stdenv.cc.cc.lib pkgs.zlib ];
  dontConfigure = true;
  dontBuild = true;
  dontStrip = true;
  installPhase = ''
    for component in rustc-* cargo-* rust-std-*; do
      bash "$component/install.sh" --prefix="$out" --disable-ldconfig
    done
  '';
}
