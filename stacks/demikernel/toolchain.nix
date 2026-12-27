{ pkgs }:
# Upstream rust-toolchain; component hashes from the dated Rust release manifest.
assert pkgs.stdenv.hostPlatform.system == "x86_64-linux";
let
  component = name: hash: pkgs.fetchurl {
    url = "https://static.rust-lang.org/dist/2025-02-17/${name}-nightly-x86_64-unknown-linux-gnu.tar.xz";
    sha256 = hash;
  };
in
pkgs.stdenv.mkDerivation {
  pname = "demikernel-rust-toolchain";
  version = "nightly-2025-02-17";
  srcs = [
    (component "rustc" "75b91d74bf94c546b2bc5a8edb6fb5c211fdd06c8915cb57fcee2a1ae151cf15")
    (component "cargo" "8795797a8d6376650223e27ae9e8227cca4aca8fd577b41333c1fabde46418f3")
    (component "rust-std" "748c5755de7d29f727c8c04d66a138592d894c674c79e9eefd8ca2a4d1ad8960")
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
