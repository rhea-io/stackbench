{ pkgs, stdenv }:

stdenv.mkDerivation rec {
  pname = "intel-ipsec-mb";
  version = "1.5";

  src = pkgs.fetchFromGitHub {
    owner = "intel";
    repo = "intel-ipsec-mb";
    rev = "v${version}";
    sha256 = "138n1gcn8y125i3q9ljz5j5mrhrf2l1fqlyjgrqidc63l95z461l";
  };

  nativeBuildInputs = with pkgs; [
    nasm
    pkg-config
  ];

  makeFlags = [
    "NOLDCONFIG=y"
    "PREFIX=$(out)"
  ];

  installFlags = makeFlags;

  meta = with pkgs.lib; {
    description = "Intel IPsec Multi-Buffer library";
    homepage = "https://github.com/intel/intel-ipsec-mb";
    license = licenses.bsd3;
    platforms = platforms.linux;
  };
}
