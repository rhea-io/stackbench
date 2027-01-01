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

  patches = [
    ./keep-symbols.patch
  ];

  nativeBuildInputs = with pkgs; [
    nasm
    pkg-config
  ];

  # The build rule has hardening off (deps/libs/native's wrapper hook fails a compile
  # with it): no -fstack-protector or _FORTIFY_SOURCE=2 of the library's or its
  # perf tool's own.
  postPatch = ''
    substituteInPlace lib/Makefile \
      --replace-fail "CFLAGS += -fstack-protector -D_FORTIFY_SOURCE=2" ""
    substituteInPlace perf/Makefile \
      --replace-fail "CFLAGS += -O3 -fPIE -fstack-protector -D_FORTIFY_SOURCE=2" "CFLAGS += -O3 -fPIE"
  '';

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
