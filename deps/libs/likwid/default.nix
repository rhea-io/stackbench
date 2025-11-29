{ pkgs }: pkgs.stdenv.mkDerivation {
  name = "likwid";
  version = "5.2.2";

  src = pkgs.fetchFromGitHub {
    owner = "RRZE-HPC";
    repo = "likwid";
    rev = "v5.2.2";
    sha256 = "sha256-eShSVNhNtAcKT6fullHNy2GBzhtiQKMZ+tj8C1Lgi1Y=";
  };

  hardeningDisable = [ "format" ];

  nativeBuildInputs = [ pkgs.perl ];
  buildInputs = [ ];

  configurePhase = ''
    sed -i -e "s\PREFIX ?= [^#]*\PREFIX = $out\g" config.mk
    sed -i -e "s\ACCESSMODE = [^#]*\ACCESSMODE = perf_event\g" config.mk
    sed -i -e "s\BUILDDAEMON = [^#]*\BUILDDAEMON = false\g" config.mk
    sed -i -e "s\BUILDFREQ = [^#]*\BUILDFREQ = false\g" config.mk
  '';

  postPatch = ''
    patchShebangs .
  '';

  preBuildPhase = ''
    export PREFIX=$out
  '';

  enableParallelBuilding = true;
}
