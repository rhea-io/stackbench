# Upstream Masstree's mtd on kernel sockets, unmodified networking: its main
# thread accepts on the one listener and hands each connection, handshake
# read, to one of its --threads TCP threads (round robin), which the handshake
# answer names.
#
# src: upstream.json's source (the vendored tree's upstream), pristine, built by
# upstream's own autotools (bootstrap.sh's autoreconf -i, configure,
# GNUmakefile) with the choices of the variants' CMake build (CMakeLists.txt,
# cmake-config.h.in): assertions, preconditions and invariants off, no
# superpages, jemalloc (`jemalloc`, the linux variant's), CXXFLAGS of the build
# type on the linux variant's `stdenv` (-march, hardening off); configure's
# default row type (bag) and maximum key length (255) are the variants'. Only
# mtd is built; its compile commands (bear) are checked against the record.
{ pkgs, libs, build_type, stdenv, jemalloc, jemallocRecord }:

let
  inherit (pkgs) lib;
  upstream =
    let sources = (lib.importJSON ./upstream.json).sources; in
    assert lib.assertMsg (map (s: s.dir) sources == [ "." ]) "benchmarks/masstree/upstream.json: one source, at .";
    builtins.head sources;
  source = libs.fetchUpstream upstream;

  cxxflags = libs.buildType.cflags build_type;
  record = libs.buildType.follows {
    checked = true;
    inherit build_type;
    source = "upstream's configure with CXXFLAGS=${cxxflags} (benchmarks/masstree/stock.nix)";
  };
in
stdenv.mkDerivation {
  pname = "masstree-stock";
  version = "0.1-${builtins.substring 0 8 upstream.rev}";
  src = source;

  nativeBuildInputs = [ pkgs.autoreconfHook pkgs.bear ];
  buildInputs = [ jemalloc ];

  configureFlags = [
    "--disable-assertions"
    "--disable-preconditions"
    "--disable-invariants"
    "--disable-superpage"
    "--with-malloc=jemalloc"
  ];
  # One argument: CXXFLAGS of a type with debug info has a space.
  preConfigure = ''
    configureFlagsArray+=("CXXFLAGS=${cxxflags}")
  '';

  buildPhase = ''
    runHook preBuild
    bear --output compile_commands.json -- make -j$NIX_BUILD_CORES mtd
    ${libs.buildType.check { inherit record; }}
    runHook postBuild
  '';

  installPhase = ''
    runHook preInstall
    install -Dm755 mtd "$out/bin/mtd"
    runHook postInstall
  '';

  dontStrip = record.debug;

  passthru = {
    inherit source;
    stackbenchBuild = record;
    stackbenchVariantBuild = libs.buildType.variant {
      inherit build_type;
      layers = { app = record; jemalloc = jemallocRecord; };
    };
  };

  meta = {
    description = "Masstree's mtd, unmodified networking (stock reference)";
    homepage = upstream.url;
    # MIT, plus a clause requiring written permission to use the names in publicity (LICENSE)
    license = lib.licenses.free;
    platforms = lib.platforms.linux;
    mainProgram = "mtd";
  };
}
