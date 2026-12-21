# Upstream Knot DNS knotd on kernel sockets: its own UDP and TCP workers and
# server loop, unmodified. The socket-mux variants (default.nix) run
# knot-bench instead, our own server loop (port/) around the same release's
# query processing, built from the vendored tree (upstream/).
#
# src: the release tarball of upstream.json, fetched (the vendored tree's
# upstream, pristine: it keeps NEWS, which configure reads the release date
# from), unpatched. The native core's dependencies (default.nix nativeDeps)
# and stdenv; configure's optional features auto-detect, finding none of
# their libraries (QUIC, XDP, Redis, systemd, D-Bus, cap-ng, MaxMind DB,
# ...). CFLAGS of the build type replace configure's -g -O2, as the core's.
# share/knot/build.json: the release it was built from, for the live test's
# build-identity check (tests/benchmarks/knot/host.py). The fixup moves the
# installed sbin/ (knotd, knotc, ...) to bin/.
{ pkgs, lib, libs, build_type, version, upstream, nativeDeps }:

let
  record = libs.buildType.follows {
    inherit build_type;
    source = "configure CFLAGS=${libs.buildType.cflags build_type} (benchmarks/knot stock)";
  };
  buildInfo = {
    schema_version = 2;
    backend = null;
    inherit version;
    upstream_hash = upstream.hash;
  };
in
(libs.selectStdenv { inherit build_type; }).mkDerivation {
  pname = "knot-stock";
  inherit version;
  src = libs.fetchUpstream upstream;
  nativeBuildInputs = [ pkgs.pkg-config ];
  buildInputs = nativeDeps;
  env.CFLAGS = libs.buildType.cflags build_type;
  dontUpdateAutotoolsGnuConfigScripts = true;
  configureFlags = [ "--disable-documentation" ];
  enableParallelBuilding = true;
  dontStrip = record.debug;
  postInstall = ''
    mkdir -p $out/share/knot
    printf '%s\n' ${lib.escapeShellArg (builtins.toJSON buildInfo)} > $out/share/knot/build.json
  '';
  doInstallCheck = true;
  installCheckPhase = ''
    runHook preInstallCheck
    $out/bin/knotd --version | tee version.txt
    grep -Fx "knotd, Knot DNS ${version}" version.txt > /dev/null
    runHook postInstallCheck
  '';
  passthru = {
    stackbenchBuild = record;
    stackbenchVariantBuild = libs.buildType.variant {
      inherit build_type;
      layers = { app = record; };
    };
  };
  meta = {
    description = "Knot DNS ${version} knotd, unmodified networking (stock reference)";
    homepage = "https://www.knot-dns.cz/";
    license = lib.licenses.gpl3Plus;
    platforms = lib.platforms.linux;
    mainProgram = "knotd";
  };
}
