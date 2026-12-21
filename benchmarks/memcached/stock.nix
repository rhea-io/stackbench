# Upstream memcached on kernel sockets: its own libevent worker threads (-t),
# unmodified networking, upstream's autotools build.
#
# src: upstream.json's tree (the vendored tree's upstream, pristine; doc/,
# vendor/, devtools/ and .github/ too) and the build-only patch below.
# Configure keeps the linux variant's features (CMakeLists.txt's sources,
# cmake/stackbench-config.h.in): no extstore, proxy, TLS, SASL or seccomp.
# libevent: nixpkgs' release, built as libevent-mux builds it for the variants
# (frameworks/libevent-mux) without our patch and sources: static, by CMake
# with the build type, no OpenSSL, tests, samples or benchmarks.
{ pkgs, lib, libs, build_type }:

let
  version = "1.6.39";

  upstream =
    let sources = (lib.importJSON ./upstream.json).sources; in
    assert lib.assertMsg (map (s: s.dir) sources == [ "." ]) "benchmarks/memcached/upstream.json: one source, .";
    builtins.head sources;
  src = libs.fetchUpstream upstream;

  # - stock-version.patch: version.m4, which configure.ac includes, with the
  #   release number, as upstream's release packaging writes it (autogen.sh's
  #   `git describe`; the fetched tree has no .git).
  patches = [ ./patches/stock-version.patch ];

  stdenv = libs.selectStdenv { inherit build_type; compiler = "gcc"; };

  libeventRecord = libs.buildType.follows {
    checked = true;
    inherit build_type;
    source = "CMAKE_BUILD_TYPE=${build_type}, CMake's flags of the type (nixpkgs libevent, static)";
  };
  libevent = (pkgs.libevent.override { inherit stdenv; sslSupport = false; static = true; }).overrideAttrs (old: {
    pname = "libevent-memcached-stock";
    nativeBuildInputs = (old.nativeBuildInputs or [ ]) ++ [ pkgs.cmake pkgs.ninja ];
    dontStrip = libeventRecord.debug;
    cmakeBuildType = build_type;
    cmakeFlags = [
      "-DCMAKE_EXPORT_COMPILE_COMMANDS=ON"
      "-DEVENT__LIBRARY_TYPE=STATIC"
      "-DEVENT__DISABLE_OPENSSL=ON"
      "-DEVENT__DISABLE_TESTS=ON"
      "-DEVENT__DISABLE_SAMPLES=ON"
      "-DEVENT__DISABLE_BENCHMARK=ON"
    ];
    postBuild = (old.postBuild or "") + ''
      ${libs.buildType.check { record = libeventRecord; }}
    '';
    passthru = (old.passthru or { }) // { stackbenchBuild = libeventRecord; };
  });

  # Makefile.am adds no optimisation or debug flag of its own (memcached_CPPFLAGS
  # is -DNDEBUG); bear records the compiles the check reads.
  record = libs.buildType.follows {
    checked = true;
    inherit build_type;
    source = "configure CFLAGS=${libs.buildType.cflags build_type} (upstream's Makefile.am adds none)";
  };

  stock = stdenv.mkDerivation {
    pname = "memcached-stock";
    inherit version src patches;

    # pkg-config: configure.ac's PKG_CHECK_MODULES (pkg.m4)
    nativeBuildInputs = [ pkgs.autoreconfHook pkgs.pkg-config pkgs.bear ];
    buildInputs = [ libevent ];

    # (configure's own default is -g -O2)
    env.CFLAGS = libs.buildType.cflags build_type;
    configureFlags = [
      "--disable-extstore"
      "--disable-proxy"
      "--disable-tls"
      "--disable-sasl"
      "--disable-seccomp"
      "--disable-coverage"
    ];

    buildPhase = ''
      runHook preBuild
      bear --output compile_commands.json -- make -j$NIX_BUILD_CORES memcached
      ${libs.buildType.check { inherit record; }}
      runHook postBuild
    '';

    installPhase = ''
      runHook preInstall
      install -Dm755 memcached "$out/bin/memcached"
      runHook postInstall
    '';

    dontStrip = record.debug;

    passthru = {
      inherit libevent;
      stackbenchBuild = record;
      stackbenchVariantBuild = libs.buildType.variant {
        inherit build_type;
        layers = { app = record; libevent = libeventRecord; };
      };
    };

    meta = {
      description = "memcached ${version}, unmodified networking on plain libevent (stock reference)";
      homepage = "https://memcached.org/";
      license = lib.licenses.bsd3;
      platforms = lib.platforms.linux;
      mainProgram = "memcached";
    };
  };
in
stock
