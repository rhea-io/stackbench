# Upstream H2O's standalone server (bin/h2o) on kernel sockets: its own event
# loops (num-threads), unmodified networking.
#
# src: upstream.json's one source, the vendored tree's upstream, pristine and
# without patches. Its submodules stay out (fetchUpstream fetches none):
# deps/theft and misc/h2get build tests only, each behind IF(EXISTS ...), and
# misc/{cache-digest.js,oktavia,p5-Server-Starter,picotemplate} are no part of
# the CMake build.
#
# The linux variant's build choices: GCC, CMake and Ninja; no DTrace, mruby,
# fusion or kernel TLS; OpenSSL and zlib, none of libuv, wslay, brotli or
# libcap (so neither libh2o nor libh2o-evloop nor h2o-httpclient builds). Only
# the variants link socket-mux, evalsync and jemalloc (benchmarks/h2o
# CMakeLists.txt); upstream links none of them.
#
# Flags: upstream's CMakeLists.txt sets CMAKE_C_FLAGS_RELEASE to -O2 and puts
# -g3 into CMAKE_C_FLAGS, both as normal variables, which no -D reaches.
# CMAKE_PROJECT_INCLUDE, read at the end of project(h2o), adds the build
# type's options as the directory's compile options, which come after both in
# every compile: -O3 without debug info for Release, -O2 -g3 for
# RelWithDebInfo, as the variants' CMakeLists.txt sets them, neither with
# NDEBUG. The check holds every compile command to them.
{ pkgs, lib, libs, build_type }:

let
  upstream =
    let sources = (lib.importJSON ./upstream.json).sources; in
    assert lib.assertMsg (map (s: s.dir) sources == [ "." ]) "benchmarks/h2o/upstream.json: one source, .";
    builtins.head sources;
  src = libs.fetchUpstream upstream;

  record = libs.buildType.follows {
    checked = true;
    inherit build_type;
    source = "CMAKE_BUILD_TYPE=${build_type}, the type's flags as directory compile options after upstream's (CMAKE_PROJECT_INCLUDE)";
  };

  typeFlags = pkgs.writeText "h2o-stock-build-type.cmake" ''
    add_compile_options(${libs.buildType.opt build_type} ${if record.debug then "-g3" else "-g0"})
    # CMake's own RelWithDebInfo flags, which upstream leaves, define NDEBUG
    set(CMAKE_C_FLAGS_RELWITHDEBINFO "")
    set(CMAKE_CXX_FLAGS_RELWITHDEBINFO "")
  '';
in
(libs.selectStdenv { compiler = "gcc"; inherit build_type; }).mkDerivation {
  pname = "h2o-stock";
  version = builtins.substring 0 7 upstream.rev;
  inherit src;

  buildInputs = [ pkgs.openssl pkgs.zlib ];
  nativeBuildInputs = with pkgs; [ pkg-config perl bash cmake ninja ];

  cmakeBuildType = build_type;
  cmakeFlags = [
    "-DCMAKE_EXPORT_COMPILE_COMMANDS=ON"
    "-DCMAKE_PROJECT_INCLUDE=${typeFlags}"
    "-DWITH_DTRACE=OFF"
    "-DWITH_MRUBY=OFF"
    "-DWITH_FUSION=OFF"
    "-DWITH_KTLS=OFF"
  ];

  postBuild = libs.buildType.check { inherit record; };
  dontStrip = record.debug;

  passthru = {
    inherit src;
    stackbenchBuild = record;
    stackbenchVariantBuild = libs.buildType.variant { inherit build_type; layers.app = record; };
  };

  meta = {
    description = "Upstream H2O ${upstream.rev}, unmodified networking (stock reference)";
    homepage = "https://h2o.examp1e.net/";
    license = lib.licenses.mit;
    platforms = lib.platforms.linux;
    mainProgram = "h2o";
  };
}
