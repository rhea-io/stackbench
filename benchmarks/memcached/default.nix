{ pkgs, evalsync }:

let
  makeMemcached =
    { profiling ? false
    , sanitizer ? null
    , build_type ? "RelWithDebInfo"
    , local_dev ? false
    }:
    let
      profilingArgs = if profiling then "-DPROFILING=ON" else "";
      sanitizerArgs = if sanitizer != null then "-DUSE_SANITIZER=${sanitizer}" else "";
    in
    pkgs.stdenv.mkDerivation rec {
      pname = "memcached";
      version = "1.6.39";

      src = pkgs.lib.cleanSource ./.;

      dontStrip =
        if pkgs.lib.strings.toLower build_type == "debug" || profiling then true else false;

      NIX_ENFORCE_NO_NATIVE = 0;

      buildInputs = [
        evalsync.combined
        pkgs.libevent
      ];

      propagatedBuildInputs = [ evalsync.combined ];

      nativeBuildInputs = with pkgs; [
        pkg-config
        cmake
        ninja
        makeWrapper
      ];

      configurePhase = ''
        cmake -S . -B build -G Ninja \
          -DCMAKE_BUILD_TYPE=${build_type} \
          ${profilingArgs} \
          ${sanitizerArgs} \
          -DCMAKE_INSTALL_PREFIX=$out \
          -DCMAKE_PREFIX_PATH=${evalsync.combined}
      '';

      buildPhase = ''
        cmake --build build -j$NIX_BUILD_CORES
      '';

      installPhase = ''
        cmake --install build
        wrapProgram $out/bin/memcached \
          --prefix LD_LIBRARY_PATH : ${evalsync.combined}/lib
      '' + pkgs.lib.optionalString local_dev ''
        mkdir -p $out/share/memcached
        cp -r build $out/share/memcached/build
      '';

      doCheck = false;

      meta = with pkgs.lib; {
        description = "Memcached in-memory cache daemon with evalsync support (stackbench CMake build)";
        homepage = "https://memcached.org/";
        license = licenses.bsd3;
        platforms = platforms.linux;
        mainProgram = "memcached";
      };
    };
in
{
  inherit makeMemcached;
  default = makeMemcached { };
  debug = makeMemcached { build_type = "Debug"; };
  profile = makeMemcached { profiling = true; };
}
