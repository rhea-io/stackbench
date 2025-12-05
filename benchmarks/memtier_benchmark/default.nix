{ pkgs, libs, evalsync }:

let
  makeMemtierBenchmark =
    { profiling ? false
    , sanitizer ? ""
    , build_type ? "RelWithDebInfo"
    , use_tls ? true
    , compiler ? "gcc"
    , local_dev ? false
    }:
    let
      profilingArgs = if profiling then "-DPROFILING=ON" else "";
      sanitizerArgs = if sanitizer != "" then "-DSANITIZER=${sanitizer}" else "";
      tlsArgs = if use_tls then "-DUSE_TLS=ON" else "-DUSE_TLS=OFF";

      selectedStdenv = libs.selectStdenv {
        inherit compiler profiling build_type sanitizer;
      };
    in
    selectedStdenv.mkDerivation {
      pname = "memtier_benchmark";
      version = "2.2.0";

      src = pkgs.lib.cleanSource ./.;

      dontStrip = if pkgs.lib.strings.toLower build_type == "debug" || profiling then true else false;

      NIX_ENFORCE_NO_NATIVE = 0;

      buildInputs = with pkgs; [
        evalsync.combined
        pcre
        zlib
        libevent
      ] ++ pkgs.lib.optionals use_tls [
        openssl
      ];

      propagatedBuildInputs = [
        evalsync.combined
        pkgs.pcre
        pkgs.zlib
        pkgs.libevent
      ] ++ pkgs.lib.optionals use_tls [
        pkgs.openssl
      ];

      nativeBuildInputs = with pkgs; [
        pkg-config
        cmake
        ninja
      ];

      configurePhase = ''
        cmake -S . -B build -G Ninja \
          -DCMAKE_BUILD_TYPE=${build_type} \
          ${profilingArgs} \
          ${sanitizerArgs} \
          ${tlsArgs} \
          -DCMAKE_INSTALL_PREFIX=$out
      '';

      buildPhase = ''
        cmake --build build -j$NIX_BUILD_CORES
      '';

      installPhase = ''
        cmake --install build
      '' + pkgs.lib.optionalString local_dev ''
        mkdir -p $out/share/memtier
        cp -r build $out/share/memtier/build
      '';

      meta = with pkgs.lib; {
        description = "A NoSQL memcache/redis performance benchmarking tool with evalsync support";
        homepage = "https://github.com/RedisLabs/memtier_benchmark";
        license = licenses.gpl2Plus;
        platforms = platforms.linux;
        mainProgram = "memtier_benchmark";
      };
    };
in
{
  inherit makeMemtierBenchmark;
  default = makeMemtierBenchmark { };
  debug = makeMemtierBenchmark { build_type = "Debug"; };
  profile = makeMemtierBenchmark { profiling = true; };
  no-tls = makeMemtierBenchmark { use_tls = false; };
}
