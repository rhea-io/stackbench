{ pkgs, libs, evalsync, socket-mux }:

let
  makeRedis =
    { backend ? "linux"
    , profiling ? false
    , sanitizer ? null
    , build_type ? "RelWithDebInfo"
    , use_systemd ? false
    , build_tls ? false
    , local_dev ? false
    }:
    let
      socketMuxPkg = socket-mux.makeSocketMux { inherit backend build_type profiling local_dev; };
      selectedStdenv = libs.selectStdenv { inherit profiling build_type; compiler = "gcc"; sanitizer = if sanitizer == null then "" else sanitizer; };
      profilingArgs = if profiling then "-DPROFILING=ON" else "";
      sanitizerArgs = if sanitizer != null then "-DUSE_SANITIZER=${sanitizer}" else "";
      systemdArgs = if use_systemd then "-DUSE_SYSTEMD=ON" else "-DUSE_SYSTEMD=OFF";
      tlsArgs = if build_tls then "-DBUILD_TLS=ON" else "-DBUILD_TLS=OFF";
    in
    selectedStdenv.mkDerivation rec {
      pname = "redis-${backend}";
      stackbenchBackend = backend;
      version = "8.4.0";

      src = pkgs.lib.cleanSource ./.;

      dontStrip = if pkgs.lib.strings.toLower build_type == "debug" || profiling then true else false;

      NIX_ENFORCE_NO_NATIVE = 0;

      buildInputs = with pkgs; [
        evalsync.combined
        socketMuxPkg
        openssl
        pkg-config
        tcl
      ] ++ pkgs.lib.optionals use_systemd [ pkgs.systemd ];

      propagatedBuildInputs = [ evalsync.combined socketMuxPkg ];

      nativeBuildInputs = with pkgs; [
        pkg-config
        bash
        cmake
        ninja
        which
        procps
        makeWrapper
      ];

      configurePhase = ''
        cmake -S . -B build -G Ninja \
          -DCMAKE_BUILD_TYPE=${build_type} \
          ${profilingArgs} \
          ${sanitizerArgs} \
          -DUSE_JEMALLOC=OFF \
          ${systemdArgs} \
          ${tlsArgs} \
          -DCMAKE_INSTALL_PREFIX=$out
      '';

      buildPhase = ''
        cmake --build build -j$NIX_BUILD_CORES
      '';

      installPhase = ''
        cmake --install build

        # Create symlinks for redis tools that are copies of redis-server
        ln -sf $out/bin/redis-server $out/bin/redis-sentinel
        ln -sf $out/bin/redis-server $out/bin/redis-check-rdb
        ln -sf $out/bin/redis-server $out/bin/redis-check-aof

        # Wrap binaries to ensure evalsync libraries are found
        for prog in redis-server redis-cli redis-benchmark redis-sentinel redis-check-rdb redis-check-aof; do
          if [ -f "$out/bin/$prog" ]; then
            wrapProgram $out/bin/$prog \
              --prefix LD_LIBRARY_PATH : ${evalsync.combined}/lib
          fi
        done
      '' + pkgs.lib.optionalString local_dev ''
        mkdir -p $out/share/redis
        cp -r build $out/share/redis/build
      '';

      meta = with pkgs.lib; {
        description = "Advanced key-value cache and store";
        homepage = "https://redis.io/";
        license = licenses.bsd3;
      };
    };
in
{
  inherit makeRedis;
  default = makeRedis { };
  caladan = makeRedis { backend = "caladan"; };
  debug = makeRedis { build_type = "Debug"; };
  profile = makeRedis { profiling = true; };
  with-tls = makeRedis { build_tls = true; };
}
