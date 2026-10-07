{ pkgs, libs, evalsync, socket-mux }:

let
  makeMemcached =
    { backend ? "linux"
    , profiling ? false
    , sanitizer ? null
    , build_type ? "RelWithDebInfo"
    , local_dev ? false
    }:
    let
      socketMuxPkg = socket-mux.makeSocketMux { inherit backend build_type profiling local_dev; };
      selectedStdenv = libs.selectStdenv { inherit profiling build_type; compiler = "gcc"; sanitizer = if sanitizer == null then "" else sanitizer; };
      muxEvent = (pkgs.libevent.override { sslSupport = false; static = true; }).overrideAttrs (old: {
        nativeBuildInputs = (old.nativeBuildInputs or [ ]) ++ [ pkgs.cmake pkgs.ninja pkgs.pkg-config ];
        buildInputs = (old.buildInputs or [ ]) ++ [ socketMuxPkg ];
        patches = (old.patches or [ ]) ++ [ ./libevent-mux.patch ];
        postPatch = (old.postPatch or "") + ''
          cat ${./cmake/libevent-mux.cmake} >> CMakeLists.txt
        '';
        postFixup = (old.postFixup or "") + ''
          substituteInPlace "$dev/lib/pkgconfig/"*.pc \
            --replace-fail "includedir=$out/include" "includedir=$dev/include"
        '';
        cmakeFlags = [
          "-DEVENT__LIBRARY_TYPE=STATIC"
          "-DEVENT__DISABLE_OPENSSL=ON"
          "-DEVENT__DISABLE_TESTS=ON"
          "-DEVENT__DISABLE_SAMPLES=ON"
          "-DEVENT__DISABLE_BENCHMARK=ON"
        ];
      });
      profilingArgs = if profiling then "-DPROFILING=ON" else "";
      sanitizerArgs = if sanitizer != null then "-DUSE_SANITIZER=${sanitizer}" else "";
      inlineDebugInfo = backend == "ix" || pkgs.lib.strings.toLower build_type == "debug" || profiling;
    in
    selectedStdenv.mkDerivation rec {
      pname = "memcached-${backend}";
      stackbenchBackend = backend;
      version = "1.6.39";

      src = pkgs.lib.cleanSource ./.;

      # GNU strip corrupts the custom IX ELF layout; match the other IX consumers.
      dontStrip = inlineDebugInfo;
      separateDebugInfo = !inlineDebugInfo;

      NIX_ENFORCE_NO_NATIVE = 0;

      buildInputs = [
        evalsync.combined
        muxEvent
        socketMuxPkg
      ];

      propagatedBuildInputs = [ evalsync.combined socketMuxPkg ];

      nativeBuildInputs = with pkgs; [
        pkg-config
        cmake
        ninja
        makeWrapper
        python3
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

      # Caladan protocol tests need an externally provisioned runtime/NIC.
      doCheck = backend == "linux";
      checkPhase = ''
        ctest --test-dir build --output-on-failure
      '';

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
  linux = makeMemcached { backend = "linux"; };
  ix = makeMemcached { backend = "ix"; };
  mtcp = makeMemcached { backend = "mtcp"; };
  tas = makeMemcached { backend = "tas"; };
  caladan = makeMemcached { backend = "caladan"; };
  debug = makeMemcached { build_type = "Debug"; };
  profile = makeMemcached { profiling = true; };
}
