{ pkgs, libs, evalsync, socket-mux }:

let
  makeNginx =
    { profiling ? false
    , sanitizer ? null
    , build_type ? "RelWithDebInfo"
    , backend ? "linux"
    , compiler ? "gcc"
    , local_dev ? false
    }:
    let
      socketMuxPkg = socket-mux.makeSocketMux {
        inherit backend compiler profiling build_type local_dev;
        sanitizer = if sanitizer == null then "" else sanitizer;
      };
      selectedStdenv = libs.selectStdenv {
        inherit compiler profiling build_type;
        sanitizer = if sanitizer == null then "" else sanitizer;
      };
      profilingArgs = if profiling then "-DPROFILING=ON" else "";
      sanitizerArgs = if sanitizer != null then "-DUSE_SANITIZER=${sanitizer}" else "";
    in
    selectedStdenv.mkDerivation rec {
      pname = "nginx-${backend}";
      stackbenchBackend = backend;
      version = "1.29.8";

      src = pkgs.lib.cleanSource ./.;

      dontStrip =
        if pkgs.lib.strings.toLower build_type == "debug" || profiling then true else false;

      NIX_ENFORCE_NO_NATIVE = 0;

      buildInputs = with pkgs; [
        socketMuxPkg
        evalsync.combined
        pcre2
        zlib
        libxcrypt
      ];

      propagatedBuildInputs = [ evalsync.combined socketMuxPkg ];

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

        wrapProgram $out/bin/nginx \
          --prefix LD_LIBRARY_PATH : ${evalsync.combined}/lib
      '' + pkgs.lib.optionalString local_dev ''
        mkdir -p $out/share/nginx
        cp -r build $out/share/nginx/build
      '';

      doCheck = false;

      meta = with pkgs.lib; {
        description = "HTTP and reverse proxy server (CMake build for stackbench)";
        homepage = "https://nginx.org/";
        license = licenses.bsd2;
      };
    };
in
{
  inherit makeNginx;
  default = makeNginx { };
  caladan = makeNginx { backend = "caladan"; };
  debug = makeNginx { build_type = "Debug"; };
  profile = makeNginx { profiling = true; };
}
