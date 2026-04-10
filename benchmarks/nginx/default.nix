{ pkgs, evalsync }:

let
  makeNginx =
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
      pname = "nginx";
      version = "1.29.8";

      src = pkgs.lib.cleanSource ./.;

      dontStrip =
        if pkgs.lib.strings.toLower build_type == "debug" || profiling then true else false;

      NIX_ENFORCE_NO_NATIVE = 0;

      buildInputs = with pkgs; [
        evalsync.combined
        pcre2
        zlib
        libxcrypt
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
  debug = makeNginx { build_type = "Debug"; };
  profile = makeNginx { profiling = true; };
}
