{ pkgs, evalsync }:

let
  makeWrk2 =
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
      pname = "wrk2";
      version = "4.2.0";

      src = pkgs.lib.cleanSource ./.;

      dontStrip =
        if pkgs.lib.strings.toLower build_type == "debug" || profiling then true else false;

      NIX_ENFORCE_NO_NATIVE = 0;

      buildInputs = [
        evalsync.combined
        pkgs.openssl
        pkgs.luajit
      ];

      propagatedBuildInputs = [ evalsync.combined ];

      nativeBuildInputs = with pkgs; [
        pkg-config
        cmake
        ninja
        makeWrapper
        luajit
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

        wrapProgram $out/bin/wrk2 \
          --prefix LD_LIBRARY_PATH : ${evalsync.combined}/lib
      '' + pkgs.lib.optionalString local_dev ''
        mkdir -p $out/share/wrk2
        cp -r build $out/share/wrk2/build
      '';

      doCheck = false;

      meta = with pkgs.lib; {
        description = "wrk2 HTTP benchmarking tool (DeathStarBench fork) with evalsync support";
        homepage = "https://github.com/delimitrou/DeathStarBench";
        license = licenses.asl20;
        platforms = platforms.linux;
        mainProgram = "wrk2";
      };
    };
in
{
  inherit makeWrk2;
  default = makeWrk2 { };
  debug = makeWrk2 { build_type = "Debug"; };
  profile = makeWrk2 { profiling = true; };
}
