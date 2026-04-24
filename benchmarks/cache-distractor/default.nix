{ pkgs }:

let
  makeCacheDistractor =
    { build_type ? "RelWithDebInfo"
    , local_dev ? false
    }:
    pkgs.stdenv.mkDerivation {
      pname = "cache-distractor";
      version = "0.1.0";

      src = pkgs.lib.cleanSource ./.;

      dontStrip = pkgs.lib.strings.toLower build_type == "debug";

      nativeBuildInputs = with pkgs; [
        cmake
        ninja
      ];

      configurePhase = ''
        cmake -S . -B build -G Ninja \
          -DCMAKE_BUILD_TYPE=${build_type} \
          -DCMAKE_INSTALL_PREFIX=$out
      '';

      buildPhase = ''
        cmake --build build -j$NIX_BUILD_CORES
      '';

      installPhase = ''
        install -Dm755 build/cache-distractor $out/bin/cache-distractor
      '' + pkgs.lib.optionalString local_dev ''
        mkdir -p $out/share/cache-distractor
        cp -r build $out/share/cache-distractor/build
      '';

      meta = with pkgs.lib; {
        description = "Cache distraction workload";
        platforms = platforms.linux;
        mainProgram = "cache-distractor";
      };
    };
in
{
  inherit makeCacheDistractor;
  default = makeCacheDistractor { };
  debug = makeCacheDistractor { build_type = "Debug"; };
}
