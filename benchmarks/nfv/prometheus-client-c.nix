{ pkgs }:

pkgs.stdenv.mkDerivation rec {
  pname = "prometheus-client-c";
  version = "0.1.3";

  src = pkgs.fetchurl {
    url = "https://github.com/digitalocean/prometheus-client-c/archive/refs/tags/v${version}.tar.gz";
    hash = "sha256-OoLjAqW9u9X2mc8hvulyF8A4a1B22HjKtyTV9nLvUJI=";
  };

  sourceRoot = "${pname}-${version}";

  nativeBuildInputs = with pkgs; [
    cmake
    ninja
  ];

  buildInputs = [ pkgs.libmicrohttpd ];

  postPatch = ''
    substituteInPlace prom/CMakeLists.txt promhttp/CMakeLists.txt \
      --replace '"-Werror" ' ""
    substituteInPlace prom/CMakeLists.txt \
      --replace 'install(TARGETS prom ARCHIVE)' 'install(TARGETS prom LIBRARY DESTINATION ''${CMAKE_INSTALL_LIBDIR} RUNTIME DESTINATION ''${CMAKE_INSTALL_BINDIR})'
    substituteInPlace promhttp/CMakeLists.txt \
      --replace 'install(TARGETS promhttp ARCHIVE)' 'install(TARGETS promhttp LIBRARY DESTINATION ''${CMAKE_INSTALL_LIBDIR} RUNTIME DESTINATION ''${CMAKE_INSTALL_BINDIR})'
    sed -i '/link_directories(''${CMAKE_CURRENT_SOURCE_DIR}\/\.\.\/prom\/build)/d' promhttp/CMakeLists.txt
    sed -i 's|find_library(prom prom HINTS ''${CMAKE_CURRENT_SOURCE_DIR}/../prom/build)|find_library(prom prom REQUIRED)|' promhttp/CMakeLists.txt
    substituteInPlace promhttp/CMakeLists.txt \
      --replace 'PUBLIC ''${public_dir} /usr/include ''${prom_include_dir}' 'PUBLIC ''${public_dir} ''${prom_include_dir}'
    # libmicrohttpd >= 1.0 uses enum MHD_Result for access handler (nixpkgs libmicrohttpd)
    sed -i 's/^int promhttp_handler/enum MHD_Result promhttp_handler/' promhttp/src/promhttp.c
    sed -i 's/int ret = MHD_queue_response/enum MHD_Result ret = MHD_queue_response/g' promhttp/src/promhttp.c
  '';

  dontConfigure = true;

  buildPhase = ''
    runHook preBuild
    cmake -S prom -B build-prom -G Ninja \
      -DCMAKE_INSTALL_PREFIX=$out \
      -DCMAKE_INSTALL_LIBDIR=lib \
      -DCMAKE_BUILD_TYPE=Release \
      -DBUILD_SHARED_LIBS=ON
    cmake --build build-prom -j$NIX_BUILD_CORES
    cmake --install build-prom
    # So promhttp links with -lprom before RPATH/patchelf (lib only in $out/lib)
    export LIBRARY_PATH=$out/lib
    cmake -S promhttp -B build-promhttp -G Ninja \
      -DCMAKE_INSTALL_PREFIX=$out \
      -DCMAKE_INSTALL_LIBDIR=lib \
      -DCMAKE_PREFIX_PATH=$out \
      -DCMAKE_LIBRARY_PATH=$out/lib \
      -DCMAKE_BUILD_TYPE=Release \
      -DBUILD_SHARED_LIBS=ON
    cmake --build build-promhttp -j$NIX_BUILD_CORES
    cmake --install build-promhttp
    runHook postBuild
  '';

  dontInstall = true;

  meta = with pkgs.lib; {
    description = "DigitalOcean Prometheus client C libraries (libprom + libpromhttp)";
    homepage = "https://github.com/digitalocean/prometheus-client-c";
    license = licenses.asl20;
    platforms = platforms.linux;
  };
}
