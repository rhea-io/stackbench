{ pkgs, libs }:

let
  makeTAS =
    { profiling ? false
    , tracepoint ? false
    , sanitizer ? ""
    , build_type ? "RelWithDebInfo"
    , compiler ? "gcc"
    , local_dev ? false
    }:
    let
      profilingArgs = if profiling then "-DPROFILING=ON" else "";
      tracepointArgs = if tracepoint then "-DTRACEPOINT=ON" else "";
      sanitizerArgs = if sanitizer != "" then "-DSANITIZER=${sanitizer}" else "";

      selectedStdenv = libs.selectStdenv {
        inherit compiler profiling build_type sanitizer;
      };

      dpdk_option = "-Ddisable_libs=flow_classify";
      custom_dpdk = libs.makeDPDK {
        inherit profiling build_type compiler sanitizer dpdk_option;
      };
    in
    selectedStdenv.mkDerivation rec {
      pname = "tas";
      version = "0.0.1";

      src = pkgs.lib.cleanSource ./.;
      dontStrip = if pkgs.lib.strings.toLower build_type == "debug" || profiling then true else false;
      NIX_ENFORCE_NO_NATIVE = 0;

      buildInputs = with pkgs; [
        rdma-core
        libhugetlbfs
        custom_dpdk
      ];

      propagatedBuildInputs = with pkgs; [
        lttng-ust
        custom_dpdk
      ];

      nativeBuildInputs = with pkgs; [
        bash
        cmake
        ninja
        pkg-config
        rsync
        (python3.withPackages (ps: with ps; [ pyelftools meson ]))
      ];

      configurePhase = ''
        cmake -S . -B build -G Ninja -DCMAKE_BUILD_TYPE=${build_type} ${profilingArgs} ${tracepointArgs} ${sanitizerArgs} -DCMAKE_INSTALL_PREFIX=$out
      '';

      buildPhase = ''
        cmake --build build -j
      '';

      installPhase = ''
        cmake --install build
      '' + pkgs.lib.optionalString local_dev ''
        mkdir -p $out/share/tas
        cp -r build $out/share/tas/build
      '';
    };
in
{
  inherit makeTAS;
  default = makeTAS { };
}
