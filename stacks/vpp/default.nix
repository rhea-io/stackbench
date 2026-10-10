{ pkgs, libs }:
let
  makeVPP =
    { build_type ? "RelWithDebInfo"
    , compiler ? "gcc"
    , profiling ? false
    , sanitizer ? ""
    }:
      assert pkgs.lib.assertMsg (builtins.elem compiler [ "gcc" "clang" ])
        "VPP: compiler must be gcc or clang";
      assert pkgs.lib.assertMsg (builtins.elem sanitizer [ "" "address" ])
        "VPP: supported sanitizer is address";
      let
        stdenv = libs.selectStdenv { inherit build_type compiler profiling sanitizer; };
        dpdk = (libs.makeDPDK {
          inherit build_type compiler profiling sanitizer;
          dpdk_option = "-Denable_driver_sdk=true";
        }).overrideAttrs (old: {
          configurePhase = ''
            cp "$(command -v configure_dpdk.sh)" ./vpp-configure-dpdk.sh
            chmod u+w ./vpp-configure-dpdk.sh
            substituteInPlace ./vpp-configure-dpdk.sh \
              --replace-fail 'bus/pci bus/vdev' 'bus/pci bus/vmbus bus/vdev'
          '' + pkgs.lib.replaceStrings
            [ "bash configure_dpdk.sh" ] [ "bash ./vpp-configure-dpdk.sh" ]
            old.configurePhase;
          # The shared factory's meson compile otherwise ignores NIX_BUILD_CORES.
          buildPhase = ''
            meson compile -C build -j "$NIX_BUILD_CORES"
          '';
        });
        osRelease = pkgs.writeText "vpp-os-release" "ID=nixos\n";
      in
      stdenv.mkDerivation rec {
        pname = "vpp";
        version = "25.06";
        # FDio/vpp 1573e751c5478d3914d26cdde153390967932d6b
        # sha256-BuHKPQA4qHoADqBg2IztlzUMpbvYKK5uH7ktChSW5vk= (native patches integrated)
        src = pkgs.lib.cleanSource ./.;
        sourceRoot = "${src.name}/src";
        postPatch = ''
          patchShebangs scripts/
          substituteInPlace pkg/CMakeLists.txt \
            --replace-fail /etc/os-release ${osRelease}
        '';
        preConfigure = ''
          echo "${version}-nixos" > scripts/.version
          scripts/version
          # Keep native TCP/session in vnet; only the DPDK plugin is selected.
          excluded=()
          for plugin in plugins/*/CMakeLists.txt; do
            name="$(basename "$(dirname "$plugin")")"
            if [ "$name" != dpdk ]; then excluded+=("$name"); fi
          done
          cmakeFlagsArray+=("-DVPP_EXCLUDED_PLUGINS=$(IFS=,; echo "''${excluded[*]}")")
        '';
        postConfigure = ''
          patchShebangs ../tools/ ../vpp-api/
        '';
        nativeBuildInputs = with pkgs; [ cmake ninja pkg-config (python3.withPackages (ps: [ ps.ply ])) ];
        buildInputs = [ dpdk pkgs.openssl ];
        cmakeBuildType = build_type;
        cmakeFlags = [
          "-DVPP_PLATFORM=default"
          "-DVPP_LIBRARY_DIR=lib"
          "-DVPP_USE_SYSTEM_DPDK=ON"
          "-DVPP_ENABLE_SANITIZE_ADDR=${if sanitizer == "address" then "ON" else "OFF"}"
        ] ++ pkgs.lib.optional profiling
          "-DCMAKE_C_FLAGS=-fno-omit-frame-pointer -fno-optimize-sibling-calls";
        env.NIX_CFLAGS_COMPILE = "-Wno-error -Wno-array-bounds -Wno-maybe-uninitialized";
        NIX_ENFORCE_NO_NATIVE = 0;
        hardeningDisable = [ "all" ];
        dontStrip = profiling || pkgs.lib.toLower build_type == "debug";
        enableParallelBuilding = true;
        doCheck = false;
        passthru = { inherit dpdk; };
        meta = {
          description = "Native VPP TCP/session engine and VCL with shared DPDK";
          homepage = "https://s3-docs.fd.io/vpp/25.06/";
          license = pkgs.lib.licenses.asl20;
          platforms = [ "x86_64-linux" ];
          mainProgram = "vpp";
        };
      };
in
{
  inherit makeVPP;
  default = makeVPP { };
}
