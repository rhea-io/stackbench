{ pkgs, libs }:
let
  usefulCpu = pkgs.lib.fileset.toSource { root = ../../deps/useful-cpu; fileset = ../../deps/useful-cpu/useful_cpu.h; };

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
        clangReleaseSymbols = libs.native.debugInfo && compiler == "clang" && build_type == "Release";
        measured = import ../../deps/libs { inherit pkgs compiler; machine = libs.native.march; };
        measuredCC = (measured.selectStdenv { inherit build_type profiling sanitizer; }).cc;
        dpdk = (libs.makeDPDK {
          version = "26.03";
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
      stdenv.mkDerivation (finalAttrs: {
        pname = "vpp";
        version = "26.10";
        src = libs.sourceOf ./.;
        sourceRoot = "${finalAttrs.src.name}/src";
        postPatch = ''
          patchShebangs scripts/
          substituteInPlace pkg/CMakeLists.txt \
            --replace-fail /etc/os-release ${osRelease}
          # The build rule has hardening off (deps/libs/native's wrapper hook fails a compile
          # with it): no -fstack-protector or _FORTIFY_SOURCE=2 of VPP's own.
          substituteInPlace CMakeLists.txt \
            --replace-fail '-fstack-protector -fno-common' '-fno-common' \
            --replace-fail 'add_compile_definitions(_FORTIFY_SOURCE=2)' ""
        '';
        preConfigure = ''
          echo "${finalAttrs.version}-nixos" > scripts/.version
          scripts/version
        '' + pkgs.lib.optionalString clangReleaseSymbols ''
          # ThinLTO hashes the debug paths into promoted function names. Preserve VPP's map
          # and the measured wrapper's resource header paths only for its bitcode inputs.
          # longjmp.S needs absolute paths from the start (inline DWARF strings).
          substituteInPlace CMakeLists.txt --replace-fail 'add_compile_options(-fdebug-prefix-map=' \
            'set(VPP_SOURCE_MAP -fdebug-prefix-map='
          cat >> vppinfra/CMakeLists.txt <<'CMAKE'
          target_compile_options(vppinfra_objs PRIVATE
            "$<$<COMPILE_LANGUAGE:C>:''${VPP_SOURCE_MAP};-fdebug-prefix-map=${stdenv.cc}=${measuredCC}>")
          target_link_options(vppinfra PRIVATE -Wl,-plugin-opt=-dwarf-version=4)
          CMAKE
        '';
        postConfigure = ''
          patchShebangs ../tools/ ../vpp-api/
        '' + pkgs.lib.optionalString (libs.native.debugInfo && !clangReleaseSymbols) ''
          # VPP maps even DW_AT_comp_dir to ../build. Keep the sandbox paths for
          # both the checked-in sources and the API files below the build directory.
          substituteInPlace build.ninja --replace-fail "-fdebug-prefix-map=$NIX_BUILD_TOP/source/src=../" ""
        '';
        # Names that only link-time optimization leaves: .lto_priv from GCC, .llvm. from Clang.
        postBuild = pkgs.lib.optionalString (build_type == "Release") ''
          if ! nm lib/libvppinfra.so | grep -E '\.(lto_priv|llvm)\.' > /dev/null; then
            echo "VPP is built without link-time optimization, which a release build has (stackbenchBuild)" >&2
            exit 1
          fi
        '';
        nativeBuildInputs = with pkgs; [ cmake ninja pkg-config (python3.withPackages (ps: [ ps.ply ])) ];
        buildInputs = [ dpdk pkgs.openssl ];
        cmakeBuildType = build_type;
        cmakeFlags = [
          "-DVPP_PLATFORM=default"
          "-DVPP_LIBRARY_DIR=lib"
          "-DVPP_USE_SYSTEM_DPDK=ON"
          # Installed with pip, which a Nix build doesn't have; nothing here uses it.
          "-DVPP_BUILD_PYTHON_API=OFF"
          "-DVPP_ENABLE_SANITIZE_ADDR=${if sanitizer == "address" then "ON" else "OFF"}"
        ]
        # VPP leaves LTO out without a word if CMake's check fails, as with Clang: it wants llvm-ar, which the
        # compiler wrapper lacks.
        # Its link names no level, and Clang then optimizes with -O2; GCC takes -O3 from the compiled files.
        ++ pkgs.lib.optionals (build_type == "Release") [ "-DVPP_USE_LTO=ON" "-DCMAKE_SHARED_LINKER_FLAGS=-O3" ]
        ++ pkgs.lib.optional profiling
          "-DCMAKE_C_FLAGS=-fno-omit-frame-pointer -fno-optimize-sibling-calls";
        # The workers' useful time, printed to stderr at the end (vlib/main.c).
        # Keep VPP's measured -g after the Clang wrapper's -gline-tables-only, which changes code.
        env.NIX_CFLAGS_COMPILE = "-DSTACKBENCH_USEFUL_CPU -I${usefulCpu}" + pkgs.lib.optionalString clangReleaseSymbols " -g";
        # Debug info of the debug-info types stays in the libraries.
        dontStrip = profiling || libs.buildType.debug build_type;
        enableParallelBuilding = true;
        doCheck = false;
        passthru = {
          inherit dpdk;
          # VPP's src/CMakeLists.txt: a type matching "release" compiles -O3 (with LTO);
          # RelWithDebInfo keeps CMake's -O2 -g.
          stackbenchBuild = libs.buildType.follows {
            inherit build_type profiling;
            source = "CMAKE_BUILD_TYPE=${build_type} (VPP's src/CMakeLists.txt: -O3 and LTO for Release, CMake's -O2 -g for RelWithDebInfo)";
          };
        };
        meta = {
          description = "Native VPP TCP/session engine and VCL with shared DPDK";
          homepage = "https://s3-docs.fd.io/vpp/26.10/";
          license = pkgs.lib.licenses.asl20;
          platforms = [ "x86_64-linux" ];
          mainProgram = "vpp";
        };
      } // pkgs.lib.optionalAttrs libs.native.debugInfo {
        # Only the original debug build installs the inputs. Layout kits stop after buildPhase.
        outputs = [ "out" "apiSources" ];
        postInstall = ''
          mkdir -p "$apiSources"
          find CMakeFiles -type f \( -name '*.api.h' -o -name '*.api_*.h' -o -name '*.api.vapi.h' \
            -o -name '*.api.c' -o -name '*.api_test*.c' \) -exec cp --parents -t "$apiSources" {} +
          test -s "$apiSources/CMakeFiles/vlibmemory/memclnt.api.h"
          test -s "$apiSources/CMakeFiles/vlibmemory/vlib.api.c"
        '' + pkgs.lib.optionalString clangReleaseSymbols ''
          # Restore the sandbox paths after ThinLTO. debugedit 5.0 needs DWARF 4 for Clang C
          # and can report unsupported forms with a successful exit status.
          if ! ${pkgs.debugedit}/bin/debugedit -b .. -d "$NIX_BUILD_TOP/source/src" \
            "$out/lib/libvppinfra.so" >debugedit.log 2>&1 || [ -s debugedit.log ]; then
            echo "VPP: debugedit failed on $out/lib/libvppinfra.so" >&2
            cat debugedit.log >&2
            exit 1
          fi
        '';
      });
in
{
  inherit makeVPP;
  default = makeVPP { };
}
