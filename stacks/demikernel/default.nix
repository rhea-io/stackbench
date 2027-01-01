{ pkgs, libs }:
let
  makeDemikernel =
    { build_type ? "RelWithDebInfo"
    , compiler ? "gcc"
    , profiling ? false
    , sanitizer ? ""
    , fixed ? false
      # Stamp every receive burst (frameworks/record); the program that links the library supplies sb_marks.c.
    , poll_record ? false
    }:
      assert pkgs.lib.assertMsg (builtins.elem build_type [ "Debug" "Release" "RelWithDebInfo" ])
        "Demikernel: unsupported build_type";
      assert pkgs.lib.assertMsg (builtins.elem compiler [ "gcc" "clang" ]) "Demikernel: unsupported compiler";
      assert pkgs.lib.assertMsg (!profiling) "Demikernel: profiling is not supported";
      assert pkgs.lib.assertMsg (sanitizer == "") "Demikernel: sanitizers are not supported";
      let
        stdenv = libs.selectStdenv { inherit build_type compiler profiling sanitizer; };
        dpdk = libs.makeDPDK {
          version = "26.03";
          inherit build_type compiler profiling sanitizer;
        };
        toolchain = import ./toolchain.nix { inherit pkgs; };
        profile = if build_type == "Debug" then "debug" else "release";
        features = "catnip-libos,mlx5,direct-mapping" + pkgs.lib.optionalString fixed ",fixed";
      in
      stdenv.mkDerivation {
        pname = "demikernel";
        version = "1.5.13";
        outputs = [ "out" "dpdkBindings" ];
        src = libs.sourceOf ./.;
        cargoDeps = pkgs.rustPlatform.importCargoLock { lockFile = ./Cargo.lock; };
        nativeBuildInputs = [
          toolchain
          pkgs.pkg-config
          pkgs.rustPlatform.cargoSetupHook
          pkgs.rustPlatform.bindgenHook
        ];
        buildInputs = [ dpdk ];
        dontConfigure = true;
        # cc-rs and the pinned nightly's linker select their drivers independently.
        env = pkgs.lib.optionalAttrs (compiler == "clang") {
          CC_x86_64_unknown_linux_gnu = "${stdenv.cc}/bin/clang";
          CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_LINKER = "${stdenv.cc}/bin/clang";
        } // pkgs.lib.optionalAttrs poll_record {
          # cc-rs reads it. The header alone: an edit to its neighbours doesn't rebuild Demikernel.
          CPPFLAGS = "-DSB_RECORD -I${pkgs.lib.fileset.toSource {
            root = ../../frameworks/record;
            fileset = ../../frameworks/record/sb_marks.h;
          }}";
        };
        # Disable rustc's default lld so both compilers link with GNU ld through the compiler wrappers.
        RUSTFLAGS = libs.native.rustflags + " -C force-unwind-tables=yes -Z linker-features=-lld";
        CARGO_PROFILE_RELEASE_DEBUG = if build_type == "RelWithDebInfo" then "2" else "0";
        # Cargo.lock takes the bindings from crates.io. The stamps are in the vendored dpdk_bindings/, the same version,
        # which Cargo's path override compiles instead, with the lock as it is.
        buildPhase = ''
          runHook preBuild
          export CARGO_HOME="$TMPDIR/cargo-home"
          cargo build --frozen --offline --no-default-features --features ${features} --lib \
            -j "$NIX_BUILD_CORES" ${pkgs.lib.optionalString (profile == "release") "--release"}${pkgs.lib.optionalString poll_record " --config 'paths=[\"dpdk_bindings\"]'"}
          runHook postBuild
        '';
        installPhase = ''
          runHook preInstall
          mkdir -p "$out/lib/pkgconfig" "$out/include" "$out/share/licenses/demikernel"
          cp target/${profile}/libdemikernel.so "$out/lib/"
          cp -r include/demi "$out/include/"
          cp LICENSE.txt NOTICE.md "$out/share/licenses/demikernel/"
          cat > "$out/lib/pkgconfig/demikernel.pc" <<PC
          prefix=$out
          libdir=\''${prefix}/lib
          includedir=\''${prefix}/include
          Name: demikernel
          Description: Native Demikernel Catnip LibOS
          Version: $version
          Libs: -L\''${libdir} -ldemikernel
          Cflags: -I\''${includedir}
          PC
          runHook postInstall
        '';
        dontStrip = build_type != "Release";
        # Install generated DPDK bindings alongside the library for source mapping.
        postInstall = ''
          (
            shopt -s nullglob
            set -- target/${profile}/build/demikernel-dpdk-bindings-*/out/bindings.rs
            [[ $# == 1 && -f $1 && $(realpath -e "$1") == "$NIX_BUILD_TOP/source/$1" ]] || {
              echo "Demikernel: expected one generated DPDK bindings.rs under source/target/${profile}/build" >&2
              exit 1
            }
            install -Dm644 "$1" "$dpdkBindings/source/$1"
          )
        '';
        # cargo names no directory for DPDK's libraries, and a program's own RUNPATH doesn't serve those of its libraries.
        postFixup = ''
          patchelf --set-rpath "${pkgs.lib.makeLibraryPath [ dpdk pkgs.stdenv.cc.cc.lib ]}" "$out/lib/libdemikernel.so"
        '';
        passthru = {
          inherit dpdk;
          stackbenchBuild = libs.buildType.fixed {
            opt = if build_type == "Debug" then "-C opt-level=0" else "-C opt-level=3";
            debug = build_type != "Release";
            source = "cargo profile ${profile}${if build_type == "Debug" then "" else ", Cargo.toml opt-level 3, CARGO_PROFILE_RELEASE_DEBUG=${if build_type == "RelWithDebInfo" then "2" else "0"}"} (stacks/demikernel)";
          };
        };
        meta = {
          description = "Demikernel Catnip LibOS";
          homepage = "https://github.com/microsoft/demikernel";
          license = pkgs.lib.licenses.mit;
          platforms = [ "x86_64-linux" ];
        };
      };
in
{
  inherit makeDemikernel;
  default = makeDemikernel { };
}
