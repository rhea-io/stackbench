{ pkgs, libs }:
let
  makeDemikernel =
    { build_type ? "RelWithDebInfo"
    , compiler ? "gcc"
    , profiling ? false
    , sanitizer ? ""
    }:
      assert pkgs.lib.assertMsg (builtins.elem build_type [ "Debug" "Release" "RelWithDebInfo" ])
        "Demikernel: unsupported build_type";
      assert pkgs.lib.assertMsg (compiler == "gcc") "Demikernel: only gcc is supported";
      assert pkgs.lib.assertMsg (!profiling) "Demikernel: profiling is not supported";
      assert pkgs.lib.assertMsg (sanitizer == "") "Demikernel: sanitizers are not supported";
      let
        stdenv = libs.selectStdenv { inherit build_type compiler profiling sanitizer; };
        dpdk = libs.makeDPDK { inherit build_type compiler profiling sanitizer; };
        toolchain = import ./toolchain.nix { inherit pkgs; };
        profile = if build_type == "Debug" then "debug" else "release";
        # bindgen 0.60.1 panics on Clang 14+ _Complex _Float16 intrinsics.
        bindgenHook = pkgs.rustPlatform.bindgenHook.overrideAttrs (_: {
          clang = pkgs.llvmPackages_13.clang;
          libclang = pkgs.lib.getLib pkgs.llvmPackages_13.libclang;
        });
      in
      stdenv.mkDerivation {
        pname = "demikernel";
        version = "1.5";
        # Upstream v1.5 prerelease, eff97bafddf6aaab2a58ec98894c70fd91e8c441.
        # Its Cargo package version remains 1.0.50.
        src = pkgs.lib.cleanSource ./.;
        cargoDeps = pkgs.rustPlatform.importCargoLock {
          lockFile = ./Cargo.lock;
          outputHashes = {
            "dpdk-rs-1.1.6" = "sha256-6NeUaxtFKCvA34idVoEC0eH4WWJOTsafdQFmZtkkKVA=";
            "liburing-1.4.0" = "sha256-ot6YFjbakCWE2+UkmXzNsXnWiLpSyJkljtLuCFFZszk=";
          };
        };
        nativeBuildInputs = [
          toolchain
          pkgs.pkg-config
          pkgs.jq
          pkgs.rustPlatform.cargoSetupHook
          bindgenHook
        ];
        buildInputs = [ dpdk ];
        # The original repository is unavailable; this fork retains the exact
        # pinned commit and tree 939aab1328ea12c1cd0b6b894249b92328b02961.
        postPatch = ''
          substituteInPlace Cargo.toml \
            --replace-fail 'https://github.com/demikernel/dpdk-rs' 'https://github.com/ican2002/dpdk-rs'
        '';
        dontConfigure = true;
        CARGO_PROFILE_RELEASE_DEBUG = if build_type == "RelWithDebInfo" then "2" else "0";
        buildPhase = ''
          runHook preBuild
          export CARGO_HOME="$TMPDIR/cargo-home"
          rustc --version
          cargo --version
          pkg-config --modversion libdpdk
          pkg-config --variable=prefix libdpdk
          # Upstream mlx4 fallback is a no-op driver hook, without extra PMD links.
          cargo build --frozen --offline --no-default-features --features catnip-libos,mlx4 --lib \
            -j "$NIX_BUILD_CORES" ${pkgs.lib.optionalString (profile == "release") "--release"}
          # Compare native C headers, this build's bindings, and the real MetaData declaration.
          bindings=(target/${profile}/build/dpdk-rs-*/out/bindings.rs)
          test "''${#bindings[@]}" = 1
          bash "$src/tests/check-dpdk-layout.sh" "$src" "''${bindings[0]}"
          # Inspect the actual compiled crate's features, not Cargo defaults.
          jq -e '.features | fromjson == ["catnip-libos", "dpdk-rs", "libdpdk", "mlx4"]' \
            target/${profile}/.fingerprint/demikernel-*/lib-demikernel.json
          cargo test --frozen --offline --no-default-features --features catnip-libos,mlx4 --lib \
            -j "$NIX_BUILD_CORES" ${pkgs.lib.optionalString (profile == "release") "--release"} native_adapter_api
          cargo test --frozen --offline --no-default-features --features catnip-libos,mlx4 --lib \
            -j "$NIX_BUILD_CORES" ${pkgs.lib.optionalString (profile == "release") "--release"} runtime::memory::demibuffer::tests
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
          Version: 1.5
          Libs: -L\''${libdir} -ldemikernel
          Cflags: -I\''${includedir}
          PC
          runHook postInstall
        '';
        doInstallCheck = true;
        installCheckPhase = ''
          runHook preInstallCheck
          export PKG_CONFIG_PATH="$out/lib/pkgconfig:$PKG_CONFIG_PATH"
          $CC -Wall -Wextra -Werror "$src/tests/no-init.c" -o no-init \
            $(pkg-config --cflags --libs demikernel)
          ./no-init
          runHook postInstallCheck
        '';
        NIX_ENFORCE_NO_NATIVE = 0;
        dontStrip = build_type != "Release";
        passthru = { inherit dpdk; };
        meta = {
          description = "Native Demikernel v1.5 prerelease Catnip library; no runtime integration";
          homepage = "https://github.com/demikernel/demikernel";
          license = pkgs.lib.licenses.mit;
          platforms = [ "x86_64-linux" ];
        };
      };
in
{
  inherit makeDemikernel;
  default = makeDemikernel { };
}
