{ pkgs, libs }:
let
  makeDemikernel =
    { build_type ? "RelWithDebInfo"
    , compiler ? "gcc"
    , profiling ? false
    , sanitizer ? ""
    , latency_trace ? false
    }:
      assert pkgs.lib.assertMsg (builtins.elem build_type [ "Debug" "Release" "RelWithDebInfo" ])
        "Demikernel: unsupported build_type";
      assert pkgs.lib.assertMsg (compiler == "gcc") "Demikernel: only gcc is supported";
      assert pkgs.lib.assertMsg (!profiling) "Demikernel: profiling is not supported";
      assert pkgs.lib.assertMsg (sanitizer == "") "Demikernel: sanitizers are not supported";
      let
        stdenv = libs.selectStdenv { inherit build_type compiler profiling sanitizer; };
        dpdk = libs.makeDPDK { inherit build_type compiler profiling sanitizer latency_trace; };
        toolchain = import ./toolchain.nix { inherit pkgs; };
        profile = if build_type == "Debug" then "debug" else "release";
        # bindgen 0.60.1 panics on Clang 14+ _Complex _Float16 intrinsics.
        bindgenHook = pkgs.rustPlatform.bindgenHook.overrideAttrs (_: {
          clang = pkgs.llvmPackages_13.clang;
          libclang = pkgs.lib.getLib pkgs.llvmPackages_13.libclang;
        });
        cargoFlags = "--frozen --offline --no-default-features --features catnip-libos,mlx4 --lib";
        # The source, vendored crates and toolchain shared by the library and its test derivations.
        source = {
          version = "1.5";
          # Upstream v1.5 prerelease, as upstream.json records.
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
          NIX_ENFORCE_NO_NATIVE = 0;
          # Without --target, build scripts and proc macros compile for the CPU as well.
          RUSTFLAGS = libs.native.rustflags;
        };
        # SIMULATED native TCP write half-close, reset and close tests: two real Catnip inet
        # stacks over the in-memory TestRuntime, without DPDK, a NIC or EAL. Debug profile, so
        # debug assertions are checked. Not evidence for a real backend.
        halfCloseTests = stdenv.mkDerivation (source // {
          pname = "demikernel-half-close-tests";
          buildPhase = ''
            runHook preBuild
            export CARGO_HOME="$TMPDIR/cargo-home"
            echo "SIMULATED: Demikernel native TCP half-close tests on the in-memory TestRuntime (no DPDK, no NIC); not real-backend evidence"
            cargo test ${cargoFlags} -j "$NIX_BUILD_CORES" native_half_close_simulated 2>&1 | tee half-close.log
            test "''${PIPESTATUS[0]}" = 0
            passed=$(grep -c '^test .*native_half_close_simulated_.* \.\.\. ok$' half-close.log)
            echo "SIMULATED: $passed native_half_close_simulated tests passed"
            test "$passed" -ge 34
            # The library's other unit tests run in the same debug profile.
            cargo test ${cargoFlags} -j "$NIX_BUILD_CORES" 2>&1 | tee lib-tests.log
            test "''${PIPESTATUS[0]}" = 0
            runHook postBuild
          '';
          installPhase = ''
            runHook preInstall
            mkdir -p "$out"
            cp half-close.log lib-tests.log "$out/"
            runHook postInstall
          '';
          meta.description = "SIMULATED Demikernel native TCP half-close tests (in-memory TestRuntime, no DPDK or NIC)";
        });
      in
      stdenv.mkDerivation (source // {
        pname = "demikernel";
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
          # SIMULATED (in-memory TestRuntime, no NIC); the debug-profile run is passthru.tests.half-close.
          cargo test --frozen --offline --no-default-features --features catnip-libos,mlx4 --lib \
            -j "$NIX_BUILD_CORES" ${pkgs.lib.optionalString (profile == "release") "--release"} native_half_close_simulated
          # Window updates after reads, in memory like the tests above.
          cargo test --frozen --offline --no-default-features --features catnip-libos,mlx4 --lib \
            -j "$NIX_BUILD_CORES" ${pkgs.lib.optionalString (profile == "release") "--release"} tcp::tests::window
          # Packets that a full TX ring refuses, and the sizes of catnip.yaml.
          cargo test --frozen --offline --no-default-features --features catnip-libos,mlx4 --lib \
            -j "$NIX_BUILD_CORES" ${pkgs.lib.optionalString (profile == "release") "--release"} catnip::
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
        dontStrip = build_type != "Release";
        passthru = {
          inherit dpdk;
          tests.half-close = halfCloseTests;
          # Cargo.toml's release profile fixes opt-level 3; the debug-info level follows the type.
          stackbenchBuild = libs.buildType.fixed {
            opt = if build_type == "Debug" then "-C opt-level=0" else "-C opt-level=3";
            debug = build_type != "Release";
            source = "cargo profile ${profile}${if build_type == "Debug" then "" else ", Cargo.toml opt-level 3, CARGO_PROFILE_RELEASE_DEBUG=${if build_type == "RelWithDebInfo" then "2" else "0"}"} (stacks/demikernel)";
          };
        };
        meta = {
          description = "Native Demikernel v1.5 prerelease Catnip library; no runtime integration";
          homepage = "https://github.com/demikernel/demikernel";
          license = pkgs.lib.licenses.mit;
          platforms = [ "x86_64-linux" ];
        };
      });
in
{
  inherit makeDemikernel;
  default = makeDemikernel { };
}
