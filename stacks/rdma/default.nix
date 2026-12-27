# Copyright (c) 2025-2026 Minhu Wang. SPDX-License-Identifier: MIT
{ pkgs, libs, ntcp, xylem-rdma }:
let
  inherit (pkgs) lib;
  # The Rust toolchain is stacks/ntcp's; the C side (stdenv, glibc, rdma-core)
  # is stackbench's own.
  ntcpPkgs = ntcp.inputs.nixpkgs.legacyPackages.${pkgs.stdenv.hostPlatform.system};
  pinned = (lib.importTOML ./Cargo.toml).dependencies.xylem-rdma.rev;

  makeBuild =
    { build_type ? "RelWithDebInfo"
    , compiler ? "gcc"
    , profiling ? false
    , sanitizer ? ""
    }:
      assert lib.assertMsg (pinned == xylem-rdma.rev)
        "rdma: stacks/rdma/Cargo.toml pins xylem-rdma at ${pinned}, the flake input at ${xylem-rdma.rev}";
      assert lib.assertMsg (builtins.elem build_type [ "Debug" "Release" "RelWithDebInfo" ])
        "rdma: unsupported build_type";
      assert lib.assertMsg (builtins.elem compiler [ "gcc" "clang" ]) "rdma: compiler must be gcc or clang";
      assert lib.assertMsg (!profiling) "rdma: profiling is not supported";
      assert lib.assertMsg (sanitizer == "") "rdma: sanitizers are not supported";
      let
        stdenv = libs.selectStdenv { inherit build_type compiler profiling sanitizer; };
        # As stacks/ntcp: cc-rs (the engine's shim.c) and rustc's linker get this
        # stdenv's compiler, not nixpkgs' own from the Cargo hooks.
        rustEnv = {
          inherit ((pkgs.callPackage "${pkgs.path}/pkgs/build-support/rust/lib" {
            inherit stdenv;
            pkgsBuildHost = pkgs.pkgsBuildHost // { inherit stdenv; };
          })) envVars;
        };
        rustPlatform = (pkgs.makeRustPlatform {
          inherit (ntcpPkgs) rustc cargo;
          inherit stdenv;
        }).overrideScope (_: prev: {
          cargoBuildHook = prev.cargoBuildHook.override { rust = rustEnv; };
          cargoCheckHook = prev.cargoCheckHook.override { rust = rustEnv; };
        });

        # Cargo's profile, and its directory under target/<triple>.
        profile = if build_type == "Debug" then "debug" else "release";
        cargoProfile = if build_type == "Debug" then "dev" else "release";
        optLevel = if build_type == "Release" then "3" else "2";
        debugLevel = if build_type == "RelWithDebInfo" then "2" else "0";
        record =
          if build_type == "Debug" then libs.buildType.follows { inherit build_type; source = "cargo --profile dev"; }
          else {
            build_type = libs.buildType.name build_type;
            opt = "-C opt-level=${optLevel}";
            debug = debugLevel != "0";
            # Cargo writes no compile commands.
            checked = false;
            source = "cargo rustc --crate-type staticlib --profile release (codegen-units 1, fat LTO), CARGO_PROFILE_RELEASE_OPT_LEVEL=${optLevel}, CARGO_PROFILE_RELEASE_DEBUG=${debugLevel} (stacks/rdma)";
          };
        built = "target/${stdenv.hostPlatform.rust.rustcTargetSpec}/${profile}";

        crate = attrs: rustPlatform.buildRustPackage ({
          version = "0.0.1";
          cargoLock = {
            lockFile = ./Cargo.lock;
            outputHashes = { "xylem-rdma-0.1.0" = xylem-rdma.narHash; };
          };
          buildType = profile;
          CARGO_PROFILE_RELEASE_OPT_LEVEL = optLevel;
          CARGO_PROFILE_RELEASE_DEBUG = debugLevel;
          RUSTFLAGS = libs.native.rustflags;
          nativeBuildInputs = [ pkgs.pkg-config ntcpPkgs.rustfmt ];
          buildInputs = [ pkgs.rdma-core ];
          dontStrip = build_type != "Release";
        } // attrs);

        # The client of the tests in the VM (tests/vm/peer.rs).
        peer = crate {
          pname = "rdma-mux-peer";
          src = lib.cleanSource ./.;
          cargoBuildFlags = [ "--example" "peer" ];
          doCheck = false;
          installPhase = ''
            install -Dm755 ${built}/examples/peer $out/bin/peer
          '';
          passthru.stackbenchBuild = record // { source = "cargo build --example peer (stacks/rdma)"; };
        };
      in
      crate {
        pname = "rdma-mux";
        # Without the VM's part but the client, which Cargo.toml names.
        src = lib.fileset.toSource {
          root = ./.;
          fileset = lib.fileset.unions [ ./Cargo.toml ./Cargo.lock ./include ./src ./tests/no-init.c ./tests/vm/peer.rs ];
        };

        # The archive as a staticlib alone, which gets fat LTO (Cargo.toml).
        postBuild = ''
          cargo rustc --frozen --offline --lib --crate-type staticlib --profile ${cargoProfile} \
            --target ${stdenv.hostPlatform.rust.rustcTargetSpec} \
            -j "$NIX_BUILD_CORES" -- --print native-static-libs 2> native-static-libs.log
          sed -n 's/^note: native-static-libs: //p' native-static-libs.log | tail -n 1 > rust-libs
          for lib in rdmacm ibverbs; do
            grep -q -- "-l$lib" rust-libs || { cat native-static-libs.log >&2; echo "rustc names no -l$lib" >&2; exit 1; }
          done
        '' + lib.optionalString (cargoProfile == "release") ''
          # Fat LTO leaves one Rust object beside compiler_builtins'.
          $AR t ${built}/librdma_mux.a > members
          { grep '\.rcgu\.o$' members | grep -v '^compiler_builtins-' || true; } > rust-objects
          if [ "$(wc -l < rust-objects)" != 1 ] || ! grep -q '^rdma_mux-' rust-objects; then
            cat rust-objects >&2
            echo "librdma_mux.a does not hold one fat-LTO rdma_mux object" >&2
            exit 1
          fi
        '';

        preCheck = ''
          cargo fmt --check
        '';

        installPhase = ''
          runHook preInstall
          install -Dm644 ${built}/librdma_mux.a "$out/lib/librdma_mux.a"
          install -Dm644 include/rdma_mux.h "$out/include/rdma_mux.h"
          mkdir -p "$out/lib/pkgconfig"
          cat > "$out/lib/pkgconfig/rdma-mux.pc" <<PC
          prefix=$out
          libdir=\''${prefix}/lib
          includedir=\''${prefix}/include

          Name: rdma-mux
          Description: socket-mux's C ABI over xylem-rdma
          Version: 0.0.1
          Libs: -L\''${libdir} -lrdma_mux -L${lib.getLib pkgs.rdma-core}/lib $(cat rust-libs)
          Cflags: -I\''${includedir}
          PC
          runHook postInstall
        '';

        # A C program links the archive through rdma-mux.pc alone, and the
        # calls before rdma_mux_init fail cleanly.
        doInstallCheck = true;
        installCheckPhase = ''
          runHook preInstallCheck
          export PKG_CONFIG_PATH="$out/lib/pkgconfig:$PKG_CONFIG_PATH"
          # No buildInputs search paths.
          NIX_LDFLAGS= NIX_CFLAGS_COMPILE= \
            $CC -Wall -Wextra -Werror tests/no-init.c -o no-init $(pkg-config --cflags --libs rdma-mux)
          ./no-init
          runHook postInstallCheck
        '';

        passthru = { inherit peer vm; stackbenchBuild = record; };
        meta = {
          description = "socket-mux's C ABI over xylem-rdma, one caller-driven Context per worker thread";
          license = lib.licenses.mit;
          platforms = [ "x86_64-linux" ];
        };
      };

  # bin/rdma-vm DIR SCRIPT [ARGUMENT...]: a script in a VM with software RDMA
  # (tests/vm/run.sh), on the live tests' default guest kernel.
  vm =
    let
      kernel = pkgs.linuxPackages_6_12.kernel;
      files = lib.fileset.toSource {
        root = ./tests/vm;
        fileset = lib.fileset.unions [ ./tests/vm/run.sh ./tests/vm/init ./tests/vm/modules.py ];
      };
    in
    pkgs.writeShellScriptBin "rdma-vm" ''
      export VM_KERNEL=${kernel}/bzImage VM_MODULES=${kernel}/lib/modules/${kernel.modDirVersion}
      export VM_BUSYBOX=${pkgs.pkgsStatic.busybox}/bin/busybox VM_IPROUTE=${pkgs.iproute2}/bin
      export PATH=${lib.makeBinPath (with pkgs; [ coreutils cpio findutils gnugrep gzip python3 qemu_kvm ])}
      exec ${pkgs.runtimeShell} ${files}/run.sh "$@"
    '';
in
{
  makeRdma = makeBuild;
  default = makeBuild { };
}
