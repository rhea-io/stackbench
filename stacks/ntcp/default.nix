{ pkgs, libs, ntcp }:
let
  # ntcp's source, Rust toolchain and DPDK recipe all come from the flake
  # input "ntcp"; the C side (stdenv, glibc, rdma-core) is stackbench's own.
  ntcpPkgs = ntcp.inputs.nixpkgs.legacyPackages.${pkgs.stdenv.hostPlatform.system};

  # The shim and ntcp's dpdk_echo example of one set of build options, on one
  # Rust platform, one DPDK and one set of libraries.
  makeBuild =
    { build_type ? "RelWithDebInfo"
    , compiler ? "gcc"
    , profiling ? false
    , sanitizer ? ""
    , latency_trace ? false
      # The loopback link ("io": "loopback-pair") of the tests. Without it the
      # archive compiles no Network on that link's backends beside DPDK's.
    , rx_poll_window ? false
    , loopback ? true
      # The latency recorder (src/record.rs), which nothing else is built with.
    , latency_record ? false
    }:
      assert pkgs.lib.assertMsg (builtins.elem build_type [ "Debug" "Release" "RelWithDebInfo" ])
        "ntcp: unsupported build_type";
      assert pkgs.lib.assertMsg (builtins.elem compiler [ "gcc" "clang" ]) "ntcp: compiler must be gcc or clang";
      assert pkgs.lib.assertMsg (!profiling) "ntcp: profiling is not supported";
      assert pkgs.lib.assertMsg (sanitizer == "") "ntcp: sanitizers are not supported";
      let
        stdenv = libs.selectStdenv { inherit build_type compiler profiling sanitizer; };
        # nixpkgs' Cargo build and check hooks hand cc-rs (shim.c) and rustc's linker
        # the C compilers of pkgs.rust's stdenv and pkgsBuildHost's, nixpkgs' own (cc-rs
        # takes HOST_CC when the target is the host): this stdenv's instead, whose
        # wrapper has the build rule's -march and no-hardening hook (deps/libs/native).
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

        # DPDK 26.03 from the ntcp input's nixpkgs recipe with ntcp's dpdk-mlx5
        # settings, built by stackbench's stdenv against stackbench's glibc and
        # rdma-core: the mlx5 PMD is tied to the rdma-core it was compiled
        # against, and one process (Manticore's searchd) holds one of each.
        dpdk =
          (pkgs.callPackage "${ntcp.inputs.nixpkgs}/pkgs/by-name/dp/dpdk/package.nix" {
            inherit stdenv;
            # Stackbench's nixpkgs has no intel-ipsec-mb; deps/libs builds it.
            inherit (libs) intel-ipsec-mb;
            shared = false;
            # The recipe's default is nehalem, which libdpdk.pc's Cflags hand to
            # every C consumer (ntcp-io-dpdk's shim.c); the harness's CPU instead.
            machine = libs.native.march;
          }).overrideAttrs (old: {
            # nixpkgs' meson hook builds buildtype plain (no -O but the
            # wrapper's fortify -O2) unless told: the switch's type instead.
            mesonBuildType = dpdkBuildType;
            dontStrip = dpdkRecord.debug;
            postBuild = (old.postBuild or "") + ''
              ${libs.buildType.check { record = dpdkRecord; }}
            '';
            passthru = (old.passthru or { }) // {
              stackbenchBuild = dpdkRecord;
              # What the DPDK gate (tests/provenance/dpdk-gate.nix) checks beside the patches.
              stackbenchDpdk = { inherit (old) version; machine = libs.native.march; buildtype = dpdkBuildType; };
            };
            patches = (old.patches or [ ]) ++ [
              # As deps/libs/dpdk: mlx5 stats reads fail instead of returning a cached imissed, and a
              # port without its DevX q-counter starts with out_of_buffer (imissed) unmeasured
              # (rte_pmd_mlx5_out_of_buffer_measured, which ntcp-io-dpdk's shim asks).
              ../../deps/libs/dpdk/patches/mlx5-stats-fail-loud.patch
            ]
              ++ pkgs.lib.optional latency_trace ../../deps/libs/dpdk/patches/stackbench-latency-trace.patch;
            # As ntcp's flake: net/sfc's 128-bit atomics need libatomic, which
            # libdpdk.pc must name for links without the C driver's implicit
            # libraries (rustc's -nodefaultlibs).
            postPatch = old.postPatch + ''
              substituteInPlace drivers/net/sfc/meson.build \
                --replace-fail \
                  "if not cc.links(atomic_check_code)" \
                  "if not cc.links(atomic_check_code, args: cc.get_supported_link_arguments('-fno-link-libatomic'))" \
                --replace-fail \
                  "    ext_deps += libatomic_dep" \
                  "    ext_deps += libatomic_dep
                  pkgconfig_extra_libs += '-latomic'"
            '' + pkgs.lib.optionalString latency_trace ''
              install -m 644 ${../../deps/libs/dpdk/trace/stackbench_trace.h} lib/ethdev/stackbench_trace.h
              install -m 644 ${../../deps/libs/dpdk/trace/stackbench_trace.c} lib/ethdev/stackbench_trace.c
            '';
          });

        # Libraries libdpdk.pc names only for static linking (Requires.private
        # and Libs.private, with their own private requirements), so that
        # pkg-config --static libdpdk resolves.
        dpdkStaticDeps = [
          pkgs.elfutils
          libs.intel-ipsec-mb
          pkgs.jansson
          pkgs.libbpf
          pkgs.libmd # libbsd.pc
          pkgs.libnl # libpcap.pc
          pkgs.libpcap
          pkgs.numactl
          pkgs.openssl
          pkgs.zlib
          pkgs.zstd # libelf.pc
        ];

        buildInputs = [ dpdk pkgs.rdma-core ] ++ dpdkStaticDeps;

        # libdpdk.pc names some of them (-lIPSec_MB) without a search path.
        staticDepDirs = pkgs.lib.concatMapStringsSep " " (p: "-L${pkgs.lib.getLib p}/lib")
          ([ pkgs.rdma-core ] ++ dpdkStaticDeps);

        dpdkMesonType = if build_type == "Release" then "release" else "debugoptimized";
        dpdkBuildType = if build_type == "Debug" then "debug" else dpdkMesonType;
        dpdkRecord = libs.buildType.follows {
          checked = true;
          inherit build_type;
          source = "meson --buildtype=${dpdkMesonType} (ntcp's nixpkgs DPDK recipe, stacks/ntcp)";
        };

        # The archive's Cargo features; the tests run on the loopback link
        # whatever the archive's.
        cargoFeatures = pkgs.lib.optional (!loopback) "dpdk" ++ pkgs.lib.optional rx_poll_window "rx-poll-window"
          ++ pkgs.lib.optional latency_record "latency-record";
        features = pkgs.lib.optionalString (!loopback) " --no-default-features"
          + pkgs.lib.optionalString (cargoFeatures != [ ]) " --features ${builtins.concatStringsSep "," cargoFeatures}";

        # Cargo's profile, and its directory under target/<triple>.
        profile = if build_type == "Debug" then "debug" else "release";
        cargoProfile = if build_type == "Debug" then "dev" else "release";
        # The release profile's optimisation and debug-info levels of the build type
        # (the status file's "build" reports what Cargo built).
        optLevel = if build_type == "Release" then "3" else "2";
        debugLevel = if build_type == "RelWithDebInfo" then "2" else "0";
        shimRecord =
          if build_type == "Debug" then libs.buildType.follows { inherit build_type; source = "cargo --profile dev${features}"; }
          else {
            build_type = libs.buildType.name build_type;
            opt = "-C opt-level=${optLevel}";
            debug = debugLevel != "0";
            # Cargo writes no compile commands; the status file's "build" reports what it built.
            checked = false;
            source = "cargo rustc --crate-type staticlib --profile release (codegen-units 1, fat LTO), CARGO_PROFILE_RELEASE_OPT_LEVEL=${optLevel}, CARGO_PROFILE_RELEASE_DEBUG=${debugLevel}${features} (stacks/ntcp)";
          };

        shim = rustPlatform.buildRustPackage ({
          pname = "ntcp-mux";
          version = "0.0.1";

          src = pkgs.lib.cleanSource ./.;

          cargoLock = {
            lockFile = ./Cargo.lock;
            # One hash covers every crate of the ntcp repository at its rev: the
            # flake input's, which pins the same rev.
            outputHashes = {
              "ntcp-native-0.0.1" = ntcp.narHash;
            };
          };

          buildType = profile;
          buildNoDefaultFeatures = !loopback;
          buildFeatures = cargoFeatures;
          checkNoDefaultFeatures = false;
          checkFeatures = pkgs.lib.optional latency_record "latency-record";
          CARGO_PROFILE_RELEASE_OPT_LEVEL = optLevel;
          CARGO_PROFILE_RELEASE_DEBUG = debugLevel;
          RUSTFLAGS = libs.native.rustflags;

          nativeBuildInputs = [
            pkgs.pkg-config
            ntcpPkgs.rustfmt
          ];
          inherit buildInputs;

          # The archive as a staticlib alone (Cargo passes no -C lto for a unit that
          # is also an rlib), and the library's flags for C and C++ consumers.
          postBuild = ''
            cargo rustc --frozen --offline --lib --crate-type staticlib --profile ${cargoProfile}${features} \
              --target ${stdenv.hostPlatform.rust.rustcTargetSpec} \
              -j "$NIX_BUILD_CORES" -- --print native-static-libs 2> native-static-libs.log
            native=$(sed -n 's/^note: native-static-libs: //p' native-static-libs.log | tail -n 1)
            [ -n "$native" ] || { cat native-static-libs.log >&2; echo "rustc printed no native-static-libs" >&2; exit 1; }
            echo "native-static-libs: $native"
            # DPDK links statically from its own archives, whole-archived (its
            # drivers register from constructors), never from its shared
            # objects, which the -lrte_* names would find next to them.
            withoutShared() {
              for flag in "$@"; do
                case "$flag" in
                  -lrte_*) ;;
                  *) printf ' %s' "$flag" ;;
                esac
              done
            }
            withoutShared $(pkg-config --static --libs libdpdk) > dpdk-libs
            withoutShared $native > rust-libs
            for lib in common_mlx5 net_mlx5 mempool_ring bus_pci eal; do
              grep -q -- "-l:librte_$lib.a" dpdk-libs || { echo "libdpdk.pc does not link librte_$lib.a" >&2; exit 1; }
            done
          '' + pkgs.lib.optionalString (cargoProfile == "release") ''
            # Fat LTO leaves one Rust object, the shim's, beside compiler_builtins'
            # (never part of LTO); without it every crate brings its own.
            archive=target/${stdenv.hostPlatform.rust.rustcTargetSpec}/${profile}/libntcp_mux.a
            $AR t "$archive" > members
            { grep '\.rcgu\.o$' members | grep -v '^compiler_builtins-' || true; } > rust-objects
            if [ "$(wc -l < rust-objects)" != 1 ] || ! grep -q '^ntcp_mux-' rust-objects; then
              cat rust-objects >&2
              echo "libntcp_mux.a holds $(wc -l < rust-objects) Rust objects, not one fat-LTO ntcp_mux object" >&2
              exit 1
            fi
          '' + pkgs.lib.optionalString (debugLevel != "0") ''
            $AR p "$archive" "$(cat rust-objects)" > lto.o
            $READELF -S -W lto.o | grep -q ' \.debug_info ' || { echo "the fat-LTO object has no debug info" >&2; exit 1; }
            rm lto.o
          '';

          preCheck = ''
            cargo fmt --check
          '';

          installPhase = ''
            runHook preInstall
            archive=target/${stdenv.hostPlatform.rust.rustcTargetSpec}/${profile}/libntcp_mux.a
            install -Dm644 "$archive" "$out/lib/libntcp_mux.a"
            install -Dm644 include/ntcp_mux.h "$out/include/ntcp_mux.h"
            mkdir -p "$out/lib/pkgconfig"
            cat > "$out/lib/pkgconfig/ntcp-mux.pc" <<PC
            prefix=$out
            libdir=\''${prefix}/lib
            includedir=\''${prefix}/include

            Name: ntcp-mux
            Description: socket-mux's C ABI over the ntcp TCP stack, with DPDK ${dpdk.version} and mlx5 linked statically
            Version: 0.0.1
            Libs: -L\''${libdir} -lntcp_mux $(cat dpdk-libs) ${staticDepDirs} -libverbs -lmlx5 $(cat rust-libs)
            Cflags: -I\''${includedir}
            PC
            runHook postInstall
          '';

          # A C program links the archive through ntcp-mux.pc alone, without any
          # DPDK shared object, and the calls before ntcp_mux_init fail cleanly.
          doInstallCheck = true;
          installCheckPhase = ''
            runHook preInstallCheck
            export PKG_CONFIG_PATH="$out/lib/pkgconfig:$PKG_CONFIG_PATH"
            # Nothing but ntcp-mux.pc's flags: no buildInputs search paths.
            NIX_LDFLAGS= NIX_CFLAGS_COMPILE= \
              $CC -Wall -Wextra -Werror tests/no-init.c -o no-init $(pkg-config --cflags --libs ntcp-mux)
            if readelf -d no-init | grep -E 'NEEDED.*librte_'; then
              echo "no-init needs a DPDK shared object" >&2
              exit 1
            fi
            # The whole-archived mlx5 PMD is in the program.
            nm no-init > no-init.symbols
            grep -q ' T mlx5_' no-init.symbols || { echo "no-init has no mlx5 PMD" >&2; exit 1; }
            ./no-init
            runHook postInstallCheck
          '';

          dontStrip = build_type != "Release";
          passthru = { inherit dpdk; stackbenchBuild = shimRecord; };
          meta = {
            description = "ntcp TCP stack with socket-mux's C ABI, one caller-driven Network per owner thread";
            homepage = "https://github.com/minhuw/ntcp";
            license = pkgs.lib.licenses.mit;
            platforms = [ "x86_64-linux" ];
          };
        } // pkgs.lib.optionalAttrs latency_record {
          postPatch = ''
            substituteInPlace src/record.rs --replace-fail ../../../deps/latency-record ${../../deps/latency-record}
          '';
          postInstall = ''
            install -Dm644 -t $out/include include/ntcp_mux_record.h
          '';
        });
      in
      {
        inherit shim;
        dpdkEcho = import ./dpdk-echo.nix {
          inherit pkgs ntcp stdenv rustPlatform buildInputs shim optLevel debugLevel;
          inherit (libs.native) rustflags;
          build = libs.buildType.variant {
            inherit build_type;
            layers = {
              app = shimRecord // { source = "cargo --release, CARGO_PROFILE_RELEASE_OPT_LEVEL=${optLevel}, CARGO_PROFILE_RELEASE_DEBUG=${debugLevel} (stacks/ntcp/dpdk-echo.nix)"; };
              dpdk = dpdkRecord;
            };
          };
        };
      };

  makeNtcp = options: (makeBuild options).shim;
  defaultBuild = makeBuild { };
in
{
  inherit makeNtcp makeBuild;
  default = defaultBuild.shim;
  inherit (defaultBuild) dpdkEcho;
}
