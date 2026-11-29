{
  description = "Stackbench - Network stack benchmarking monorepo";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/1c8ba8d3f7634acac4a2094eef7c32ad9106532c";
    flake-utils.url = "github:numtide/flake-utils";

    # ntcp's source, Rust toolchain and DPDK recipe, with ntcp's own nixpkgs.
    ntcp.url = "github:minhuw/ntcp/34725777c8d8a8393a9a79e86cb714fa2f3f2113";
    # Other ntcp revs' sources, for benchmarks-ntcpfix-<arm> alone (flake.nix ntcpArms):
    # ntcp master, its perf/tx-reclaim fix, perf/tx-burst on top of that and
    # perf/tx-fastpath (Tier A) on top of perf/tx-burst, perf/tierb (Tier B) on top of that,
    # perf/c1 on top of perf/tierb.
    ntcp-base = { url = "github:minhuw/ntcp/18c1f4772f5a1aa89fc2f5a98bcc5adbafb59b71"; flake = false; };
    ntcp-reclaim = { url = "github:minhuw/ntcp/ce468c7c4aac8a03b7f4e1d83e5c4b48a5feefaf"; flake = false; };
    ntcp-burst = { url = "github:minhuw/ntcp/61caf29aaa70d3855d84ceaa8863b595af0f2f99"; flake = false; };
    ntcp-fastA = { url = "github:minhuw/ntcp/318d1639bb7d77768dba6f2d780288f8c5c80b6f"; flake = false; };
    ntcp-fastB = { url = "github:minhuw/ntcp/79e906919e51d0cbc94c701cf42c93625fbc71c2"; flake = false; };
    ntcp-fastC = { url = "github:minhuw/ntcp/db9b6ed6e60d4a71166f39f7582704b363d27a18"; flake = false; };

    # Python packaging
    pyproject-nix = {
      url = "github:pyproject-nix/pyproject.nix";
      inputs.nixpkgs.follows = "nixpkgs";
    };
    uv2nix = {
      url = "github:pyproject-nix/uv2nix";
      inputs.pyproject-nix.follows = "pyproject-nix";
      inputs.nixpkgs.follows = "nixpkgs";
    };
    pyproject-build-systems = {
      url = "github:pyproject-nix/build-system-pkgs";
      inputs.pyproject-nix.follows = "pyproject-nix";
      inputs.uv2nix.follows = "uv2nix";
      inputs.nixpkgs.follows = "nixpkgs";
    };

    # xylem, the latency measurement tool of the live tests' measure mode, with
    # its own nixpkgs and Rust toolchain; its ntcp input is stackbench's.
    xylem = {
      url = "github:minhuw/xylem/f1d056f50734998dad486461af4d00fda7e358db";
      inputs.ntcp.follows = "ntcp";
    };
  };

  outputs = { self, nixpkgs, flake-utils, ntcp, ntcp-base, ntcp-reclaim, ntcp-burst, ntcp-fastA, ntcp-fastB, ntcp-fastC, pyproject-nix, uv2nix, pyproject-build-systems, xylem }:
    flake-utils.lib.eachDefaultSystem (system:
      let
        pkgs = nixpkgs.legacyPackages.${system};

        # Import sub-project build functions
        evalsync = import ./frameworks/evalsync {
          inherit pkgs pyproject-nix uv2nix pyproject-build-systems;
        };

        # The libs (shared utilities: DPDK, stdenv selection, etc.) and network stacks of
        # one CPU (`machine`, deps/libs; null: the build host's).
        stacksFor = machine:
          let
            libs = import ./deps/libs { inherit pkgs machine; };
          in
          {
            inherit libs;
            ix = import ./stacks/ix { inherit pkgs libs; };
            mtcp = import ./stacks/mtcp { inherit pkgs libs; };
            tas = import ./stacks/tas { inherit pkgs libs; };
            caladan = import ./stacks/caladan { inherit pkgs libs; };
            seastar = import ./stacks/seastar { inherit pkgs libs; };
            iip = import ./stacks/iip { inherit pkgs libs; };
            vpp = import ./stacks/vpp { inherit pkgs libs; };
            fstack = import ./stacks/fstack { inherit pkgs libs; };
            gvisor = import ./stacks/gvisor { inherit pkgs libs; };
            demikernel = import ./stacks/demikernel { inherit pkgs libs; };
            ntcpStack = import ./stacks/ntcp { inherit pkgs libs ntcp; };
          };
        native = stacksFor null;
        inherit (native) libs ix mtcp tas caladan seastar iip vpp fstack gvisor demikernel ntcpStack;

        # Everything a run builds, of one build type (libs.buildType: the run's
        # one switch, tests/run.py --build-type): the stacks, frameworks,
        # benchmarks and the live test framework, of one CPU's stacks (stacksFor).
        tree = { libs, ix, mtcp, tas, caladan, seastar, iip, vpp, fstack, gvisor, demikernel, ntcpStack }: build_type:
          let
            # Independent network interfaces share only executor support.
            stack-executor = import ./frameworks/stack-executor { inherit pkgs libs caladan seastar fstack demikernel build_type; };
            socket-mux = import ./frameworks/socket-mux {
              inherit pkgs libs ix mtcp tas caladan seastar iip vpp fstack demikernel gvisor stack-executor build_type;
              ntcp = ntcpStack;
            };
            libevent-mux = import ./frameworks/libevent-mux {
              inherit pkgs libs ix mtcp tas caladan seastar iip vpp fstack demikernel gvisor stack-executor build_type;
              ntcp = ntcpStack;
            };

            # Benchmarks
            masstree = import ./benchmarks/masstree { inherit pkgs libs evalsync socket-mux build_type; };
            masstree-trace = {
              linux = masstree.makeMasstree { backend = "linux"; latency_trace = true; };
              gvisor = masstree.makeMasstree { backend = "gvisor"; latency_trace = true; };
              ntcp = masstree.makeMasstree { backend = "ntcp"; latency_trace = true; };
              caladan = masstree.makeMasstree { backend = "caladan"; latency_trace = true; };
              epoll_uring = masstree.makeMasstree { backend = "epoll_uring"; latency_trace = true; };
              seastar = masstree.makeMasstree { backend = "seastar"; latency_trace = true; };
              fstack = masstree.makeMasstree { backend = "fstack"; latency_trace = true; };
              mtcp = masstree.makeMasstree { backend = "mtcp"; latency_trace = true; };
              iip = masstree.makeMasstree { backend = "iip"; latency_trace = true; };
              demikernel = masstree.makeMasstree { backend = "demikernel"; latency_trace = true; };
              ix = masstree.makeMasstree { backend = "ix"; latency_trace = true; };
              tas = masstree.makeMasstree { backend = "tas"; latency_trace = true; };
              vpp = masstree.makeMasstree { backend = "vpp"; latency_trace = true; };
              make = args: masstree.makeMasstree (args // { latency_trace = true; });
            };
            benchmarks-trace = {
              masstree = masstree-trace;
            };
            # ntcp's Release shim with line tables and inline info, unstripped, for perf's
            # srcline/annotate views of its fat-LTO hot path; the code is Release's. Overrides
            # here: an option in stacks/ntcp, socket-mux or masstree would change their sources
            # (cleanSource ./.), and with them every default build.
            ntcpSymbols = ntcpStack // {
              makeNtcp = options:
                let shim = ntcpStack.makeNtcp options; in
                assert pkgs.lib.assertMsg (build_type == "Release" && shim.CARGO_PROFILE_RELEASE_DEBUG == "0" && !(shim ? RUSTFLAGS))
                  "benchmarks-symbols: ntcp's line tables are for Release only";
                shim.overrideAttrs (old: {
                  # Not the profile's debug level: Cargo hashes that into -C metadata (crate
                  # disambiguators, so symbol names and the fat-LTO object's function order)
                  # and sets DEBUG, for which cc-rs builds ntcp-io-dpdk's shim.c with frame
                  # pointers. RUSTFLAGS reach the target's crates only and stay out of the hash;
                  # the status file's "build" still reports Cargo's profile (debug false).
                  # They replace the target's rustflags of cargoSetupHook's config: its own first.
                  RUSTFLAGS = "-C target-feature=-crt-static -C debuginfo=line-tables-only";
                  dontStrip = true;
                  postBuild = old.postBuild + ''
                    $AR p "$archive" "$(cat rust-objects)" > lto.o
                    $READELF -S -W lto.o | grep -q ' \.debug_info ' || { echo "the fat-LTO object has no debug info" >&2; exit 1; }
                    rm lto.o
                  '';
                  passthru = old.passthru // {
                    stackbenchBuild = old.passthru.stackbenchBuild // {
                      debug = true;
                      source = old.passthru.stackbenchBuild.source + ", overridden: RUSTFLAGS=-C target-feature=-crt-static -C debuginfo=line-tables-only, unstripped (flake.nix benchmarks-symbols)";
                    };
                  };
                });
            };
            socket-mux-symbols = import ./frameworks/socket-mux {
              inherit pkgs libs ix mtcp tas caladan seastar iip vpp fstack demikernel gvisor stack-executor build_type;
              ntcp = ntcpSymbols;
            };
            masstree-symbols = import ./benchmarks/masstree { inherit pkgs libs evalsync build_type; socket-mux = socket-mux-symbols; };
            benchmarks-symbols = {
              # mtd keeps the shim's DWARF.
              masstree.ntcp = masstree-symbols.ntcp.overrideAttrs { dontStrip = true; };
            };
            # benchmarks-ntcpfix-<arm>: the masstree ntcp with ntcp's crates from the arm's
            # source, an A/B between ntcp revs; DPDK and the Rust toolchain stay the pinned
            # ntcp input's. Overrides, as benchmarks-symbols: the shim's Cargo.toml and
            # Cargo.lock name the arm's rev in place of the pinned one; an arm's `patches`
            # (stacks/ntcp-relative, kept outside its source) apply to the shim too.
            ntcpArms = {
              base.src = ntcp-base;
              reclaim.src = ntcp-reclaim;
              burst.src = ntcp-burst;
              # ntcp's Tier A alone.
              fastA.src = ntcp-fastA;
              # Tier A, and the shim skips a level-triggered EPOLLIN listing's poll after a
              # read that drained the socket (A4).
              fastA4 = { src = ntcp-fastA; patches = [ ./nix/patches/ntcp-shim-a4.patch ]; };
              # Tier A and Tier B, with A4.
              fastB4 = { src = ntcp-fastB; patches = [ ./nix/patches/ntcp-shim-a4.patch ]; };
              # Tier A, Tier B and perf/c1, with A4.
              fastC4 = { src = ntcp-fastC; patches = [ ./nix/patches/ntcp-shim-a4.patch ]; };
            };
            ntcpAt = { src, patches ? [ ] }:
              let
                pinned = ntcp.rev;
                lock = builtins.readFile ./stacks/ntcp/Cargo.lock;
                ntcpPkgs = ntcp.inputs.nixpkgs.legacyPackages.${system};
                applied = pkgs.lib.concatMapStrings (p: ", ${baseNameOf p} applied") patches;
              in
              assert pkgs.lib.assertMsg (pkgs.lib.hasInfix pinned lock && pkgs.lib.hasInfix pinned (builtins.readFile ./stacks/ntcp/Cargo.toml))
                "benchmarks-ntcpfix: stacks/ntcp does not pin the ntcp input's rev";
              ntcpStack // {
                makeNtcp = options: (ntcpStack.makeNtcp options).overrideAttrs (old: {
                  cargoDeps = (pkgs.makeRustPlatform { inherit (ntcpPkgs) rustc cargo; }).importCargoLock {
                    lockFileContents = builtins.replaceStrings [ pinned ] [ src.rev ] lock;
                    outputHashes = { "ntcp-native-0.0.1" = src.narHash; };
                  };
                  postPatch = (old.postPatch or "") + ''
                    substituteInPlace Cargo.toml Cargo.lock --replace-fail ${pinned} ${src.rev}
                  '';
                  passthru = old.passthru // {
                    stackbenchBuild = old.passthru.stackbenchBuild // {
                      source = old.passthru.stackbenchBuild.source + ", overridden: ntcp crates at ${src.rev}${applied} (flake.nix benchmarks-ntcpfix)";
                    };
                  };
                } // pkgs.lib.optionalAttrs (patches != [ ]) {
                  patches = (old.patches or [ ]) ++ patches;
                });
              };
            benchmarks-ntcpfix = builtins.mapAttrs
              (_: arm:
                let
                  socket-mux-at = import ./frameworks/socket-mux {
                    inherit pkgs libs ix mtcp tas caladan seastar iip vpp fstack demikernel gvisor stack-executor build_type;
                    ntcp = ntcpAt arm;
                  };
                in
                { masstree.ntcp = (import ./benchmarks/masstree { inherit pkgs libs evalsync build_type; socket-mux = socket-mux-at; }).ntcp; })
              ntcpArms;
            h2o = import ./benchmarks/h2o { inherit pkgs libs evalsync socket-mux build_type; };
            spdk = import ./benchmarks/spdk { inherit pkgs libs evalsync socket-mux build_type; };
            memcached = import ./benchmarks/memcached { inherit pkgs libs evalsync libevent-mux build_type; };
            knot = import ./benchmarks/knot { inherit pkgs libs evalsync socket-mux build_type; };
            haproxy = import ./benchmarks/haproxy { inherit pkgs libs evalsync socket-mux build_type; };
            tensorflow-serving = import ./benchmarks/tensorflow-serving { inherit pkgs libs evalsync socket-mux build_type; };
            manticore = import ./benchmarks/manticore { inherit pkgs libs evalsync socket-mux build_type; };
            clickhouse = import ./benchmarks/clickhouse { inherit pkgs libs evalsync socket-mux build_type; };

            # Live test framework (NixOS guest, host tools, self-tests)
            tests = import ./tests {
              inherit pkgs evalsync stack-executor benchmarks-trace;
              inherit (nixpkgs.lib) nixosSystem;
              xylem = xylem.packages.${system}.default;
              benchmarks = { inherit knot haproxy tensorflow-serving manticore h2o masstree memcached clickhouse spdk; };
            };

            stackOf = make: { default = make { inherit build_type; }; inherit make; };
            ntcpBuild = ntcpStack.makeBuild { inherit build_type; };
          in
          {
            inherit tests benchmarks-trace benchmarks-symbols benchmarks-ntcpfix;

            stacks = {
              gvisor = stackOf gvisor.makeGvisor;
              ix = stackOf ix.makeIX;
              mtcp = stackOf mtcp.makeMTCP // { inherit (mtcp) tests; };
              tas = stackOf tas.makeTAS;
              caladan = stackOf caladan.makeCaladan;
              seastar = stackOf seastar.makeSeastar;
              iip = stackOf iip.makeIIP;
              vpp = stackOf vpp.makeVPP;
              fstack = stackOf fstack.makeFStack;
              demikernel = stackOf demikernel.makeDemikernel;
              # the shim and ntcp's DPDK example of the type
              ntcp = { default = ntcpBuild.shim; make = ntcpStack.makeNtcp; } // builtins.removeAttrs ntcpBuild [ "shim" ];
            };

            frameworks = {
              evalsync = evalsync.combined;
              stack-executor = {
                inherit (stack-executor) default gvisor linux ix mtcp tas caladan seastar vpp iip fstack demikernel ntcp;
                make = stack-executor.makeStackExecutor;
              };
              libevent-mux = {
                inherit (libevent-mux) default gvisor linux ix mtcp tas caladan seastar vpp iip fstack demikernel ntcp;
                make = libevent-mux.makeLibeventMux;
              };
              socket-mux = {
                inherit (socket-mux) default gvisor ix mtcp tas caladan seastar vpp iip fstack demikernel ntcp linux lyco epoll_uring;
                make = socket-mux.makeSocketMux;
              };
            };

            benchmarks = {
              haproxy = {
                inherit (haproxy) default linux gvisor tas vpp fstack seastar mtcp ix demikernel caladan ntcp stock source tests;
                make = haproxy.makeHaproxy;
              };
              knot = {
                inherit (knot) default linux ix mtcp tas caladan seastar vpp iip fstack demikernel gvisor ntcp tests;
                make = knot.makeKnot;
              };
              clickhouse = {
                inherit (clickhouse) default linux ix mtcp tas caladan seastar iip vpp fstack demikernel gvisor ntcp source;
                stock = clickhouse.stockReference;
                make = clickhouse.makeClickHouse;
              };
              inherit tensorflow-serving manticore;
              masstree = {
                inherit (masstree) default gvisor ix mtcp tas caladan seastar vpp iip fstack demikernel linux ntcp lyco epoll_uring;
                make = masstree.makeMasstree;
              };
              h2o = {
                inherit (h2o) default gvisor caladan seastar vpp iip fstack demikernel linux ix mtcp tas ntcp lyco;
                make = h2o.makeH2O;
              };
              spdk = {
                inherit (spdk) default gvisor linux ix mtcp tas caladan seastar vpp iip fstack demikernel ntcp lyco;
                make = spdk.makeSpdk;
              };
              memcached = {
                inherit (memcached) default gvisor linux ix mtcp tas caladan seastar vpp iip fstack demikernel ntcp;
                make = memcached.makeMemcached;
              };
            };

            lib = {
              inherit stack-executor socket-mux libevent-mux masstree h2o spdk memcached clickhouse knot haproxy;
            };
          };

        # The release tree is the flake's own; buildTypes.<name> is each type's.
        trees = builtins.mapAttrs (_: tree native) libs.buildType.switch;
        # Machines other than the build host (a bare-metal site's, tests/harness/bare.py):
        # machines.<cpu>.<build type>, every DPDK built for that CPU.
        machines = builtins.listToAttrs (map
          (cpu: { name = cpu; value = builtins.mapAttrs (_: tree (stacksFor cpu)) libs.buildType.switch; })
          [ "skylake-avx512" ]);
        release = trees.release;

      in
      {
        # Use legacyPackages for nested structure (nix build .#stacks.ix, etc.)
        legacyPackages = {
          inherit (release) stacks frameworks tests benchmarks benchmarks-trace benchmarks-symbols;

          tools = {
            latency-trace = release.tests.traceTools;
            # The in-kernel latency tracer's patch series for Ubuntu's Noble kernel, as a plain store path.
            latency-trace-kernel-patches = builtins.path { path = ./tests/trace/kernel; name = "latency-trace-kernel-patches"; };
          };

          # nix build .#buildTypes.relwithdebinfo.benchmarks.h2o.ntcp
          buildTypes = trees;
          inherit machines;

          deps = {
            dpdk = libs.dpdk;
          };
        } // pkgs.lib.mapAttrs' (arm: pkgs.lib.nameValuePair "benchmarks-ntcpfix-${arm}") release.benchmarks-ntcpfix;

        # packages must contain only derivations (for nix flake check)
        packages = {
          default = evalsync.combined;
          evalsync-java = evalsync.java;
        };

        apps = {
          evalsyncli = {
            type = "app";
            program = "${evalsync.python}/bin/evalsyncli";
          };
          default = self.apps.${system}.evalsyncli;
        };

        # Export library functions for potential external consumers
        lib = {
          inherit evalsync libs ix mtcp tas caladan seastar iip vpp fstack demikernel gvisor;
          inherit (release.lib) stack-executor socket-mux libevent-mux masstree h2o spdk memcached clickhouse knot haproxy;
        };

        devShells.default = pkgs.mkShell {
          packages = [
            pkgs.cmake
            pkgs.ninja
            pkgs.pkg-config
            pkgs.nixpkgs-fmt
            pkgs.pre-commit
          ];

          shellHook = ''
            echo "Stackbench monorepo development environment"
            echo ""
            echo "Available packages:"
            echo "  nix build .#stacks.{ix,mtcp,tas,caladan}.default"
            echo "  nix build .#frameworks.{evalsync,socket-mux}"
            echo "  nix build .#deps.dpdk"
            echo "  nix build .#benchmarks.{masstree,h2o,spdk,memcached}.default"
            echo ""
            echo "Custom benchmark builds via .make function:"
            echo "  nix build --impure --expr '(builtins.getFlake \"path:.\").legacyPackages.x86_64-linux.benchmarks.masstree.make { backend = \"ix\"; profiling = true; }'"
            echo "  nix build --impure --expr '(builtins.getFlake \"path:.\").legacyPackages.x86_64-linux.benchmarks.memcached.make { profiling = true; }'"
            echo "  nix build --impure --expr '(builtins.getFlake \"path:.\").legacyPackages.x86_64-linux.benchmarks.memcached.make { sanitizer = \"address\"; }'"
            echo ""
            echo "Run 'pre-commit install' to set up git hooks"
          '';
        };
      }
    );
}
