{
  description = "Stackbench - Network stack benchmarking monorepo";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/1c8ba8d3f7634acac4a2094eef7c32ad9106532c";
    flake-utils.url = "github:numtide/flake-utils";

    # ntcp's source, Rust toolchain and DPDK recipe, with ntcp's own nixpkgs.
    ntcp.url = "github:minhuw/ntcp/2ec7b624df36279bc349272fade5fea1cf270ec5";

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
      url = "github:minhuw/xylem/24b26df376e666e3e511580a7a2ab594a8916508";
      inputs.ntcp.follows = "ntcp";
    };
  };

  outputs = { self, nixpkgs, flake-utils, ntcp, pyproject-nix, uv2nix, pyproject-build-systems, xylem }:
    flake-utils.lib.eachDefaultSystem (system:
      let
        pkgs = nixpkgs.legacyPackages.${system};

        # Import sub-project build functions
        evalsync = import ./frameworks/evalsync {
          inherit pkgs pyproject-nix uv2nix pyproject-build-systems;
        };

        # Libs provides shared utilities (DPDK, stdenv selection, etc.)
        libs = import ./deps/libs { inherit pkgs; };

        # Network stacks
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

        # Everything a run builds, of one build type (libs.buildType: the run's
        # one switch, tests/run.py --build-type): the stacks, frameworks,
        # benchmarks and the live test framework.
        tree = build_type:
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
            h2o = import ./benchmarks/h2o { inherit pkgs libs evalsync socket-mux build_type; };
            spdk = import ./benchmarks/spdk { inherit pkgs libs evalsync socket-mux build_type; };
            memcached = import ./benchmarks/memcached { inherit pkgs libs evalsync libevent-mux build_type; };
            knot = import ./benchmarks/knot { inherit pkgs libs evalsync socket-mux build_type; };
            haproxy = import ./benchmarks/haproxy { inherit pkgs libs evalsync socket-mux build_type; };
            tensorflow-serving = import ./benchmarks/tensorflow-serving { inherit pkgs libs evalsync socket-mux build_type; };
            manticore = import ./benchmarks/manticore { inherit pkgs libs evalsync socket-mux build_type; };
            clickhouse = clickhouseOf build_type socket-mux;

            # Live test framework (NixOS guest, host tools, self-tests)
            tests = import ./tests {
              inherit pkgs evalsync stack-executor;
              inherit (nixpkgs.lib) nixosSystem;
              xylem = xylem.packages.${system}.default;
              benchmarks = { inherit knot haproxy tensorflow-serving manticore h2o masstree memcached; };
            };

            stackOf = make: { default = make { inherit build_type; }; inherit make; };
            ntcpBuild = ntcpStack.makeBuild { inherit build_type; };
          in
          {
            inherit tests;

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
                inherit (socket-mux) default gvisor ix mtcp tas caladan seastar vpp iip fstack demikernel ntcp linux lyco;
                make = socket-mux.makeSocketMux;
              };
            };

            benchmarks = {
              haproxy = {
                inherit (haproxy) default linux gvisor tas vpp fstack seastar mtcp ix demikernel caladan stock source tests;
                make = haproxy.makeHaproxy;
              };
              knot = {
                inherit (knot) default linux ix mtcp tas caladan seastar vpp iip fstack demikernel gvisor tests;
                make = knot.makeKnot;
              };
              inherit clickhouse tensorflow-serving manticore;
              masstree = {
                inherit (masstree) default gvisor ix mtcp tas caladan seastar vpp iip fstack demikernel linux ntcp lyco;
                make = masstree.makeMasstree;
              };
              h2o = {
                inherit (h2o) default gvisor caladan seastar vpp iip fstack demikernel linux ix mtcp tas ntcp lyco;
                make = h2o.makeH2O;
              };
              spdk = {
                inherit (spdk) default gvisor linux ix mtcp tas caladan seastar vpp iip fstack demikernel lyco;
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

        # ClickHouse: its stock core is built Release (CMake's -O3 -DNDEBUG, linked with
        # --strip-debug); the variants relink that core with socket-mux. A core of another
        # type is a whole ClickHouse rebuild, so relwithdebinfo has no ClickHouse.
        clickhouseOf = build_type: socket-mux:
          let
            ch = import ./benchmarks/clickhouse { inherit pkgs libs evalsync socket-mux; };
            core = libs.buildType.fixed {
              opt = "-O3";
              debug = false;
              source = "ClickHouse's CMake Release (CMake's -O3 -DNDEBUG, -Wl,--strip-debug), the stock core of every type";
            };
            gccBackends = [ "caladan" "fstack" "demikernel" "ix" ];
            # The record of a variant (benchmarks/clickhouse records none): the core, and
            # the socket-mux layers of makeClickHouse's own socket-mux arguments.
            withRecord = backend: drv: drv // {
              stackbenchVariantBuild = libs.buildType.variant {
                build_type = "Release";
                layers = { app = core; } // pkgs.lib.optionalAttrs (backend != null)
                  (socket-mux.makeSocketMux {
                    inherit backend;
                    build_type = "Release";
                    seastarPrivateAllocator = backend == "seastar";
                    compiler = if builtins.elem backend gccBackends then "gcc" else "clang";
                  }).stackbenchLayers;
              };
            };
            backends = [ "linux" "ix" "mtcp" "tas" "caladan" "seastar" "iip" "vpp" "fstack" "demikernel" "gvisor" ];
          in
          if build_type != "Release" then
            throw "ClickHouse has no ${libs.buildType.name build_type} build: its core builds Release only (another type rebuilds ClickHouse; its own RelWithDebInfo is -O3 -g)"
          else
            pkgs.lib.genAttrs backends (backend: withRecord backend ch.${backend}) // {
              default = withRecord "linux" ch.default;
              stock = withRecord null ch.stockReference;
              make = ch.makeClickHouse;
              inherit (ch) source;
            };

        # The release tree is the flake's own; buildTypes.<name> is each type's.
        trees = builtins.mapAttrs (_: tree) libs.buildType.switch;
        release = trees.release;

      in
      {
        # Use legacyPackages for nested structure (nix build .#stacks.ix, etc.)
        legacyPackages = {
          inherit (release) stacks frameworks tests benchmarks;

          # nix build .#buildTypes.relwithdebinfo.benchmarks.h2o.ntcp
          buildTypes = trees;

          deps = {
            dpdk = libs.dpdk;
          };
        };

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
