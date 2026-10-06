{
  description = "Stackbench - Network stack benchmarking monorepo";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/1c8ba8d3f7634acac4a2094eef7c32ad9106532c";
    flake-utils.url = "github:numtide/flake-utils";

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
  };

  outputs = { self, nixpkgs, flake-utils, pyproject-nix, uv2nix, pyproject-build-systems }:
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

        # Socket multiplexer (depends on stacks)
        socket-mux = import ./frameworks/socket-mux { inherit pkgs libs ix mtcp tas caladan; };

        # Benchmarks
        masstree = import ./benchmarks/masstree { inherit pkgs libs evalsync socket-mux; };
        redis = import ./benchmarks/redis { inherit pkgs libs evalsync socket-mux; };
        iperf = import ./benchmarks/iperf { inherit pkgs libs evalsync socket-mux; };
        h2o = import ./benchmarks/h2o { inherit pkgs libs evalsync socket-mux; };
        spdk = import ./benchmarks/spdk { inherit pkgs libs evalsync socket-mux; };
        memtier = import ./benchmarks/memtier_benchmark { inherit pkgs libs evalsync; };
        nginx = import ./benchmarks/nginx { inherit pkgs libs evalsync socket-mux; };
        wrk2 = import ./benchmarks/wrk2 { inherit pkgs evalsync; };
        memcached = import ./benchmarks/memcached { inherit pkgs libs evalsync socket-mux; };
        cache-distractor = import ./benchmarks/cache-distractor { inherit pkgs; };
        nfv = import ./benchmarks/nfv { inherit pkgs libs evalsync; };

      in
      {
        # Use legacyPackages for nested structure (nix build .#stacks.ix, etc.)
        legacyPackages = {
          stacks = {
            ix = {
              default = ix.default;
              make = ix.makeIX;
            };
            mtcp = {
              default = mtcp.default;
              make = mtcp.makeMTCP;
            };
            tas = {
              default = tas.default;
              make = tas.makeTAS;
            };
            caladan = {
              default = caladan.default;
              make = caladan.makeCaladan;
            };
          };

          frameworks = {
            evalsync = evalsync.combined;
            socket-mux = {
              default = socket-mux.default;
              ix = socket-mux.ix;
              mtcp = socket-mux.mtcp;
              tas = socket-mux.tas;
              caladan = socket-mux.caladan;
              linux = socket-mux.linux;
              lyco = socket-mux.lyco;
              make = socket-mux.makeSocketMux;
            };
          };

          deps = {
            dpdk = libs.dpdk;
          };

          benchmarks = {
            masstree = {
              default = masstree.default;
              ix = masstree.ix;
              mtcp = masstree.mtcp;
              tas = masstree.tas;
              caladan = masstree.caladan;
              linux = masstree.linux;
              lyco = masstree.lyco;
              make = masstree.makeMasstree;
            };
            redis = {
              default = redis.default;
              caladan = redis.caladan;
              make = redis.makeRedis;
            };
            iperf = {
              default = iperf.default;
              caladan = iperf.caladan;
              ix = iperf.ix;
              mtcp = iperf.mtcp;
              tas = iperf.tas;
              linux = iperf.linux;
              lyco = iperf.lyco;
              make = iperf.makeIperf;
            };
            h2o = {
              default = h2o.default;
              caladan = h2o.caladan;
              linux = h2o.linux;
              ix = h2o.ix;
              mtcp = h2o.mtcp;
              tas = h2o.tas;
              lyco = h2o.lyco;
              make = h2o.makeH2O;
            };
            spdk = {
              default = spdk.default;
              linux = spdk.linux;
              ix = spdk.ix;
              mtcp = spdk.mtcp;
              tas = spdk.tas;
              lyco = spdk.lyco;
              make = spdk.makeSpdk;
            };
            memtier = {
              default = memtier.default;
              make = memtier.makeMemtierBenchmark;
            };
            nginx = {
              default = nginx.default;
              caladan = nginx.caladan;
              make = nginx.makeNginx;
            };
            wrk2 = {
              default = wrk2.default;
              make = wrk2.makeWrk2;
            };
            memcached = {
              default = memcached.default;
              caladan = memcached.caladan;
              make = memcached.makeMemcached;
            };
            cache-distractor = {
              default = cache-distractor.default;
              debug = cache-distractor.debug;
              make = cache-distractor.makeCacheDistractor;
            };
            nfv = {
              default = nfv.default;
              debug = nfv.debug;
              profile = nfv.profile;
              make = nfv.makeNfv;
            };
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
          inherit evalsync libs ix mtcp tas caladan socket-mux masstree redis iperf h2o spdk memtier nginx wrk2 memcached cache-distractor nfv;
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
            echo "  nix build .#benchmarks.{masstree,redis,iperf,h2o,spdk,memtier,nginx,wrk2,memcached,cache-distractor,nfv}.default"
            echo ""
            echo "Custom benchmark builds via .make function:"
            echo "  nix build --impure --expr '(builtins.getFlake \"path:.\").legacyPackages.x86_64-linux.benchmarks.masstree.make { backend = \"ix\"; profiling = true; }'"
            echo "  nix build --impure --expr '(builtins.getFlake \"path:.\").legacyPackages.x86_64-linux.benchmarks.memcached.make { profiling = true; }'"
            echo "  nix build --impure --expr '(builtins.getFlake \"path:.\").legacyPackages.x86_64-linux.benchmarks.memcached.make { sanitizer = \"address\"; }'"
            echo "  nix build --impure --expr '(builtins.getFlake \"path:.\").legacyPackages.x86_64-linux.benchmarks.nfv.make { profiling = true; }'"
            echo "  nix build --impure --expr '(builtins.getFlake \"path:.\").legacyPackages.x86_64-linux.benchmarks.nfv.make { sanitizer = \"address\"; build_type = \"Debug\"; }'"
            echo ""
            echo "Run 'pre-commit install' to set up git hooks"
          '';
        };
      }
    );
}
