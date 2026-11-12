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
      url = "github:minhuw/xylem/9a442f832c631d72ac1ffc3609dfc93e59b77354";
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

        # Independent network interfaces share only executor support.
        stack-executor = import ./frameworks/stack-executor { inherit pkgs libs caladan seastar fstack demikernel; };
        socket-mux = import ./frameworks/socket-mux {
          inherit pkgs libs ix mtcp tas caladan seastar iip vpp fstack demikernel gvisor stack-executor;
          ntcp = ntcpStack;
        };
        libevent-mux = import ./frameworks/libevent-mux {
          inherit pkgs libs ix mtcp tas caladan seastar iip vpp fstack demikernel gvisor stack-executor;
          ntcp = ntcpStack;
        };

        # Benchmarks
        masstree = import ./benchmarks/masstree { inherit pkgs libs evalsync socket-mux; };
        h2o = import ./benchmarks/h2o { inherit pkgs libs evalsync socket-mux; };
        spdk = import ./benchmarks/spdk { inherit pkgs libs evalsync socket-mux; };
        memcached = import ./benchmarks/memcached { inherit pkgs libs evalsync libevent-mux; };
        knot = import ./benchmarks/knot { inherit pkgs libs evalsync socket-mux; };
        haproxy = import ./benchmarks/haproxy { inherit pkgs libs evalsync socket-mux; };
        clickhouse = import ./benchmarks/clickhouse { inherit pkgs libs evalsync socket-mux; };
        tensorflow-serving = import ./benchmarks/tensorflow-serving { inherit pkgs libs evalsync socket-mux; };
        manticore = import ./benchmarks/manticore { inherit pkgs libs evalsync socket-mux; };

        # Live test framework (NixOS guest, host tools, self-tests)
        tests = import ./tests {
          inherit pkgs evalsync stack-executor;
          inherit (nixpkgs.lib) nixosSystem;
          xylem = xylem.packages.${system}.default;
          benchmarks = { inherit knot haproxy tensorflow-serving manticore h2o masstree memcached; };
        };

      in
      {
        # Use legacyPackages for nested structure (nix build .#stacks.ix, etc.)
        legacyPackages = {
          stacks = {
            gvisor = {
              default = gvisor.default;
              make = gvisor.makeGvisor;
            };
            ix = {
              default = ix.default;
              make = ix.makeIX;
            };
            mtcp = {
              default = mtcp.default;
              make = mtcp.makeMTCP;
              tests = mtcp.tests;
            };
            tas = {
              default = tas.default;
              make = tas.makeTAS;
            };
            caladan = {
              default = caladan.default;
              make = caladan.makeCaladan;
            };
            seastar = {
              default = seastar.default;
              make = seastar.makeSeastar;
            };
            iip = {
              default = iip.default;
              make = iip.makeIIP;
            };
            vpp = {
              default = vpp.default;
              make = vpp.makeVPP;
            };
            fstack = {
              default = fstack.default;
              make = fstack.makeFStack;
            };
            demikernel = {
              default = demikernel.default;
              make = demikernel.makeDemikernel;
            };
            ntcp = {
              default = ntcpStack.default;
              make = ntcpStack.makeNtcp;
              dpdkEcho = ntcpStack.dpdkEcho;
            };
          };

          frameworks = {
            evalsync = evalsync.combined;
            stack-executor = {
              default = stack-executor.default;
              gvisor = stack-executor.gvisor;
              linux = stack-executor.linux;
              ix = stack-executor.ix;
              mtcp = stack-executor.mtcp;
              tas = stack-executor.tas;
              caladan = stack-executor.caladan;
              seastar = stack-executor.seastar;
              vpp = stack-executor.vpp;
              iip = stack-executor.iip;
              fstack = stack-executor.fstack;
              demikernel = stack-executor.demikernel;
              ntcp = stack-executor.ntcp;
              make = stack-executor.makeStackExecutor;
            };
            libevent-mux = {
              default = libevent-mux.default;
              gvisor = libevent-mux.gvisor;
              linux = libevent-mux.linux;
              ix = libevent-mux.ix;
              mtcp = libevent-mux.mtcp;
              tas = libevent-mux.tas;
              caladan = libevent-mux.caladan;
              seastar = libevent-mux.seastar;
              vpp = libevent-mux.vpp;
              iip = libevent-mux.iip;
              fstack = libevent-mux.fstack;
              demikernel = libevent-mux.demikernel;
              ntcp = libevent-mux.ntcp;
              make = libevent-mux.makeLibeventMux;
            };
            socket-mux = {
              default = socket-mux.default;
              gvisor = socket-mux.gvisor;
              ix = socket-mux.ix;
              mtcp = socket-mux.mtcp;
              tas = socket-mux.tas;
              caladan = socket-mux.caladan;
              seastar = socket-mux.seastar;
              vpp = socket-mux.vpp;
              iip = socket-mux.iip;
              fstack = socket-mux.fstack;
              demikernel = socket-mux.demikernel;
              ntcp = socket-mux.ntcp;
              linux = socket-mux.linux;
              lyco = socket-mux.lyco;
              make = socket-mux.makeSocketMux;
            };
          };

          deps = {
            dpdk = libs.dpdk;
          };

          inherit tests;

          benchmarks = {
            haproxy = {
              inherit (haproxy) default linux gvisor tas vpp fstack seastar mtcp ix demikernel caladan stock source tests;
              make = haproxy.makeHaproxy;
            };
            knot = {
              inherit (knot) default linux ix mtcp tas caladan seastar vpp iip fstack demikernel gvisor tests;
              make = knot.makeKnot;
            };
            clickhouse = {
              default = clickhouse.default;
              stock = clickhouse.stockReference;
              linux = clickhouse.linux;
              ix = clickhouse.ix;
              mtcp = clickhouse.mtcp;
              tas = clickhouse.tas;
              caladan = clickhouse.caladan;
              seastar = clickhouse.seastar;
              iip = clickhouse.iip;
              vpp = clickhouse.vpp;
              fstack = clickhouse.fstack;
              demikernel = clickhouse.demikernel;
              gvisor = clickhouse.gvisor;
              make = clickhouse.makeClickHouse;
            };
            tensorflow-serving = tensorflow-serving;
            manticore = manticore;
            masstree = {
              default = masstree.default;
              gvisor = masstree.gvisor;
              ix = masstree.ix;
              mtcp = masstree.mtcp;
              tas = masstree.tas;
              caladan = masstree.caladan;
              seastar = masstree.seastar;
              vpp = masstree.vpp;
              iip = masstree.iip;
              fstack = masstree.fstack;
              demikernel = masstree.demikernel;
              linux = masstree.linux;
              ntcp = masstree.ntcp;
              lyco = masstree.lyco;
              make = masstree.makeMasstree;
            };
            h2o = {
              default = h2o.default;
              gvisor = h2o.gvisor;
              caladan = h2o.caladan;
              seastar = h2o.seastar;
              vpp = h2o.vpp;
              iip = h2o.iip;
              fstack = h2o.fstack;
              demikernel = h2o.demikernel;
              linux = h2o.linux;
              ix = h2o.ix;
              mtcp = h2o.mtcp;
              tas = h2o.tas;
              ntcp = h2o.ntcp;
              lyco = h2o.lyco;
              make = h2o.makeH2O;
            };
            spdk = {
              default = spdk.default;
              gvisor = spdk.gvisor;
              linux = spdk.linux;
              ix = spdk.ix;
              mtcp = spdk.mtcp;
              tas = spdk.tas;
              caladan = spdk.caladan;
              seastar = spdk.seastar;
              vpp = spdk.vpp;
              iip = spdk.iip;
              fstack = spdk.fstack;
              demikernel = spdk.demikernel;
              lyco = spdk.lyco;
              make = spdk.makeSpdk;
            };
            memcached = {
              default = memcached.default;
              gvisor = memcached.gvisor;
              linux = memcached.linux;
              ix = memcached.ix;
              mtcp = memcached.mtcp;
              tas = memcached.tas;
              caladan = memcached.caladan;
              seastar = memcached.seastar;
              vpp = memcached.vpp;
              iip = memcached.iip;
              fstack = memcached.fstack;
              demikernel = memcached.demikernel;
              ntcp = memcached.ntcp;
              make = memcached.makeMemcached;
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
          inherit evalsync libs ix mtcp tas caladan seastar iip vpp fstack demikernel gvisor stack-executor socket-mux libevent-mux masstree h2o spdk memcached clickhouse knot haproxy;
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
