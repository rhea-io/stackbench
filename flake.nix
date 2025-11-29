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

        # Socket multiplexer (depends on stacks)
        socket-mux = import ./frameworks/socket-mux { inherit pkgs libs ix mtcp tas; };

        # Benchmarks
        masstree = import ./benchmarks/masstree { inherit pkgs libs evalsync socket-mux; };

      in
      {
        # Use legacyPackages for nested structure (nix build .#stacks.ix, etc.)
        legacyPackages = {
          stacks = {
            ix = ix.default;
            mtcp = mtcp.default;
            tas = tas.default;
          };

          frameworks = {
            evalsync = {
              default = evalsync.combined;
              cpp = evalsync.cpp;
              python = evalsync.python;
            };

            socket-mux = {
              default = socket-mux.default;
              ix = socket-mux.ix;
              mtcp = socket-mux.mtcp;
              tas = socket-mux.tas;
              linux = socket-mux.linux;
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
              linux = masstree.linux;
            };
          };
        };

        # packages must contain only derivations (for nix flake check)
        packages = {
          default = evalsync.combined;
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
          inherit evalsync libs ix mtcp tas socket-mux masstree;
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
            echo "  nix build .#stacks.ix              # IX network stack"
            echo "  nix build .#stacks.mtcp            # mTCP network stack"
            echo "  nix build .#stacks.tas             # TAS network stack"
            echo "  nix build .#frameworks.evalsync    # Combined evalsync (C++ + Python)"
            echo "  nix build .#frameworks.evalsync-cpp"
            echo "  nix build .#frameworks.evalsync-python"
            echo "  nix build .#frameworks.socket-mux.default  # Socket multiplexer"
            echo "  nix build .#frameworks.socket-mux.{ix,mtcp,tas,linux}"
            echo "  nix build .#benchmarks.masstree.default  # Masstree benchmark"
            echo "  nix build .#benchmarks.masstree.{ix,mtcp,tas,linux}"
            echo "  nix build .#deps.dpdk              # DPDK library"
            echo ""
            echo "Run 'pre-commit install' to set up git hooks"
          '';
        };
      }
    );
}
