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
        libs = import ./frameworks/libs { inherit pkgs; };

        # IX network stack
        ix = import ./stacks/ix { inherit pkgs; inherit libs; };

      in
      {
        packages = {
          # Evalsync packages
          evalsync-combined = evalsync.combined;
          evalsync-cpp = evalsync.cpp;
          evalsync-python = evalsync.python;

          # Libs packages
          dpdk = libs.dpdk;

          # IX packages
          ix-stack = ix.default;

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
          inherit evalsync libs ix;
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
            echo "  nix build .#evalsync-combined  # Combined evalsync (C++ + Python)"
            echo "  nix build .#evalsync-cpp       # C++ library only"
            echo "  nix build .#evalsync-python    # Python package only"
            echo "  nix build .#dpdk               # DPDK library"
            echo "  nix build .#ix-stack           # IX network stack"
            echo ""
            echo "Run 'pre-commit install' to set up git hooks"
          '';
        };
      }
    );
}
