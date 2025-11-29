{
  description = "evalsync - library and CLI for synchronizing benchmarked applications";

  inputs = {
    nixpkgs.url = "github:nixos/nixpkgs/1c8ba8d3f7634acac4a2094eef7c32ad9106532c";
    flake-utils.url = "github:numtide/flake-utils";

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
    flake-utils.lib.eachDefaultSystem
      (system:
        let
          pkgs = nixpkgs.legacyPackages.${system};

          # C++ evalsync library
          evalsync-cpp = pkgs.stdenv.mkDerivation {
            pname = "evalsync-cpp";
            version = "0.1.0";

            src = pkgs.lib.cleanSource ./.;

            sourceRoot = "source/cpp";

            nativeBuildInputs = with pkgs; [
              cmake
            ];

            buildInputs = with pkgs; [
              zeromq
              cppzmq
              libsodium
              protobuf
              zlib
              gtest
            ];

            propagatedBuildInputs = with pkgs; [
              zeromq
              libsodium
              cppzmq
              protobuf
              zlib
            ];
          };

          # Python evalsync package with CLI using uv2nix
          workspace = uv2nix.lib.workspace.loadWorkspace { workspaceRoot = ./python; };

          overlay = workspace.mkPyprojectOverlay {
            sourcePreference = "wheel";
          };

          python = pkgs.python312;

          pythonSet = (pkgs.callPackage pyproject-nix.build.packages {
            inherit python;
          }).overrideScope (
            pkgs.lib.composeManyExtensions [
              pyproject-build-systems.overlays.default
              overlay
            ]
          );

          evalsync-python = pythonSet.mkVirtualEnv "evalsync-env" {
            evalsync = [ ];
          };

          # Combined package that provides both C++ library and Python CLI
          evalsync-combined = pkgs.symlinkJoin {
            name = "evalsync-combined";
            paths = [ evalsync-cpp evalsync-python ];

            # Make sure the evalsyncli binary is easily accessible
            postBuild = ''
              # Create convenience symlinks
              mkdir -p $out/bin
              ln -sf ${evalsync-python}/bin/evalsyncli $out/bin/evalsyncli
            '';

            meta = with pkgs.lib; {
              description = "Complete evalsync package with C++ library and Python CLI";
              homepage = "https://github.com/netstackbench/evalsync";
              license = licenses.mit;
            };
          };

          # Editable overlay for development
          editableOverlay = workspace.mkEditablePyprojectOverlay {
            root = "$REPO_ROOT/python";
          };

          editablePythonSet = pythonSet.overrideScope editableOverlay;

          virtualenv = editablePythonSet.mkVirtualEnv "evalsync-dev-env" workspace.deps.all;

        in
        {
          packages = {
            default = evalsync-combined;
            cpp = evalsync-cpp;
            python = evalsync-python;
            combined = evalsync-combined;

            # Alias for rhea compatibility
            evalsync = evalsync-combined;
          };

          apps = {
            default = {
              type = "app";
              program = "${evalsync-python}/bin/evalsyncli";
            };

            evalsyncli = {
              type = "app";
              program = "${evalsync-python}/bin/evalsyncli";
            };
          };

          # Development shell
          devShells.default = pkgs.mkShell {
            packages = [
              virtualenv
              pkgs.uv

              # Development tools
              pkgs.cmake
              pkgs.pkg-config
              pkgs.gdb
              pkgs.gtest
              pkgs.valgrind
              pkgs.nixpkgs-fmt

              # Build dependencies
              pkgs.zeromq
              pkgs.cppzmq
              pkgs.protobuf
              pkgs.protobufc
              pkgs.mypy-protobuf
              pkgs.zlib

              # Development helpers
              pkgs.clang-tools
            ];

            env = {
              UV_NO_SYNC = "1";
              UV_PYTHON = python.interpreter;
              UV_PYTHON_DOWNLOADS = "never";
            };

            shellHook = ''
              unset PYTHONPATH
              export REPO_ROOT=$(git rev-parse --show-toplevel)

              echo "evalsync development environment"
              echo "Available tools:"
              echo "  - cmake: $(cmake --version | head -n1)"
              echo "  - protoc: $(protoc --version)"
              echo "  - python: $(python --version)"
              echo "  - uv: $(uv --version)"
              echo ""
              echo "Available packages:"
              echo "  - nix build .#cpp      # C++ library only"
              echo "  - nix build .#python   # Python package only"
              echo "  - nix build .#combined # Both (default)"
              echo ""
              echo "Run CLI:"
              echo "  - nix run . -- --help"
              echo "  - nix run .#evalsyncli -- --help"
            '';
          };

          # Library functions for other flakes to use
          lib = {
            make = {}: evalsync-combined;
          };
        }) // {
      # Flake metadata for rhea compatibility
      flake = "github:netstackbench/evalsync";
    };
}
