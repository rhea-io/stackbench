{ pkgs, pyproject-nix, uv2nix, pyproject-build-systems }:

let
  # C++ evalsync library
  cpp = pkgs.stdenv.mkDerivation {
    pname = "evalsync-cpp";
    version = "0.1.0";

    src = pkgs.lib.cleanSource ./.;

    sourceRoot = "source/cpp";

    nativeBuildInputs = with pkgs; [
      cmake
    ];

    preConfigure = ''
      # Copy proto directory to current directory and update CMakeLists.txt to find it
      cp -r ../proto .
      sed -i 's|PROTO_SRC_DIR "''${CMAKE_CURRENT_SOURCE_DIR}/../proto"|PROTO_SRC_DIR "''${CMAKE_CURRENT_SOURCE_DIR}/proto"|' CMakeLists.txt
    '';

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

  # Python evalsync package using uv2nix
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

  pythonPkg = pythonSet.mkVirtualEnv "evalsync-env" {
    evalsync = [ ];
  };

  # Combined package
  combined = pkgs.symlinkJoin {
    name = "evalsync-combined";
    paths = [ cpp pythonPkg ];

    postBuild = ''
      mkdir -p $out/bin
      ln -sf ${pythonPkg}/bin/evalsyncli $out/bin/evalsyncli
    '';

    meta = with pkgs.lib; {
      description = "Complete evalsync package with C++ library and Python CLI";
      homepage = "https://github.com/netstackbench/evalsync";
      license = licenses.mit;
    };
  };

in
{
  inherit cpp combined;
  python = pythonPkg;

  # Function to create evalsync with custom options (for future extensibility)
  make = {}: combined;
}
