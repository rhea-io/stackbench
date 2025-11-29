{
  description = "A flake providing multiple libraries";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/1c8ba8d3f7634acac4a2094eef7c32ad9106532c";
    flake-utils.url = "github:numtide/flake-utils";
  };

  outputs = { self, nixpkgs, flake-utils }:
    flake-utils.lib.eachDefaultSystem (system:
      let
        pkgs = nixpkgs.legacyPackages.${system};
        makeDPDK = import ./dpdk { inherit pkgs; };
        likwid = import ./likwid { inherit pkgs; };
        profile-stdenv = import ./profile-stdenv { inherit pkgs; };
        profile-clang-stdenv = import ./profile-clang-stdenv { inherit pkgs; };
      in
      rec {
        lib = {
          makeDPDK = makeDPDK;
          selectStdenv = import ./select-stdenv { inherit pkgs; };
        };

        packages = {
          default = pkgs.emptyFile;
          dpdk = lib.makeDPDK { };
          likwid = likwid;
          profile-stdenv = profile-stdenv;
          profile-clang-stdenv = profile-clang-stdenv;
        };
      }
    );
}
