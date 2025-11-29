{ pkgs ? import (fetchTarball "https://github.com/NixOS/nixpkgs/archive/06278c77b5d162e62df170fec307e83f1812d94b.tar.gz") { } }:
pkgs.mkShell {
  packages = with pkgs; [
    cmake
    gcc
    ninja
    pkg-config
    rsync
    rdma-core
    wget
    (python3.withPackages (ps: with ps; [ pyelftools meson ]))
  ];
}
