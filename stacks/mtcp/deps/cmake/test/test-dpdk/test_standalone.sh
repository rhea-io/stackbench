#!/usr/bin/env nix-shell
# shellcheck shell=bash
#! nix-shell -i bash --pure ./shell.nix

SCRIPT_DIR="$( cd "$( dirname "${BASH_SOURCE[0]}" )" &> /dev/null && pwd )"

if [ ! -d dpdk ]
then
echo "fetch DPDK sources"

mkdir dpdk && wget -qO- http://fast.dpdk.org/rel/dpdk-22.11.1.tar.xz | tar xJ -C dpdk --strip-components 1
fi

cmake -S . -B build -DDPDK_SOURCE="${SCRIPT_DIR}/dpdk" && cmake --build build
