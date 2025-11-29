#!/usr/bin/env nix-shell
# shellcheck shell=bash
#! nix-shell -i bash --pure ./shell.nix

cmake -S . -B build/release -DCMAKE_BUILD_TYPE=Release && cmake --build build/release -j

cmake -S . -B build/debug -DCMAKE_BUILD_TYPE=RelWithDebInfo -DPROFILING=ON && cmake --build build/debug -j
