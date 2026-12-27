#!/bin/sh
# Copyright (c) 2025-2026 Minhu Wang. SPDX-License-Identifier: MIT
# Compile/link consumers without initializing Caladan or accessing hardware.
set -eu
prefix=${1:?usage: verify-installed.sh INSTALL_PREFIX}
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT HUP INT TERM
cat > "$work/main.c" <<'C'
#include <runtime/runtime.h>
#include <runtime/thread.h>
/* Volatile references force native API linkage without host initialization. */
int (*volatile init_fn)(const char *, thread_fn_t, void *) = runtime_init;
int (*volatile spawn_fn)(thread_fn_t, void *) = thread_spawn;
int main(void) { return !init_fn || !spawn_fn; }
C
cat > "$work/CMakeLists.txt" <<'CMAKE'
cmake_minimum_required(VERSION 3.18)
project(consumer C)
find_package(Caladan CONFIG REQUIRED)
add_executable(consumer main.c)
target_link_libraries(consumer PRIVATE Caladan::runtime)
CMAKE
cmake -S "$work" -B "$work/build" -DCMAKE_PREFIX_PATH="$prefix"
cmake --build "$work/build"
"$work/build/consumer"
export PKG_CONFIG_PATH="$prefix/lib/pkgconfig${PKG_CONFIG_PATH:+:$PKG_CONFIG_PATH}"
# pkg-config output intentionally undergoes shell word splitting.
${CC:-cc} "$work/main.c" $(pkg-config --cflags --libs caladan) -o "$work/consumer"
"$work/consumer"
echo 'Installed CMake and pkg-config consumers passed (no runtime initialization).'
