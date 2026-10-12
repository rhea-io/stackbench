#!/usr/bin/env bash
set -euo pipefail

# Run in the Nix package environment: source root and actual dpdk-rs bindings.
source_root=$(realpath "$1")
bindings=$(realpath "$2")
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
cd "$work"

# Compile the native declaration verbatim without requiring unrelated crate code.
sed -n '/^#\[repr(C)\]/,/^}/p; /^const METADATA_F_INDIRECT:/p' \
    "$source_root/src/rust/runtime/memory/demibuffer.rs" > metadata.rs
test "$(grep -c '^struct MetaData {' metadata.rs)" = 1
$CC -std=gnu11 -Wall -Wextra -Werror $(pkg-config --cflags libdpdk) \
    "$source_root/tests/dpdk-layout.c" -o layout-c
DEMI_DPDK_BINDINGS="$bindings" DEMI_METADATA="$work/metadata.rs" \
    rustc --edition=2021 "$source_root/tests/dpdk-layout.rs" -o layout-rust
./layout-c > c-layout.txt
./layout-rust > rust-layout.txt
diff -u c-layout.txt rust-layout.txt
cat rust-layout.txt
echo 'PASS: C DPDK, generated Rust bindings, and native MetaData layouts agree; link bitfields agree.'
