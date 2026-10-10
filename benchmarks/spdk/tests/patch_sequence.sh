#!/usr/bin/env bash
# Apply the real SPDK source patch sequences without accepting fuzzy context.
set -euo pipefail
source_dir=${1:?usage: patch_sequence.sh /path/to/spdk-v23.05-source}
patches=$(cd "$(dirname "$0")/../patches" && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
cp -R "$source_dir/." "$work/base"
chmod -R u+w "$work/base"
for patch_file in "$patches"/000[1-7]-*.patch; do
    patch --batch --fuzz=0 -d "$work/base" -p1 < "$patch_file"
done
cp -R "$work/base" "$work/green"
patch --batch --fuzz=0 -d "$work/base" -p1 < "$patches/0010-native-reactor-lifecycle.patch"
for patch_file in "$patches"/000[89]-*.patch; do
    patch --batch --fuzz=0 -d "$work/green" -p1 < "$patch_file"
done
# Native mode must not import the green TLS/lock/cache implementation.
test ! -e "$work/base/include/spdk/worker.h"
printf 'Native and green patch sequences passed (fuzz=0).\n'
