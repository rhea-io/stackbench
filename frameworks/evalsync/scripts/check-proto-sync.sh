#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
EVALSYNC_DIR="$(dirname "$SCRIPT_DIR")"

CANONICAL="$EVALSYNC_DIR/proto/sync.proto"
RUST_COPY="$EVALSYNC_DIR/rust/proto/sync.proto"

if ! diff -q "$CANONICAL" "$RUST_COPY" > /dev/null 2>&1; then
    echo "ERROR: Proto files are out of sync!"
    echo "  Canonical: $CANONICAL"
    echo "  Rust copy: $RUST_COPY"
    echo ""
    echo "Run to fix: cp $CANONICAL $RUST_COPY"
    exit 1
fi

echo "Proto files are in sync"
