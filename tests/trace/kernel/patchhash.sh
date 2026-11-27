#!/bin/sh
# PATCHHASH = the first 8 hex chars of sha256 over the bytes of `series` followed by the bytes of every patch file it names, in series order; usage: patchhash.sh [dir] (default: this script's directory).
cd "${1:-$(dirname "$0")}" && cat series $(cat series) | sha256sum | cut -c1-8
