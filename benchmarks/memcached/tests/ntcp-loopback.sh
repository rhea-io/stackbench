#!/bin/sh
# usage: ntcp-loopback.sh <exit status> <expected output line> <program> <args>...
# Runs the program (as memcached does as root: with -u root) and passes only
# if it exits with that status and printed that line.
status=$1 line=$2
shift 2
[ "$(id -u)" = 0 ] && set -- "$@" -u root
out=$("$@" 2>&1)
rc=$?
printf '%s\n' "$out"
[ "$rc" = "$status" ] || { echo "exit status $rc, not $status" >&2; exit 1; }
printf '%s\n' "$out" | grep -qxF -- "$line" || { echo "no line: $line" >&2; exit 1; }
