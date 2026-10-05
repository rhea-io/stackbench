#!/bin/sh
# Standalone hardware-free regression: no DPDK, hugepages, or running TAS.
set -eu
root=$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT HUP INT TERM
"${CC:-cc}" -std=gnu11 -Wall -Wextra -Wno-unused-parameter \
  ${CFLAGS:-} -ffunction-sections -fdata-sections \
  -I"$root/include" -I"$root/lib/tas/include" \
  -I"$root/lib/sockets/include" \
  "$root/tests/libtas/epoll_ctl.c" "$root/lib/sockets/epoll.c" \
  -Wl,--gc-sections -Wl,--wrap=calloc ${LDFLAGS:-} -o "$tmp/epoll_ctl"
"$tmp/epoll_ctl"
"${CC:-cc}" -std=gnu11 -Wall -Wextra -Wno-unused-parameter \
  ${CFLAGS:-} -ffunction-sections -fdata-sections \
  -I"$root/include" -I"$root/lib/tas/include" \
  -I"$root/lib/sockets/include" \
  "$root/tests/libtas/move_errno.c" "$root/lib/sockets/control.c" \
  -Wl,--gc-sections ${LDFLAGS:-} -o "$tmp/move_errno"
"$tmp/move_errno"
