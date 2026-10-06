#!/usr/bin/env bash
set -euo pipefail
here=$(cd -- "$(dirname -- "$0")" && pwd)
caladan=${CALADAN_SOURCE:-"$here/../../../stacks/caladan"}
bin=$(mktemp /tmp/socket-mux-caladan-contract.XXXXXX)
trap 'rm -f "$bin"' EXIT
"${CC:-cc}" -std=gnu11 -D_GNU_SOURCE -DUSE_CALADAN -Wall -Wextra -Werror \
    -mssse3 -mxsave -mxsavec -mfsgsbase -pthread \
    ${TEST_CFLAGS:--fsanitize=address -fno-omit-frame-pointer} \
    -include "$here/caladan_test_runtime.h" \
    -I"$here/../src/include" -isystem "$caladan/inc" \
    "$here/caladan_contract.c" "$here/../src/caladan.c" "$here/../src/socket_mux.c" \
    "$caladan/runtime/poll.c" -Wl,--wrap=calloc -Wl,--wrap=eventfd \
    -Wl,--wrap=close -Wl,--wrap=sched_getcpu -o "$bin"
"$bin"
