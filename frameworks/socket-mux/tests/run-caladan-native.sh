#!/usr/bin/env bash
# Hardware-free integration; freshly build Caladan's runtime target first.
set -euo pipefail
here=$(cd -- "$(dirname -- "$0")" && pwd)
caladan=${CALADAN_SOURCE:-"$here/../../../stacks/caladan"}
build=${1:?pass a Caladan build directory containing static runtime/net/base libraries}
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
cat > "$work/config" <<'CFG'
host_addr 192.0.2.2
host_netmask 255.255.255.0
host_gateway 192.0.2.1
runtime_kthreads 2
runtime_guaranteed_kthreads 2
runtime_spinning_kthreads 2
runtime_priority lc
log_level 3
CFG
"${CC:-cc}" -std=gnu11 -O2 -g -D_GNU_SOURCE -DUSE_CALADAN -DDEBUG \
    -mssse3 -msse4.2 -mfsgsbase -mxsavec \
    -I"$here/../src/include" -I"$caladan/inc" -I"$caladan" \
    "$here/caladan_native.c" "$here/../src/caladan.c" "$here/../src/socket_mux.c" \
    "$caladan/tests/unit/native_syscalls.c" "$caladan/tests/unit/native_tcp.c" \
    -Wl,--wrap=net_tx_alloc_mbuf -Wl,--wrap=net_tx_ip \
    -Wl,--wrap=mem_map_shm_rdonly -Wl,--wrap=connect -Wl,--wrap=open \
    -Wl,--wrap=ioctl -Wl,--wrap=syscall_ioctl -Wl,--wrap=memfd_create \
    -Wl,-T,"$caladan/base/base.ld" -Wl,--start-group \
    "$build/libruntime.a" "$build/libnet.a" "$build/libbase.a" \
    -Wl,--end-group -pthread -lnuma -lrt -o "$work/native"
timeout 30 "$work/native" "$work/config"
