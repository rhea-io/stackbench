#!/bin/sh
# Usage: run_native.sh CMAKE_BUILD_DIR (build target runtime first).
# Hardware-free regression; this does NOT test a live NIC or KSCHED module.
set -eu
root=$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)
build=${1:?pass a Caladan build directory containing freshly built static libraries}
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT HUP INT TERM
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
"${CC:-cc}" -std=gnu11 -O2 -g -D_GNU_SOURCE -DDEBUG \
  -mssse3 -msse4.2 -mfsgsbase -mxsavec -I"$root/inc" \
  "$root/tests/unit/native_smoke.c" "$root/tests/unit/native_syscalls.c" \
  "$root/tests/unit/native_tcp.c" \
  -Wl,--wrap=net_tx_alloc_mbuf -Wl,--wrap=net_tx_ip \
  -Wl,--wrap=mem_map_shm_rdonly -Wl,--wrap=connect -Wl,--wrap=open \
  -Wl,--wrap=ioctl -Wl,--wrap=syscall_ioctl -Wl,--wrap=memfd_create \
  -Wl,-T,"$root/base/base.ld" -Wl,--start-group \
  "$build/libruntime.a" "$build/libnet.a" "$build/libbase.a" \
  -Wl,--end-group -pthread -lnuma -lrt -o "$work/native"
timeout 20 "$work/native" "$work/config"
