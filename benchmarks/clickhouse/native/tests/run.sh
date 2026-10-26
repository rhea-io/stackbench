#!/usr/bin/env bash
set -euo pipefail
ulimit -c 0
cd "$(dirname "$0")/../../../.."
root=$PWD
out="$root/.cache/clickhouse-implementation/owner"
mkdir -p "$out"
cc=${CC:-cc}
read -ra flags <<< "${CFLAGS:--O2 -g}"
inc=(-DUSE_LINUX -std=gnu11 -I"$root/frameworks/socket-mux/src/include" -I"$root/frameworks/stack-executor/include" -I"$root/benchmarks/clickhouse/native")
if [[ -n ${DPDK_PREFIX:-} ]]; then
    dpdk_cflags=(-I"$DPDK_PREFIX/include")
    dpdk_libs=(-L"$DPDK_PREFIX/lib" -Wl,-rpath,"$DPDK_PREFIX/lib" -lrte_eal -lrte_hash -lrte_mempool -lrte_rcu)
    [[ $(uname -m) != x86_64 ]] || dpdk_cflags+=(-mssse3)
else
    read -ra dpdk_cflags <<< "$(pkg-config --cflags libdpdk)"
    read -ra dpdk_libs <<< "$(pkg-config --libs libdpdk)"
fi
# Rebuild the actual project implementations; no network-operation test stubs.
mux_objects=()
for name in socket_mux linux stack_exec_backend backend_context socket_bench latency_diag; do
    "$cc" "${flags[@]}" "${inc[@]}" "${dpdk_cflags[@]}" -c "frameworks/socket-mux/src/$name.c" -o "$out/$name.o"
    mux_objects+=("$out/$name.o")
done
ar rcs "$out/libsocket_mux-current.a" "${mux_objects[@]}"
"$cc" "${flags[@]}" "${inc[@]}" -c frameworks/stack-executor/src/stack_exec.c -o "$out/stack_exec.o"
ar rcs "$out/libstack_exec-current.a" "$out/stack_exec.o"
"$cc" "${flags[@]}" "${inc[@]}" -Wall -Wextra -Werror -c benchmarks/clickhouse/native/owner.c -o "$out/owner.o"
"$cc" "${flags[@]}" "${inc[@]}" -Wall -Wextra -Werror -c benchmarks/clickhouse/native/backend.c -o "$out/backend.o"
"$cc" "${flags[@]}" "${inc[@]}" benchmarks/clickhouse/native/tests/linux.c "$out/owner.o" "$out/backend.o" -Wl,--start-group "$out/libstack_exec-current.a" "$out/libsocket_mux-current.a" -Wl,--end-group "${dpdk_libs[@]}" -pthread -o "$out/linux-test"
"$cc" "${flags[@]}" "${inc[@]}" -Wall -Wextra -Werror benchmarks/clickhouse/native/tests/fake.c "$out/owner.o" "$out/backend.o" "$out/libstack_exec-current.a" -pthread -o "$out/fake-test"
"$cc" "${flags[@]}" "${inc[@]}" -Wall -Wextra -Werror benchmarks/clickhouse/native/tests/yield.c "$out/owner.o" "$out/backend.o" "$out/libstack_exec-current.a" \
    -Wl,--wrap=stack_worker_capabilities,--wrap=stack_worker_yield,--wrap=mux_epoll_wait -pthread -o "$out/yield-test"
"$out/fake-test" | tee "$out/fake.log"
for mode in busy yield; do
    "$out/yield-test" "$mode" | tee "$out/yield-$mode.log"
done
for workers in 2 4; do
    unshare -Urnpf --mount-proc sh -ec 'ip link set lo up; exec "$1" "$2"' sh "$out/linux-test" "$workers" | tee "$out/linux-$workers.log"
done
sha256sum benchmarks/clickhouse/native/{owner.c,backend.c,owner.h,tests/*} > "$out/source.sha256"
