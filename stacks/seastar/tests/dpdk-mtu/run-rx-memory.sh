#!/usr/bin/env bash
# Runs dpdk_rx_memory_test at --mtu 9000 with one --memory at 1 and 4 shards:
# each of 4 shards gets a quarter, and shard 0 also holds EAL's lcore variables
# (16 MiB, a 32 MiB allocator span), so at 576M shard 0 can't hold its 16384
# receive buffers (twice the 8192-descriptor ring of 1,024 packets of 8
# buffers; 64 MiB). The queue must refuse that before allocating them and name
# what it needed and had; 1 shard at 384M and 4 at 640M must start. EAL finds
# its lcores in /sys, so this runs on a host, not in the Nix sandbox. A refused
# process doesn't exit (rte_exit from a shard leaves the other reactors
# running): its run is killed.
set -euo pipefail
test=$(dirname "$0")/dpdk_rx_memory_test
dir=$(mktemp -d)
trap 'rm -rf "$dir"' EXIT
args=(--network-stack native --dpdk-pmd --dhcp 0 --host-ipv4-addr 10.0.0.1 --gw-ipv4-addr 10.0.0.2
      --netmask-ipv4-addr 255.255.255.0 --reactor-backend epoll --lro off --mtu 9000 --hugepages "$dir")
run() { timeout --kill-after=2s "$1" "$test" "${@:2}" "${args[@]}"; }

expect_started() {
    local shards=$1 memory=$2 out
    if ! out=$(run 120s --smp "$shards" --memory "$memory" 2>&1); then
        echo "$out"
        echo "FAIL: $shards shards at --memory $memory did not start"
        exit 1
    fi
    for ((s = 0; s < shards; s++)); do
        if ! grep -q "^shard $s of $shards started$" <<<"$out"; then
            echo "$out"
            echo "FAIL: $shards shards at --memory $memory: shard $s did not start"
            exit 1
        fi
    done
}

expect_started 1 384M
expect_started 4 640M

if out=$(run 15s --smp 4 --memory 576M 2>&1); then
    echo "$out"
    echo "FAIL: 4 shards at --memory 576M started"
    exit 1
fi
line=$(grep -m1 "Rx ring data buffers do not fit" <<<"$out") || {
    echo "$out"
    echo "FAIL: 4 shards at --memory 576M failed without the receive buffer refusal"
    exit 1
}
re="^Rx ring data buffers do not fit in shard 0's memory: need ([0-9]+) bytes \(16384 buffers of 2176 bytes, 4096-byte allocator objects\), have ([0-9]+) bytes free; 0 allocated; RX ring 8192 descriptors; 4 shards\. "
if ! [[ $line =~ $re ]]; then
    echo "$line"
    echo "FAIL: the refusal doesn't name shard 0, 16384 x 4096-byte objects, 0 allocated, ring 8192, 4 shards"
    exit 1
fi
need=${BASH_REMATCH[1]} have=${BASH_REMATCH[2]}
if ((need != 16384 * 4096 || have >= need)); then
    echo "$line"
    echo "FAIL: need $need (want $((16384 * 4096))), have $have (want less)"
    exit 1
fi
echo "PASS: MTU 9000: 1 shard at 384M and 4 at 640M start; 4 at 576M refused before allocating: need $need, have $have"
