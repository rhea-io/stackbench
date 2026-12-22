#!/usr/bin/env bash
# Runs dpdk_rx_memory_test at --mtu 9000 with one --memory at 1 and 4 shards:
# each of 4 shards gets a quarter, and shard 0 also holds EAL's lcore variables
# (16 MiB, a 32 MiB allocator span), so at 576M shard 0 can't hold its 16384
# receive buffers (twice the 8192-descriptor ring of 1,024 packets of 8
# buffers; 64 MiB). The queue must refuse that before allocating them and name
# what it needed and had; 1 shard at 384M and 4 at 640M must start. EAL finds
# its lcores in /sys, so this runs on a host, not in the Nix sandbox. The
# refused process must exit by itself with status 1 within 30 s (rte_exit()
# never returned there: c388) after printing shard 0's memory report. A started
# shard that runs out of memory must drop and count the frames it receives.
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

if ! out=$(run 60s --smp 1 --memory 384M --exhaust 2>&1) || ! grep -q "^a connection is served$" <<<"$out"; then
    echo "$out"
    echo "FAIL: 1 shard without memory left did not drop the frames it received"
    exit 1
fi
grep "frames dropped and counted" <<<"$out"

rc=0
out=$(run 30s --smp 4 --memory 576M 2>&1) || rc=$?
if ((rc == 0)); then
    echo "$out"
    echo "FAIL: 4 shards at --memory 576M started"
    exit 1
fi
if ((rc != 1)); then
    echo "$out"
    echo "FAIL: 4 shards at --memory 576M: exit status $rc, want 1 (124 or 137: it didn't exit within 30 s)"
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
for want in "^Shard 0 memory at the Rx buffer refusal:$" "Dumping seastar memory diagnostics" \
            "^Free memory: " "^Total memory: " "^Page spans:$"; do
    if ! grep -q "$want" <<<"$out"; then
        echo "$out"
        echo "FAIL: the refusal printed no memory report line matching '$want'"
        exit 1
    fi
done
if ((need != 16384 * 4096 || have >= need)); then
    echo "$line"
    echo "FAIL: need $need (want $((16384 * 4096))), have $have (want less)"
    exit 1
fi
echo "PASS: MTU 9000: 1 shard at 384M and 4 at 640M start; 4 at 576M refused before allocating (exit 1, memory report): need $need, have $have; frames received without memory are dropped"
