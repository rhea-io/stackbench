#!/usr/bin/env bash
# Runs dpdk_mtu_test at the default MTU, --mtu 1500 and --mtu 9000 on the copy
# path, then checks that it fails when 9000 is expected but --mtu isn't given;
# then on the mlx5 zero-copy path (--hugepages) at --mtu 1500 and 9000. EAL
# finds its lcores in /sys, so this runs on a host, not in the Nix sandbox.
# Last, --mtu 70000 at 4 shards: shard 0 refuses it while creating the port,
# after the other shards' reactors run, and must exit with status 1 within
# 30 s (rte_exit() never returned there: c397).
#
# Ring sizes (user decision D1: 1,024 packets per queue on the mlx5 zero-copy
# path; the copy path keeps 512 and 512):
#   RX: 1024 x a frame's 2176-byte buffers, rounded to a power of two as mlx5
#       does: MTU 1500 -> 1 -> 1024; MTU 9000 -> ceil((9018 + 128) / 2176) = 5
#       -> 8 -> 8192.
#   TX: 1024 x a full frame's mbufs on zero-copy send (headers + one payload
#       piece): 2 -> 2048. Copy send takes ceil(frame / 2048): 1 at 1500, 5 at
#       9000.
set -euo pipefail
test=$(dirname "$0")/dpdk_mtu_test
dir=$(mktemp -d)
trap 'rm -rf "$dir"' EXIT
args=(--network-stack native --dpdk-pmd --dhcp 0 --host-ipv4-addr 10.0.0.1 --gw-ipv4-addr 10.0.0.2
      --netmask-ipv4-addr 255.255.255.0 --reactor-backend epoll --lro off --hw-fc off)
run() { timeout --kill-after=10s 120s "$test" "$@" --smp 1 --memory 512M "${args[@]}"; }

copy=(--expect-rx-desc 512 --expect-tx-desc 512)
run --expect-mtu 1500 "${copy[@]}" --expect-tx-mbufs 1
run --expect-mtu 1500 "${copy[@]}" --expect-tx-mbufs 1 --mtu 1500
run --expect-mtu 9000 "${copy[@]}" --expect-tx-mbufs 5 --mtu 9000
if out=$(run --expect-mtu 9000 "${copy[@]}" --expect-tx-mbufs 5 2>&1); then
    echo "$out"
    echo "FAIL: expecting MTU 9000 passed without --mtu"
    exit 1
fi
if ! grep -q "port MTU: got 1500, want 9000" <<<"$out"; then
    echo "$out"
    echo "FAIL: expecting MTU 9000 without --mtu failed for another reason"
    exit 1
fi

run --expect-mtu 1500 --expect-rx-desc 1024 --expect-tx-desc 2048 --expect-tx-mbufs 2 --mtu 1500 --hugepages "$dir"
run --expect-mtu 9000 --expect-rx-desc 8192 --expect-tx-desc 2048 --expect-tx-mbufs 2 --mtu 9000 --hugepages "$dir"
rc=0
out=$(timeout --kill-after=2s 30s "$test" --expect-mtu 70000 "${copy[@]}" --expect-tx-mbufs 1 --mtu 70000 \
      --smp 4 --memory 1G "${args[@]}" 2>&1) || rc=$?
if ((rc != 1)); then
    echo "$out"
    echo "FAIL: --mtu 70000 at 4 shards: exit status $rc, want 1 (124 or 137: it didn't exit within 30 s)"
    exit 1
fi
if ! grep -q "^MTU 70000 does not fit in 16 bits$" <<<"$out"; then
    echo "$out"
    echo "FAIL: --mtu 70000 at 4 shards failed without the MTU refusal"
    exit 1
fi
echo "PASS: copy path at the default MTU, --mtu 1500, --mtu 9000 (rings 512/512); MTU 9000 expected without --mtu fails;" \
     "mlx5 zero-copy rings at --mtu 1500 (1024/2048) and --mtu 9000 (8192/2048);" \
     "--mtu 70000 at 4 shards exits 1"
