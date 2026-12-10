#!/usr/bin/env bash
# Runs dpdk_mtu_test at the default MTU, --mtu 1500 and --mtu 9000, then
# checks that it fails when 9000 is expected but --mtu isn't given. EAL finds
# its lcores in /sys, so this runs on a host, not in the Nix sandbox.
set -euo pipefail
test=$(dirname "$0")/dpdk_mtu_test
args=(--network-stack native --dpdk-pmd --dhcp 0 --host-ipv4-addr 10.0.0.1 --gw-ipv4-addr 10.0.0.2
      --netmask-ipv4-addr 255.255.255.0 --smp 1 --memory 512M --reactor-backend epoll --lro off --hw-fc off)
run() { timeout --kill-after=10s 120s "$test" "$@" "${args[@]}"; }

run --expect-mtu 1500
run --expect-mtu 1500 --mtu 1500
run --expect-mtu 9000 --mtu 9000
if out=$(run --expect-mtu 9000 2>&1); then
    echo "$out"
    echo "FAIL: expecting MTU 9000 passed without --mtu"
    exit 1
fi
if ! grep -q "port MTU: got 1500, want 9000" <<<"$out"; then
    echo "$out"
    echo "FAIL: expecting MTU 9000 without --mtu failed for another reason"
    exit 1
fi
echo "PASS: default MTU, --mtu 1500, --mtu 9000; MTU 9000 expected without --mtu fails"
