#!/usr/bin/env bash
# Runs dpdk_tcp_buffers_test on the copy path at the default MTU: a connection
# to a server that doesn't read must stall with 32 MiB taken by the server
# (window scale 10, window field 32768) and 32 MiB queued by the client. EAL
# finds its lcores in /sys, so this runs on a host, not in the Nix sandbox.
set -euo pipefail
test=$(dirname "$0")/dpdk_tcp_buffers_test
timeout --kill-after=10s 120s "$test" --network-stack native --dpdk-pmd --dhcp 0 --host-ipv4-addr 10.0.0.1 \
    --gw-ipv4-addr 10.0.0.2 --netmask-ipv4-addr 255.255.255.0 --smp 1 --memory 512M --reactor-backend epoll \
    --lro off --hw-fc off
