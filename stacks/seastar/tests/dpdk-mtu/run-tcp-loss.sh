#!/usr/bin/env bash
# Runs dpdk_tcp_loss_test on the copy path at MTU 1500, with TCP segmented by
# the stack and by the port (TSO): connections that lost whole flights must
# resend them in slow start after one retransmission timeout.
# EAL finds its lcores in /sys, so this runs on a host, not in the Nix sandbox.
set -euo pipefail
test=$(dirname "$0")/dpdk_tcp_loss_test
for tso in "" --port-tso; do
    timeout --kill-after=10s 120s "$test" $tso --network-stack native --dpdk-pmd --dhcp 0 --host-ipv4-addr 10.0.0.1 \
        --gw-ipv4-addr 10.0.0.2 --netmask-ipv4-addr 255.255.255.0 --smp 1 --memory 512M --reactor-backend epoll \
        --lro off --hw-fc off --mtu 1500
done
