#!/usr/bin/env bash
# 8 NVMe/TCP PDUs of 131,096 bytes (a 24-byte header and 128 KiB of data in one
# writev each) through the seastar adapter at MSS 1448, 1460 and 1986, the largest
# whose frames fit one receive buffer: --mtu is MSS + 40, as the native stack
# sends no TCP timestamps. EAL finds its lcores in /sys, so this runs on a host,
# not in the Nix sandbox.
set -euo pipefail
test=$(dirname "$0")/seastar_pdu_wire
for mss in 1448 1460 1986; do
    timeout --kill-after=10s 120s "$test" --mss "$mss" -- --network-stack native --dpdk-pmd --dhcp 0 \
        --host-ipv4-addr 10.0.0.1 --gw-ipv4-addr 10.0.0.2 --netmask-ipv4-addr 255.255.255.0 \
        --smp 1 --memory 512M --lro off --mtu $((mss + 40))
done
echo "PASS: one writev hands each PDU to Seastar; the first leaves in MSS-sized segments and one tail at MSS 1448, 1460, 1986"
