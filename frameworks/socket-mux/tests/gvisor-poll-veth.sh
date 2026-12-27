#!/usr/bin/env bash
# gvisor_buffers_veth, then gvisor_poll_veth on OWNER_CPU, against the kernel's TCP
# on PEER_CPU, over a veth pair in a user and network namespace of its own: no NIC
# and no root, but timing and two CPUs, so this runs on a host, not in the Nix
# sandbox.
#
#     run-gvisor-poll-veth-tests OWNER_CPU PEER_CPU
set -euo pipefail
tests=$(realpath "$(dirname "$0")")
export GOMAXPROCS=1 GVISOR_INTERFACE=mux0 GVISOR_ADDRESS=10.0.0.1/24
unset GVISOR_GATEWAY GVISOR_SEND_BUFFER GVISOR_RECEIVE_BUFFER
exec unshare --user --map-root-user --net bash -euc '
    ip link add mux0 type veth peer name peer0
    # The netstack refuses an interface that aggregates, and the peer must send it single segments.
    for interface in mux0 peer0; do
        ethtool -K "$interface" tso off gso off gro off
        ip link set "$interface" up
    done
    ip address add 10.0.0.2/24 dev peer0
    # Its own sizes, what SPDK asks for with the send buffer its launcher sets, and 64 KiB each way.
    "$1/gvisor_buffers_veth" 1048576 1048576 0
    GVISOR_SEND_BUFFER=33554432 "$1/gvisor_buffers_veth" 33554432 67108864 33554432
    GVISOR_SEND_BUFFER=65536 GVISOR_RECEIVE_BUFFER=131072 "$1/gvisor_buffers_veth" 65536 131072 0
    exec taskset --cpu-list "$2" "$1/gvisor_poll_veth" "$3"
' bash "$tests" "$1" "$2"
