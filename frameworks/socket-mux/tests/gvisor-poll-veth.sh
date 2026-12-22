#!/usr/bin/env bash
# gvisor_poll_veth on OWNER_CPU against the kernel's TCP on PEER_CPU, over a veth
# pair in a user and network namespace of its own: no NIC and no root, but
# timing and two CPUs, so this runs on a host, not in the Nix sandbox.
#
#     run-gvisor-poll-veth-tests OWNER_CPU PEER_CPU
set -euo pipefail
test=$(realpath "$(dirname "$0")")/gvisor_poll_veth
export GOMAXPROCS=1 GVISOR_INTERFACE=mux0 GVISOR_ADDRESS=10.0.0.1/24
unset GVISOR_GATEWAY
exec unshare --user --map-root-user --net bash -euc '
    ip link add mux0 type veth peer name peer0
    # The netstack refuses an interface that aggregates, and the peer must send it single segments.
    for interface in mux0 peer0; do
        ethtool -K "$interface" tso off gso off gro off
        ip link set "$interface" up
    done
    ip address add 10.0.0.2/24 dev peer0
    exec taskset --cpu-list "$2" "$1" "$3"
' bash "$test" "$1" "$2"
