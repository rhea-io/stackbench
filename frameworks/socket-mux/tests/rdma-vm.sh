# Copyright (c) 2025-2026 Minhu Wang. SPDX-License-Identifier: MIT
# The rdma backend against xylem-rdma's client side, run as root in the VM by
# stacks/rdma/tests/vm/run.sh, whose directory holds ./rdma_server and ./peer.
#
# usage: rdma-vm.sh [CASE...]    (default: all; each has a server of its own).
# edge-CASE is CASE on a server that uses EPOLLET.
SERVER=10.0.0.2
failures=0
port=7000
server=

start() { # CONFIGURATION: the settings beside the address
    port=$((port + 1))
    echo "{\"address\": \"$SERVER\", $1}" >/tmp/rdma.json
    log=server-$name.log
    RDMA_MUX_CONFIG=/tmp/rdma.json ./rdma_server $port $edge >$log 2>&1 &
    server=$!
    for _ in $(seq 300); do
        grep -q listening $log && return
        kill -0 $server 2>/dev/null || break
        sleep 0.1
    done
    fail "the server does not listen: $(tail -n 3 $log)"
}
fail() { echo "FAIL $name: $*"; failed=1; }
peer() {
    timeout 120 ./peer $SERVER:$port "$@" >peer-$name-$1.log 2>&1 ||
        fail "peer $*: $(grep -v RUST_BACKTRACE peer-$name-$1.log | tail -n 4 | tr '\n' ' ')"
}
# The server ends by itself, once asked, with every close complete
stop() { # EXPECTED: a pattern its last line of counts must match
    peer quit 3
    wait $server || fail "the server's status is $?: $(tail -n 3 $log)"
    grep "^rdma_mux: .* accepted" $log | sed "s/^/== $name: /"
    grep -q "^rdma_mux: $1" $log || fail "its counts are not '$1'"
}
SMALL='"max_connections": 16, "close_timeout_ms": 8000'

case_echo() { start "$SMALL"; peer echo 1 100000; stop "5 accepted, 0 broken, .* 0 closes cut off"; }
case_many() {
    start '"max_connections": 280, "slots": 16, "close_timeout_ms": 8000'
    peer echo 256 6000
    stop "260 accepted, 0 broken, 0 refused .* 0 closes cut off"
}
# Slots of one message, messages of the least size, nothing may wait in the engine
case_tight() {
    start '"max_connections": 16, "slots": 1, "max_message": 64, "wait_limit": 0, "close_timeout_ms": 8000'
    peer echo 4 5000
    stop "8 accepted, 0 broken, .* 0 closes cut off"
}
case_slow_reader() { start "$SMALL"; peer source 300000 1500; stop "5 accepted, 0 broken, .* 0 closes cut off"; }
case_half_close() { start "$SMALL"; peer half-close; peer server-ends-first; stop "6 accepted, 0 broken, .* 0 closes cut off"; }
# Each interest with each order of the two ends, and with a break
case_ends() { start "$SMALL"; peer ends; stop "20 accepted, 4 broken, .* 0 closes cut off"; }
case_room() { start "$SMALL"; peer room; stop "6 accepted, 0 broken, .* 0 closes cut off"; }
case_in_turn() { start "$SMALL"; peer in-turn; stop "6 accepted, 0 broken, .* 0 closes cut off"; }
# Told while the server runs, and not once per refusal
case_full() {
    start '"max_connections": 8, "close_timeout_ms": 8000'
    peer full 8
    told=$(grep -c "^rdma_mux: .* places (max_connections)" $log)
    [ "$told" = 1 ] || fail "a full table was told $told times, not once"
    stop "12 accepted, 0 broken, 2 refused for want of a place, .* 0 closes cut off"
    grep "places (max_connections)" $log | sed "s/^/== $name: /"
}
# One send buffer for each place, and one more for whoever is first in line
case_pool() {
    start '"max_connections": 12, "send_buffers": 13, "close_timeout_ms": 8000'
    peer pool 8 100000
    stop "12 accepted, 0 broken, .* 0 closes cut off"
}
case_reset() { start "$SMALL"; peer reset; stop "5 accepted, 0 broken"; }
case_abort() { start "$SMALL"; peer abort 8; stop "12 accepted, 8 broken"; }
case_killed() {
    start "$SMALL"
    ./peer $SERVER:$port endless 8 >endless.log 2>&1 &
    client=$!
    for _ in $(seq 300); do grep -q busy endless.log && break; sleep 0.1; done
    sleep 1
    kill -9 $client
    wait $client 2>/dev/null
    peer echo 2 20000
    stop "14 accepted, 8 broken"
}
# More than the device has: no smaller size is taken, and the message has both numbers and the settings
refused() { # LIMIT NEEDED AVAILABLE CONNECTIONS SLOTS
    port=$((port + 1))
    echo "{\"address\": \"$SERVER\", \"max_connections\": $4, \"slots\": $5}" >/tmp/rdma.json
    log=server-$name-$1.log
    RDMA_MUX_CONFIG=/tmp/rdma.json timeout 60 ./rdma_server $port >$log 2>&1
    status=$?
    [ $status = 1 ] || fail "$1: the server's status is $status, not 1"
    grep "^rdma_mux: $1" $log | sed "s/^/== $name: /"
    grep -q "^rdma_mux: $1 is too small: .* need $2, available are $3$" $log ||
        fail "$1: not told: $(tail -n 5 $log | tr '\n' ' ')"
    grep -q "^rdma_mux: these come from max_connections $4, slots $5, " $log || fail "$1: its settings are not told"
    ! grep -q listening $log || fail "$1: the server listens"
}
case_too_large() { refused max_srq_wr 1072000 1048576 16000 64; refused max_cqe 51840 32767 384 64; }

for name in ${*:-echo many tight slow-reader half-close ends reset abort killed in-turn full too-large \
    edge-echo edge-many edge-tight edge-half-close edge-ends edge-reset edge-abort edge-killed edge-room edge-pool}; do
    failed=0
    edge=
    case $name in edge-*) edge=edge ;; esac
    started=$(cut -d. -f1 /proc/uptime)
    case_$(echo ${name#edge-} | tr - _)
    [ -z "$server" ] || kill -9 $server 2>/dev/null
    [ $failed = 0 ] && echo "PASS $name ($(($(cut -d. -f1 /proc/uptime) - started)) s)"
    failures=$((failures + failed))
done
echo "== $failures cases failed"
[ $failures = 0 ]
