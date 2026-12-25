# Copyright (c) 2025-2026 Minhu Wang. SPDX-License-Identifier: MIT
# mtd over the rdma backend, run as root in the VM by stacks/rdma/tests/vm/run.sh, whose directory holds ./mtd,
# ./peer, ./python3, masstree_client.py and the files of rdma_exchange.py.
#
# usage: rdma-vm.sh [CASE...]    (default: all; each has a server of its own)
SERVER=10.0.0.2
port=2117
failures=0

fail() { echo "FAIL $name: $*"; failed=1; }
start() { # [PLACES SLOTS]: the launcher's for 256 connections unless given
    port=$((port + 1))
    echo "{\"address\": \"$SERVER\", \"max_connections\": ${1:-384}, \"slots\": ${2:-32}}" >/tmp/rdma.json
    log=mtd-$name.log
    RDMA_MUX_CONFIG=/tmp/rdma.json MASSTREE_MUX_STATS=/tmp/owners.json \
        ./mtd --no-log --threads=1 --port=$port --pin --cores=1 >$log 2>&1 &
    mtd=$!
    for _ in $(seq 300); do
        grep -q "backlog" $log && return
        kill -0 $mtd 2>/dev/null || break
        sleep 0.1
    done
    fail "mtd does not listen: $(tail -n 3 $log | tr '\n' ' ')"
}
peer() {
    timeout 200 ./peer $SERVER:$port "$@" >peer-$name-$2.log 2>&1 ||
        fail "peer $*: $(grep -v RUST_BACKTRACE peer-$name-$2.log | tail -n 4 | tr '\n' ' ')"
}
# SIGINT ends mtd in order. A close may take the backend's 2 s.
stop() { # EXPECTED: a pattern of the backend's counts
    kill -INT $mtd
    since=$(cut -d. -f1 /proc/uptime)
    wait $mtd || fail "mtd's status is $?: $(tail -n 3 $log | tr '\n' ' ')"
    took=$(($(cut -d. -f1 /proc/uptime) - since))
    [ $took -le 5 ] || fail "mtd took $took s to stop"
    grep "^rdma_mux: .* accepted" $log | sed "s/^/== $name: /"
    grep -q "^rdma_mux: $1" $log || fail "its counts are not '$1'"
}

# The live tests' correctness gate, its TCP connections carried by a relay: as they come, then byte by byte
gate() {
    ./peer $SERVER:$port relay $((port + 1000)) $1 >relay-$name.log 2>&1 &
    relay=$!
    for _ in $(seq 100); do grep -q relaying relay-$name.log && break; sleep 0.1; done
    timeout 400 ./python3 -B masstree_client.py gate --host 127.0.0.1 --port $((port + 1000)) --owners 1 \
        --keys $2 --out gate-$name --timeout 60 >gate-$name.log 2>&1 || fail "$(tail -n 3 gate-$name.log)"
    sleep 1
    kill -9 $relay
    wait $relay 2>/dev/null
}
case_gate() { start; gate 0 2000; stop "8 accepted, 0 broken, .* 0 closes cut off"; }
case_gate_bytes() { start; gate 1 200; stop "8 accepted, 0 broken, .* 0 closes cut off"; }
# 256 connections at once, requests cut into pieces of 1 to 256 bytes, and joined
case_small() { start; peer exchange load 1 0; peer exchange small 256 0; stop "257 accepted, 0 broken, 0 refused .* 0 closes cut off"; }
case_large() { start; peer exchange load 1 0; peer exchange large 16 0; stop "17 accepted, 0 broken, .* 0 closes cut off"; }
case_slow_readers() { start; peer exchange load 1 0; peer exchange large 4 3000; stop "5 accepted, 0 broken, .* 0 closes cut off"; }
# mtd waits for a reader that then dies: the next client is served
stuck() {
    start
    peer exchange load 1 0
    ./peer $SERVER:$port exchange large 4 100000 >stuck-$name.log 2>&1 &
    client=$!
    sleep 3
}
case_dead_reader() {
    stuck
    kill -9 $client
    wait $client 2>/dev/null
    peer exchange small 8 0
    stop "13 accepted, 4 broken"
}
case_stop_while_stuck() { stuck; stop "5 accepted"; kill -9 $client; }
# 256 connections, each with a request open at any time, every answer checked
loaded() {
    peer exchange load 1 0
    ./peer $SERVER:$port load small 256 >load-$name.log 2>&1 &
    client=$!
    for _ in $(seq 600); do grep -q busy load-$name.log && break; sleep 0.1; done
    grep -q busy load-$name.log || fail "no load: $(tail -n 3 load-$name.log | tr '\n' ' ')"
    sleep 1
}
# The client dies under load, and as many connections come at once: there is a place for each beside the dead ones
case_killed_client() {
    start 512 28
    loaded
    kill -9 $client
    wait $client 2>/dev/null
    peer exchange small 256 0
    stop "513 accepted, 256 broken, 0 refused"
}
# The server dies under load: the client learns it on every connection, and a new server has the port at once
case_killed_server() {
    start
    loaded
    kill -9 $mtd
    since=$(cut -d. -f1 /proc/uptime)
    wait $mtd 2>/dev/null
    wait $client || fail "the client: $(tail -n 3 load-$name.log | tr '\n' ' ')"
    took=$(($(cut -d. -f1 /proc/uptime) - since))
    [ $took -le 10 ] || fail "the client took $took s to end"
    grep -q "^256 connections broke" load-$name.log || fail "not every connection broke"
    sed -n "s/^256 connections/== $name: &/p" load-$name.log
    port=$((port - 1))
    start
    peer exchange load 1 0
    stop "1 accepted, 0 broken"
}

for name in ${*:-gate gate-bytes small large slow-readers dead-reader stop-while-stuck killed-client killed-server}; do
    failed=0
    started=$(cut -d. -f1 /proc/uptime)
    case_$(echo $name | tr - _)
    kill -9 $mtd 2>/dev/null
    [ $failed = 0 ] && echo "PASS $name ($(($(cut -d. -f1 /proc/uptime) - started)) s)"
    failures=$((failures + failed))
done
echo "== $failures cases failed"
[ $failures = 0 ]
