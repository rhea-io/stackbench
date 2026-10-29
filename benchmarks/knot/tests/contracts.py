#!/usr/bin/env python3
"""Structural checks for the network/engine boundary, in addition to C contracts."""
import pathlib
import re
import subprocess
import sys

root = pathlib.Path(sys.argv[1])
subprocess.run([sys.executable, str(root / "tests/check_source.py")], check=True)
engine = (root / "port/engine.c").read_text()
runtime = (root / "port/runtime.c").read_text()
helper = engine[engine.index("__attribute__((noinline)) size_t kb_answer"):]
for forbidden in ("mux_", "kb_receive(", "kb_transmit(", "poll(", "yield(", "sleep(", "handle_query("):
    assert forbidden not in helper, forbidden
for operation in ("knot_pkt_parse", "knot_layer_begin", "knot_layer_consume", "knot_layer_produce", "knot_layer_finish", "mp_flush"):
    assert operation in helper, operation
assert helper.index("kb_guard_enter") < helper.index("rcu_register_thread") < helper.index("knot_pkt_parse")
assert helper.index("knot_layer_finish") < helper.index("mp_flush") < helper.index("rcu_unregister_thread") < helper.index("kb_guard_exit")
for forbidden in ("KNOT_OPCODE_QUERY", "KNOT_RRTYPE_AXFR", "KNOT_RRTYPE_IXFR", "KNOT_RRTYPE_TSIG", "query->tsig_rr"):
    assert helper.index(forbidden) < helper.index("knot_layer_begin"), forbidden
assert "mux_worker_spawn" not in runtime
assert "mux_poll(" not in runtime
assert "mux_workers_start" in runtime and "mux_workers_join" in runtime
owner = runtime[runtime.index("static void run_owner"):runtime.index("static unsigned number")]
for operation in ("mux_socket(", "mux_bind(", "mux_listen(", "mux_listen_postprocess(", "mux_epoll_create1(", "mux_epoll_ctl(", "mux_worker_listen_epoll("):
    assert owner.index(operation) < owner.index("mux_worker_ready"), operation
assert not re.search(r"\b(?:socket|accept|recv|send|epoll_wait|epoll_ctl)\s*\(", runtime)
print("PASS guarded query lifecycle, forbidden dispatch, fixed owners and listener readiness contracts")
