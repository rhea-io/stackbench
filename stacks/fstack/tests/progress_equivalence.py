#!/usr/bin/env python3
"""Compare the shared iteration against the pre-extraction native body."""
import hashlib
from pathlib import Path
import re

source = (Path(__file__).resolve().parents[1] / "lib/ff_dpdk_if.c").read_text()
iteration = source.split("loop_iteration(struct loop_state *state, struct loop_routine *lr)", 1)[1].split("\nstatic int\nmain_loop", 1)[0]
body = iteration[iteration.index("    cur_tsc = rte_rdtsc();"):iteration.index("    ff_top_status.loops++;") + len("    ff_top_status.loops++;")]
for name in ("prev_tsc", "usch_tsc", "drain_tsc"):
    body = body.replace("state->" + name, name)
assert hashlib.sha256(re.sub(r"\s+", "", body).encode()).hexdigest() == "0ba355bbdb10c2097304b9f59fa39fe2dcbf0e3b9e15ed7370a84c89487b8ee4"
assert "if (unlikely(stop_loop)) {\n        return -ESHUTDOWN;\n    }" in iteration
assert source.count("process_msg_ring(qconf->proc_id, pkts_burst);") == 1
assert "while (loop_iteration(&state, lr) == 0)" in source
assert "ret = loop_iteration(&manual_state, &lr);" in source
assert "struct loop_routine lr = { .loop = NULL, .arg = NULL };" in source
init = source.split("loop_state_init(struct loop_state *state)", 1)[1].split("static inline int", 1)[0]
assert re.sub(r"\s+", "", init) == re.sub(r"\s+", "", """
{
    state->prev_tsc = 0;
    state->usch_tsc = 0;
    state->drain_tsc = 0;
    if (pkt_tx_delay) {
        state->drain_tsc = (rte_get_tsc_hz() + US_PER_S - 1) / US_PER_S * pkt_tx_delay;
    }
}
""")
print("PASS: native iteration body/order and timestamp initialization unchanged")
