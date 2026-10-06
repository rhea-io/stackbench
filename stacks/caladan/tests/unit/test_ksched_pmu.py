#!/usr/bin/env python3
"""Hardware-free PMU regression: python3 tests/unit/test_ksched_pmu.py.

Compile the real PMU/IPI function bodies with CPU, MSR and signal stubs.
Requires a C compiler; never loads a module or accesses hardware counters.
"""
import os
from pathlib import Path
import re
import shlex
import subprocess
import tempfile

source = (Path(__file__).resolve().parents[2] / "ksched/ksched_main.c").read_text()


def function(name):
    # These file-scope definitions end with an unindented closing brace.
    return re.search(r"^static [^\n]*\b" + name + r"\([^\n]*\)\n\{.*?^\}",
                     source, re.M | re.S).group()


parameter = re.search(r"^static bool enable_pmu[^;]*;", source, re.M).group()
assert "module_param(enable_pmu, bool, 0444);" in source
assert re.search(r'MODULE_PARM_DESC\(enable_pmu,\s*"[^"\n]+"\);', source)
constants = "\n".join(re.findall(r"^#define CORE_PERF_GLOBAL_CTRL_ENABLE_PMC_.*$",
                                 source, re.M))
harness = r"""
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stddef.h>
typedef uint64_t u64;
#define __init
#define READ_ONCE(x) (x)
#define smp_load_acquire(p) (*(p))
#define smp_store_release(p, v) (*(p) = (v))
#define this_cpu_ptr(p) (p)
#define local_read(p) (*(p))
enum { MSR_P6_EVNTSEL0, MSR_P6_PERFCTR0,
       MSR_CORE_PERF_FIXED_CTR_CTRL, MSR_CORE_PERF_GLOBAL_CTRL };
static int writes, reads, clocks, pins, signals, uipis, self_signals;
static u64 msrs[4];
static void wrmsrl(int reg, u64 value) { writes++; msrs[reg] = value; }
#define rdmsrl(reg, value) (reads++, (value) = msrs[reg])
static u64 rdtsc(void) { clocks++; return 789; }
static int get_cpu(void) { pins++; return 0; }
static void put_cpu(void) { pins--; }
static bool uintr_enabled;
struct ksched_percpu {
    int last_gen, busy, uintr;
    u64 last_sel;
    void *running_task;
};
struct ksched_shm_cpu {
    int sig, signum, pmc;
    u64 pmcsel, pmcval, pmctsc;
};
static struct ksched_percpu kp;
static struct ksched_shm_cpu shm[1];
static void send_sig(int sig, void *task, int priv) {
    assert(sig == 12 && task == &kp && priv == 0); signals++;
}
static void uintr_deliver_ipi(int *ctx) { assert(ctx == &kp.uintr); uipis++; }
static void uintr_signal_self(void) { self_signals++; }
"""
harness += parameter + "\n" + constants + "\n"
harness += "\n".join(function(name) for name in (
    "ksched_measure_pmc", "ksched_deliver_signal", "ksched_ipi", "ksched_init_pmc"))
harness += r"""
int main(void) {
    assert(!enable_pmu);
    kp = (struct ksched_percpu){ .last_gen = 7, .busy = 1,
                                .running_task = &kp, .last_sel = 99 };
    shm[0] = (struct ksched_shm_cpu){ .sig = 7, .signum = 12, .pmc = 1,
                                    .pmcsel = 42, .pmcval = 123, .pmctsc = 456 };
    ksched_init_pmc(NULL);
    ksched_ipi(NULL);
    assert(!writes && !reads && !clocks && !pins);
    assert(shm[0].pmc == 1 && shm[0].pmcval == 123 && shm[0].pmctsc == 456);
    assert(shm[0].pmcsel == 42 && kp.last_sel == 99);
    assert(signals == 1 && shm[0].sig == 0);
    uintr_enabled = true;
    shm[0].sig = 7;
    ksched_ipi(NULL);
    assert(uipis == 1 && self_signals == 1 && shm[0].sig == 0);
    assert(!writes && !reads && !clocks && !pins);
    assert(shm[0].pmc == 1 && shm[0].pmcval == 123 && shm[0].pmctsc == 456);

    enable_pmu = true;
    ksched_init_pmc(NULL);
    assert(writes == 2 && !reads);
    assert(msrs[MSR_CORE_PERF_FIXED_CTR_CTRL] == 0x333);
    assert(msrs[MSR_CORE_PERF_GLOBAL_CTRL] == (3ULL | (7ULL << 32)));
    uintr_enabled = false;
    shm[0].sig = 7;
    msrs[MSR_P6_PERFCTR0] = 999;
    ksched_ipi(NULL);
    assert(writes == 3 && reads == 1 && clocks == 1 && !pins);
    assert(msrs[MSR_P6_EVNTSEL0] == 42 && kp.last_sel == 42);
    assert(!shm[0].pmc && shm[0].pmcval == 999 && shm[0].pmctsc == 789);
    assert(signals == 2 && !shm[0].sig);
    shm[0].pmc = 1;
    ksched_ipi(NULL); /* Same selector must not be reprogrammed. */
    assert(writes == 3 && reads == 2 && clocks == 2 && !shm[0].pmc);
    ksched_ipi(NULL); /* No request: no sample. */
    assert(writes == 3 && reads == 2 && clocks == 2 && !pins);
    return 0;
}
"""
with tempfile.TemporaryDirectory(prefix="ksched-pmu-test-") as directory:
    path = Path(directory)
    (path / "test.c").write_text(harness)
    subprocess.run([*shlex.split(os.environ.get("CC", "cc")), "-std=gnu11",
                    "-Wall", "-Wextra", "-Werror", "-Wno-unused-parameter",
                    str(path / "test.c"), "-o", str(path / "test")], check=True)
    subprocess.run([str(path / "test")], check=True)
print("ksched PMU default-off / opt-in regression passed")
