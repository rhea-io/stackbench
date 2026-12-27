"""HAProxy's checks of Caladan's native TLS (moved from
benchmarks/haproxy/tests/runtime_guest.py): the signal masks of Caladan's
kernel threads in HAProxy, and the verdict of the stack-executor's worker-TLS
probe (frameworks/stack-executor tests/worker_tls_probe.c).

Standard library only: imported by guest.py in the guest agent's Python.
"""
from pathlib import Path
import re
import signal

# Caladan's preemption signals (runtime/preempt.c), which ksched sends to the
# kthread running on a core.
PREEMPTION = (signal.SIGUSR1, signal.SIGUSR2)
# never blocked: by the kernel (SIGKILL, SIGSTOP), and by glibc's
# pthread_sigmask() (its internal SIGCANCEL and SIGSETXID, 32 and 33)
UNBLOCKABLE = (signal.SIGKILL, signal.SIGSTOP, 32, 33)
# One line per borrower of the worker-TLS probe (worker_tls_probe.c).
BORROWER_LINE = re.compile(r"^borrower (\d+): (\d+) wakes, (\d+) migrations over (\d+) kthreads, (\d+) stale "
                           r"sched_getcpu, donor (-?\d+) (released after join|NOT released)(.*)$", re.M)
PROBE_PASSED = "PASS (LIVE) worker-tls-probe"


def blocked(mask, sig):
    return bool(mask >> (int(sig) - 1) & 1)


def blocks_every_signal(mask):
    return all(blocked(mask, sig) for sig in range(1, 65) if sig not in UNBLOCKABLE)


def caladan_kthreads(pid, owners, proc=Path("/proc")):
    """Caladan's kernel threads in HAProxy's process <pid>, from
    /proc/<pid>/task/*/status only, and whether they may receive SIGUSR1 and
    SIGUSR2 (PREEMPTION). HAProxy's threads on Caladan: the controller, the
    main thread, which must block both (their handlers only work on a
    kthread; 03-owner-lifecycle.patch); helpers that block every signal, the
    executor's donor of each owner's TLS block (stack-executor worker_tls.c)
    and the threads of the controller's evalsync client (libzmq); and the
    kthreads, all other threads, as many as runtime_kthreads of the case's
    runtime.config (launch/stacks), the owner count. Returns (evidence, problems)."""
    threads = []
    for task in sorted((Path(proc) / str(pid) / "task").iterdir(), key=lambda path: int(path.name)):
        try:
            text = (task / "status").read_text()
        except FileNotFoundError:
            # a thread that exited meanwhile
            continue
        fields = {key: value.strip() for key, value in (line.split(":", 1) for line in text.splitlines()
                                                         if ":" in line)}
        mask = int(fields["SigBlk"], 16)
        role = ("controller" if int(task.name) == pid else "helper (blocks every signal)"
                if blocks_every_signal(mask) else "kthread")
        threads.append(dict(tid=int(task.name), role=role, sigblk=fields["SigBlk"],
                            cpus_allowed=fields.get("Cpus_allowed_list"),
                            preemption_blocked=[sig.name for sig in PREEMPTION if blocked(mask, sig)]))
    kthreads = [t for t in threads if t["role"] == "kthread"]
    helpers = [t for t in threads if t["role"].startswith("helper")]
    controller = [t for t in threads if t["role"] == "controller"]
    problems = []
    if len(kthreads) != owners:
        problems.append(f"{len(kthreads)} threads besides the controller and the helpers blocking every signal, "
                        f"instead of Caladan's {owners} kthreads")
    problems += [f"kthread {t['tid']} blocks {' and '.join(t['preemption_blocked'])} (SigBlk {t['sigblk']})"
                 for t in kthreads if t["preemption_blocked"]]
    if not controller:
        problems.append(f"HAProxy's controller thread {pid} is gone")
    elif len(controller[0]["preemption_blocked"]) != len(PREEMPTION):
        problems.append(f"the controller {pid} does not block SIGUSR1 and SIGUSR2 (SigBlk {controller[0]['sigblk']})")
    if len(helpers) < owners:
        problems.append(f"{len(helpers)} threads block every signal, fewer than the {owners} owners' TLS donors")
    evidence = dict(pid=pid, owners=owners, kthreads=[t["tid"] for t in kthreads], threads=threads,
                    preemption=[sig.name for sig in PREEMPTION])
    return evidence, problems


def probe_verdict(text, code, borrowers_wanted, migrations_wanted):
    """What the worker-TLS probe's output and exit status show, with <borrowers_wanted>
    borrowers of at least <migrations_wanted> migrations each. Returns (borrowers, problems)."""
    borrowers = [dict(index=int(m[0]), wakes=int(m[1]), migrations=int(m[2]), kthreads=int(m[3]),
                      stale_sched_getcpu=int(m[4]), donor=int(m[5]), released=m[6] == "released after join",
                      failure=m[7].lstrip(", ") or None) for m in BORROWER_LINE.findall(text)]
    problems = [] if code == 0 else [f"exit status {code}"]
    if not re.search("^" + re.escape(PROBE_PASSED) + "$", text, re.M):
        problems.append(f"no '{PROBE_PASSED}'")
    if [b["index"] for b in borrowers] != list(range(borrowers_wanted)):
        problems.append(f"{len(borrowers)} borrower reports instead of {borrowers_wanted}")
    for b in borrowers:
        if (b["migrations"] < migrations_wanted or b["kthreads"] < 2 or not b["released"]
                or b["failure"]):
            problems.append(f"borrower {b['index']}: {b['migrations']} migrations over {b['kthreads']} kthreads "
                            f"(at least {migrations_wanted} over 2 wanted), donor "
                            f"{'released' if b['released'] else 'NOT released'}"
                            + (f", {b['failure']}" if b["failure"] else ""))
    return borrowers, problems

