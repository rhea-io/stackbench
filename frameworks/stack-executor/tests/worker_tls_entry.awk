# Order of worker_tls_entry in `objdump -dr --no-show-raw-insn` output of an
# optimizing build. In address order: the preempt_cnt increment, the call of
# thread_set_fsbase, the preempt_cnt decrement, the calls of
# stack_exec_backend_tls_attach, worker_run and stack_exec_backend_tls_detach,
# then the done store (movl $0x1 to memory) and ret with no call, jump or memory
# operand in between. Only preempt_enable's slow path (call preempt) may follow
# the decrement or ret; any other call fails. A relocation line names the
# target of the instruction above it; GCC's clones (worker_run.constprop.0)
# count as their origin.
function fail(why) {
    print "worker_tls_entry order: " why > "/dev/stderr"
    failed = 1
    exit 1
}
function event(name) {
    if (name == "preempt" && (last == "dec" || last == "ret")) return
    if (name != order[step])
        fail(name " where " (step in order ? order[step] : "nothing") " was expected")
    last = name
    ++step
}
function origin(sym) {
    sub(/[-+]0x[0-9a-f]+$/, "", sym)
    sub(/(\.(constprop|isra|part)\.[0-9]+)+$/, "", sym)
    return sym
}
# Calls and jumps without a relocation target this section.
function local_branch(   target) {
    target = branch
    sub(/^.*</, "", target)
    sub(/>$/, "", target)
    if (branch ~ /^call/ && origin(target) == "worker_run") event("run")
    else if (branch !~ /^jmp +[0-9a-f]+ <worker_tls_entry\+0x[0-9a-f]+>$/) fail(branch)
    branch = ""
}
BEGIN {
    split("inc set dec attach run detach done ret", order)
    step = 1
    calls["thread_set_fsbase"] = "set"
    calls["stack_exec_backend_tls_attach"] = "attach"
    calls["worker_run"] = "run"
    calls["stack_exec_backend_tls_detach"] = "detach"
    calls["preempt"] = "preempt"
}
/R_X86_64_/ {
    sym = origin($NF)
    if (branch != "") {
        branch = ""
        if (sym in calls) event(calls[sym])
        else fail("call " sym)
    } else if (sym == "__perthread_preempt_cnt") {
        if (insn ~ /^addl +\$0x1,%gs:/) event("inc")
        else if (insn ~ /^subl +\$0x1,%gs:/) event("dec")
        else fail(insn)
    }
    next
}
/^ *[0-9a-f]+:\t/ {
    if (branch != "") local_branch()
    insn = $0
    sub(/^ *[0-9a-f]+:\t/, "", insn)
    sub(/[ \t]*(#.*)?$/, "", insn)
    ret = insn ~ /^(repz? +)?ret/
    if (last == "done" && !ret && insn ~ /\(|^(call|j[a-z]+) /)
        fail(insn " after the done store")
    if (insn ~ /^(call|jmp) /) branch = insn
    else if (insn ~ /^movl +\$0x1,.*\)$/) event("done")
    else if (ret) event("ret")
}
END {
    if (failed) exit 1
    if (branch != "") local_branch()
    if (last != "ret") fail("missing " order[step])
    print "STATIC: worker_tls_entry order: preempt_cnt+1, thread_set_fsbase, preempt_cnt-1, " \
          "attach, worker_run, detach, done store, ret"
}
