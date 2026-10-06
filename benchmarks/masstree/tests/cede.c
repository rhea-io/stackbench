/* Force a real signal-driven migration, using the runtime's syscall fixture. */
#include <signal.h>
#include "../../../stacks/caladan/runtime/defs.h"
#include <runtime/runtime.h>
extern void mock_hold_grants(bool hold);
extern void mock_verify_grants(void);

void masstree_test_cede(void)
{
    while (runtime_active_cores() != 2) thread_yield();
    unsigned int before = get_current_affinity();
    mock_hold_grants(true);
    preempt_disable();
    struct kthread *k = myk();
    store_release(&k->q_ptrs->cede_gen, k->q_ptrs->curr_grant_gen);
    if (raise(SIGUSR1)) abort();
    preempt_enable();
    if (get_current_affinity() == before) abort();
    mock_hold_grants(false);
    mock_verify_grants();
}

int masstree_test_preempt_enabled(void) { return preempt_enabled(); }
