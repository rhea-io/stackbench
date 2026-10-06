/* Keep native runtime headers out of C++ (their atomics use C syntax). */
#include <socket_mux.h>
#include <runtime/thread.h>
#include <runtime/timer.h>

int masstree_preempt_begin(void)
{
    int active = mux_caladan_in_runtime();
    if (active) preempt_disable();
    return active;
}
void masstree_preempt_end(int active)
{
    if (active) preempt_enable();
}
int masstree_spawn(void (*fn)(void *), void *arg)
{
    return thread_spawn(fn, arg);
}
void masstree_runtime_park(void)
{
    /* Returning the runtime main task exits the entire process. Only the
     * native controller exits, after every application worker has finished. */
    for (;;) timer_sleep(1000000);
}
void masstree_yield(void) { thread_yield(); }
