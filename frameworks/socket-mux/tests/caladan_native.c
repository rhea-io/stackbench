/* Real scheduler/timers with the runtime's mock IOKernel/KSCHED boundary.
 * No live network, privileged device, full shim, or external attachment. */
#include "socket_mux.h"
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <runtime/runtime.h>
#include "runtime/defs.h"

#define CHECK(c) do { if (!(c)) { \
    fprintf(stderr, "mux native check failed: %s\n", #c); abort(); \
} } while (0)
extern void mock_hold_grants(bool hold);
static unsigned int completed;

static void worker_task(void *arg)
{
    unsigned int index = (uintptr_t)arg;
    struct caladan_thread_initializer ti = {index};
    CHECK(mux_thread_init(&ti) == 0);
    int ep = mux_epoll_create1(0);
    CHECK(ep >= 0);
    for (int i = 0; i < 8; i++) {
        int error;
        if (index & 1) {
            CHECK(mux_close(-1) == -1);
            error = EBADF;
        } else {
            CHECK(mux_socket(AF_INET6, SOCK_STREAM, 0) == -1);
            error = EAFNOSUPPORT;
        }
        thread_yield();
        CHECK(mux_errno() == error);
        struct epoll_event event;
        CHECK(mux_epoll_wait(ep, &event, 1, 1) == 0);
        CHECK(mux_errno() == error);
        CHECK(mux_getcpu_index() == (int)index);
    }
    CHECK(mux_caladan_worker_fini() == 0);
    __atomic_add_fetch(&completed, 1, __ATOMIC_RELEASE);
}
static void runtime_main(void *unused)
{
    (void)unused;
    CHECK(mux_caladan_in_runtime());
    struct caladan_thread_initializer ti = {1000};
    CHECK(mux_thread_init(&ti) == 0);
    int owned = mux_socket(AF_INET, SOCK_STREAM, 0);
    CHECK(owned >= 0);
    CHECK(mux_close(-1) == -1 && mux_errno() == EBADF);
    while (runtime_active_cores() != 2) thread_yield();
    unsigned int before = get_current_affinity();
    mock_hold_grants(true);
    preempt_disable();
    struct kthread *k = myk();
    store_release(&k->q_ptrs->cede_gen, k->q_ptrs->curr_grant_gen);
    CHECK(raise(SIGUSR1) == 0);
    preempt_enable();
    CHECK(get_current_affinity() != before);
    mock_hold_grants(false);
    CHECK(mux_errno() == EBADF && mux_getcpu_index() == 1000);
    CHECK(mux_close(owned) == 0);
    for (uintptr_t i = 0; i < 64; i++)
        CHECK(thread_spawn(worker_task, (void *)i) == 0);
    while (__atomic_load_n(&completed, __ATOMIC_ACQUIRE) != 64)
        thread_yield();
    CHECK(mux_errno() == EBADF);
    CHECK(mux_caladan_worker_fini() == 0);
    puts("mux native: PASS (64 workers/2 kthreads, error isolation, migration, timer parking; mocked devices)");
}
int main(int argc, char **argv)
{
    if (argc != 2) return 2;
    CHECK(!mux_caladan_in_runtime());
    CHECK(mux_socket(AF_INET, SOCK_STREAM, 0) == -1 && mux_errno() == EPERM);
    char *args[] = {"--config", argv[1]};
    struct mux_initializer init = {.argc = 2, .argv = args};
    CHECK(mux_init(&init) == 0);
    int ret = mux_caladan_run(runtime_main, NULL);
    fprintf(stderr, "native runtime unexpectedly returned: %d\n", ret);
    return 1;
}
