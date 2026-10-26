/* Run the existing owner lifecycle/concurrency fixture with both scheduling
 * capabilities. Network operations remain the explicit test double in fake.c;
 * owner.c and the executor are the production implementations. */
#define main owner_fixture_main
#include "fake.c"
#undef main

static int busy_poll;
static _Atomic unsigned healthy_batches, active_batches;
static _Atomic unsigned healthy_yields, active_yields, failed_yields;
static _Thread_local int last_poll = -1;
static _Thread_local int has_polled;

unsigned __real_stack_worker_capabilities(void);
unsigned __wrap_stack_worker_capabilities(void)
{
    unsigned caps = __real_stack_worker_capabilities();
    return busy_poll ? caps | STACK_WORKER_BUSY_POLL : caps & ~STACK_WORKER_BUSY_POLL;
}

int __real_mux_epoll_wait(int, struct epoll_event *, int, int);
int __wrap_mux_epoll_wait(int fd, struct epoll_event *events, int max, int timeout)
{
    int rc = __real_mux_epoll_wait(fd, events, max, timeout);
    last_poll = rc;
    has_polled = 1;
    if (rc >= 0) atomic_fetch_add(&healthy_batches, 1);
    if (rc > 0) atomic_fetch_add(&active_batches, 1);
    return rc;
}

void __real_stack_worker_yield(void);
void __wrap_stack_worker_yield(void)
{
    if (stack_worker_active()) {
        if (last_poll >= 0) atomic_fetch_add(&healthy_yields, 1);
        if (last_poll > 0) atomic_fetch_add(&active_yields, 1);
        if (has_polled && last_poll < 0) atomic_fetch_add(&failed_yields, 1);
    }
    __real_stack_worker_yield();
}

int main(int argc, char **argv)
{
    assert(argc == 2);
    assert(!strcmp(argv[1], "busy") || !strcmp(argv[1], "yield"));
    busy_poll = !strcmp(argv[1], "busy");
    int rc = owner_fixture_main(argc, argv);
    assert(!rc && atomic_load(&healthy_batches) && atomic_load(&active_batches));
    if (busy_poll) {
        assert(!atomic_load(&healthy_yields));
        assert(!atomic_load(&active_yields));
    } else {
        assert(atomic_load(&healthy_yields));
        assert(atomic_load(&active_yields));
    }
    /* A failed poller must still yield while serving shutdown commands. */
    assert(atomic_load(&failed_yields));
    printf("PASS owner scheduling: busy=%d healthy_batches=%u active_batches=%u "
           "healthy_yields=%u active_yields=%u failed_yields=%u\n", busy_poll,
           atomic_load(&healthy_batches), atomic_load(&active_batches),
           atomic_load(&healthy_yields), atomic_load(&active_yields), atomic_load(&failed_yields));
    return 0;
}
