/* Preloaded into mtd by epoll_uring_loopback.py: io_uring_queue_init gets $MTD_TEST_SQ_ENTRIES
 * entries instead of mtd's RING_SIZE, so a few connections fill the submission queue. */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <stdio.h>
#include <stdlib.h>

struct io_uring;

int io_uring_queue_init(unsigned entries, struct io_uring *ring, unsigned flags) {
    static int (*real)(unsigned, struct io_uring *, unsigned);
    if (!real)
        real = (int (*)(unsigned, struct io_uring *, unsigned))dlsym(RTLD_NEXT, "io_uring_queue_init");
    const char *value = getenv("MTD_TEST_SQ_ENTRIES");
    int sq_entries = value ? atoi(value) : 0;
    if (!real || sq_entries <= 0 || (unsigned)sq_entries > entries) {
        fprintf(stderr, "ring_preload: io_uring_queue_init(%u) with MTD_TEST_SQ_ENTRIES %s\n", entries,
                value ? value : "unset");
        abort();
    }
    return real(sq_entries, ring, flags);
}
