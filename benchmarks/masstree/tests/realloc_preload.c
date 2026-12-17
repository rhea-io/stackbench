/* Preloaded into mtd by epoll_uring_loopback.py: every realloc moves the block and fills the old one
 * with junk before freeing it, so a send still reading the old block delivers junk. */
#define _GNU_SOURCE
#include <malloc.h>
#include <stdlib.h>
#include <string.h>

void *realloc(void *old, size_t size) {
    void *p = malloc(size);
    if (!p || !old)
        return p;
    size_t n = malloc_usable_size(old);
    memcpy(p, old, n < size ? n : size);
    memset(old, 0x5a, n);
    free(old);
    return p;
}
