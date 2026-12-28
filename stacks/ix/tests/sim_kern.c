/*
 * Copyright (c) 2025-2026 Minhu Wang
 * SPDX-License-Identifier: MIT
 *
 * SIMULATED: the production socket-layer kern.c (event loop, batching,
 * return and event dispatch) with per-object pools. The dataplane is the
 * real kern_sys_bpoll()/kern_sys_bcall() from sim_syscall.c.
 */
#include "../sockets/kern.c"

/* The checks of the tests stay on where the code under test has no assertions. */
#undef NDEBUG
#include <assert.h>

#include "sim.h"

static long sim_sock_objects;

static size_t pool_size(struct mempool *m)
{
    if (m == &ix_socket_pool)
        return sizeof(struct socket);
    if (m == &ix_epoll_pool)
        return sizeof(struct epoll);
    if (m == &ix_epoll_socket_pool)
        return sizeof(struct epoll_socket);
    if (m == &ix_sock_buf_pool)
        return sizeof(struct sock_buf);
    if (m == &ix_ip_tuple_pool)
        return sizeof(struct ip_tuple);
    if (m == &ix_socket_pending_pool)
        return sizeof(struct socket_pending);
    abort();
}

void *sim_sock_mempool_alloc(struct mempool *m)
{
    size_t size = (pool_size(m) + 63) & ~(size_t) 63;
    void *object = aligned_alloc(64, size);

    assert(object);
    /* Like fresh hugepage memory. */
    memset(object, 0, size);
    sim_sock_objects++;
    return object;
}

void sim_sock_mempool_free(struct mempool *m, void *ptr)
{
    (void) pool_size(m);
    assert(ptr && sim_sock_objects > 0);
    sim_sock_objects--;
    free(ptr);
}

long sim_socket_allocs(void)
{
    return sim_sock_objects;
}

/* The send_buf datastore as ix_enable() created it; the rings it hands
 * out, each its own allocation of exactly elem_len bytes. */
static struct sim_datastore send_rings;
static long send_rings_taken;

void sim_send_rings(struct sim_datastore *ds, long *taken)
{
    *ds = send_rings;
    *taken = send_rings_taken;
}

int mempool_create_datastore(struct mempool_datastore *m, int nr_elems, size_t elem_len,
                             int nostraddle, int chunk_size, const char *prettyname)
{
    if (m == &ix_send_buf_datastore) {
        assert(!send_rings.created);
        send_rings = (struct sim_datastore) { 1, nr_elems, elem_len, chunk_size };
    }
    return 0;
}

/* The real one hands out its nr_elems elements, then NULL (sockets/mempool.c,
 * tests/send_pool.c). */
void *mempool_datastore_alloc(struct mempool_datastore *mds)
{
    void *ring;

    /* A ring is SND_BUF_SIZE bytes: send_buffer stays what ix_enable() saw. */
    assert(mds == &ix_send_buf_datastore && send_rings.created && send_rings.elem_len == SND_BUF_SIZE);
    if (send_rings_taken == send_rings.nr_elems)
        return NULL;
    ring = malloc(send_rings.elem_len);
    assert(ring);
    send_rings_taken++;
    sim_sock_objects++;
    return ring;
}

void mempool_datastore_free(struct mempool_datastore *mds, void *ptr)
{
    assert(mds == &ix_send_buf_datastore && ptr && send_rings_taken > 0 && sim_sock_objects > 0);
    send_rings_taken--;
    sim_sock_objects--;
    free(ptr);
}

int mempool_create(struct mempool *m, struct mempool_datastore *mds)
{
    return 0;
}

void sim_socket_init(void)
{
    size_t fds_len = sizeof(struct ix_file_handle) * CORE_MAX_SOCKS * MAX_CORES;
    int i;

    fds = mmap(NULL, fds_len, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    assert(fds != MAP_FAILED);
    /* Every CPU's bitmap, as ix_init_global() maps them. */
    for (i = 0; i < MAX_CORES; i++) {
        fds_bitmap[i] = calloc(BITMAP_LONG_SIZE(CORE_MAX_SOCKS), sizeof(unsigned long));
        assert(fds_bitmap[i]);
    }

    /* The real global and per-thread setup, minus EAL and hugepages. */
    assert(ix_enable() == 0);
    uarr = sys_baddr();
    ix_set_coreid(sys_coreid());
    assert(uarr && coreid == 0);
    karr = malloc(sizeof(struct bsys_arr) + sizeof(struct bsys_desc) * 64);
    assert(karr);
    karr->len = 0;
    karr->max_len = 64;
}
