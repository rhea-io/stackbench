/*
 * SIMULATED: the production socket-layer kern.c (event loop, batching,
 * return and event dispatch) with per-object pools. The dataplane is the
 * real kern_sys_bpoll()/kern_sys_bcall() from sim_syscall.c.
 */
#include "../sockets/kern.c"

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
    if (m == &ix_send_buf_pool)
        return SND_BUF_SIZE;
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

int mempool_create_datastore(struct mempool_datastore *m, int nr_elems, size_t elem_len,
                             int nostraddle, int chunk_size, const char *prettyname)
{
    return 0;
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
