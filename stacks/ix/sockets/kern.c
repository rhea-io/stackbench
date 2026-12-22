
#include <asm/prctl.h>
#include <assert.h>
#include <inttypes.h>
#include <math.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/mman.h>
#include <sys/queue.h>
#include <sys/syscall.h>

#include <ix/atomic.h>
#include <ix/syscall.h>
#include <ix/types.h>
#include <ix/bitmap.h>
#include <ix/ix_tp.h>
#include <unistd.h>

#include "internal.h"
#include "bsyscall.h"
#include "log.h"
#include "mempool.h"
#include "events.h"

static __thread struct bsys_arr *uarr;
/* Events in uarr already handled, and whether a loop is handling them. */
static __thread unsigned long uarr_done;
static __thread bool uarr_dispatching;
__thread int coreid;
__thread struct bsys_arr *karr;

static struct mempool_datastore ix_socket_datastore;
static struct mempool_datastore ix_epoll_datastore;
static struct mempool_datastore ix_epoll_socket_datastore;
static struct mempool_datastore ix_sock_buf_datastore;
static struct mempool_datastore ix_ip_tuple_datastore;
struct mempool_datastore ix_send_buf_datastore;
static struct mempool_datastore ix_socket_pending_datastore;

__thread struct mempool ix_socket_pool;
__thread struct mempool ix_epoll_pool;
__thread struct mempool ix_epoll_socket_pool;
__thread struct mempool ix_sock_buf_pool;
__thread struct mempool ix_ip_tuple_pool;
__thread struct mempool ix_socket_pending_pool;


void ix_handle_return(struct bsys_ret * r) {
    int fd;
    struct socket* s;
    int ret;

    if (r->sysnr == KSYS_TCP_REJECT) {
        return;
    }

    fd = r->cookie;

    if (r->sysnr != KSYS_TCP_CLOSE && r->sysnr != KSYS_TCP_SENDV && r->sysnr != KSYS_TCP_CONNECT) {
        if ((ret = ix_fd_slookup(fd, &s, 0)) || !s) {
            log_debug("bad smell, dp %d gives a invalid cookie %d \n", r->sysnr, fd);
            return;
        }
    }

    switch(r->sysnr) {
    case KSYS_UDP_SEND:
        on_udp_send_return(s, r->ret);
        break;
    case KSYS_UDP_SENDV:
        on_udp_sendv_return(s, r->ret);
        break;
    case KSYS_UDP_RECV_DONE:
        on_udp_recv_done_return(s, r->ret);
        break;
    case KSYS_TCP_CONNECT:
        /* Also to a descriptor closed while its connect was pending, which
         * stays released, never reused, until this return; but only to the
         * socket whose connect it is. */
        if ((ret = ix_fd_slookup(fd, &s, 1))) {
            return;
        }
        if (s->type != SOCK_CONNECTION || !(s->data.conn.flags & CONN_CONNECT_PENDING)) {
            log_debug("bad smell, dp gives a connect return to fd %d without a pending connect\n", fd);
            break;
        }
        if (on_tcp_connect_return(fd, s, r->ret)) {
            return; /* The return released fd and freed s. */
        }
        break;
    case KSYS_TCP_ACCEPT:
        on_tcp_accept_return(s, r->ret);
        break;
    case KSYS_TCP_SEND:
        on_tcp_send_return(s, r->ret);
        break;
    case KSYS_TCP_SENDV:
        if ((ret = ix_fd_slookup(fd, &s, 1))) {
            return;
        }
        on_tcp_sendv_return(s, r->ret);
        break;
    case KSYS_TCP_RECV_DONE:
        on_tcp_recv_done_return(s, r->ret);
        break;
    case KSYS_TCP_CLOSE:
        if ((ret = ix_fd_slookup(fd, &s, 1))) {
            return;
        }
        on_tcp_close_return(fd, s, r->ret);
        return; /* The close return released and freed s. */
    case KSYS_TCP_LISTEN:
        on_tcp_listen_return(fd, s, r->ret);
        break;
    case KSYS_TCP_SHUTDOWN:
        on_tcp_shutdown_return(s, r->ret);
        break;
    }

    ix_fd_srelease(s);
}

void ix_handle_event(struct bsys_desc* d) {
    log_debug("handle event %d\n", d->sysnr);
    switch (d->sysnr) {
    case USYS_UDP_RECV:
        on_udp_recv((void *) d->arga, d->argb, (struct ip_tuple*) d->argc);
        break;
    case USYS_UDP_SENT:
        on_udp_sent(d->arga);
        break;
    case USYS_TCP_CONNECTED:
        on_tcp_connected(d->arga, d->argb, d->argc, (struct ip_tuple*) d->argd);
        break;
    case USYS_TCP_KNOCK:
        on_tcp_knock(d->arga, d->argb, (struct ip_tuple *) d->argc);
        break;
    case USYS_TCP_RECV:
        on_tcp_recv(d->arga, d->argb, (void *) d->argc, d->argd);
        break;
    case USYS_TCP_SENT:
        on_tcp_sent(d->arga, d->argb, d->argc);
        break;
    case USYS_TCP_DEAD:
        on_tcp_dead(d->arga, d->argb, d->argc);
        break;
    case USYS_TIMER:
        on_timer_event(d->arga);
        break;
    }

};

/*
 * Handles the events in uarr not handled yet. sys_bcall() appends the
 * events of the commands it runs (an accept replays what arrived before
 * it) and the next sys_bpoll() discards them. A flush inside the loop
 * leaves its events to that loop, which rereads uarr->len.
 */
static void ix_handle_events(void) {
    unsigned long i;

    if (uarr_dispatching)
        return;

    uarr_dispatching = true;
    for (i = uarr_done; i < uarr->len; i++) {
        ix_handle_event(&uarr->descs[i]);
    }
    uarr_done = i;
    uarr_dispatching = false;
}

#define WRAP_LENGTH(a, b, c) ((a) <= (b) ? ((b) - (a)) : ((c) - ((a) - (b))))

void ix_issue_write(struct socket* s) {
    assert(s->data.conn.pending_send == false);
    assert(s->data.conn.send_buf_len > 0);
    // log_warn("issue writes on %p, start: %d, off: %d, len: %d \n", s, s->data.conn.send_buf_start, s->data.conn.send_buf_off, s->data.conn.send_buf_len);
#if defined (TRACEPOINT_ENABLED)
    if (lttng_ust_tracepoint_enabled(ix, issue_write)) {
        lttng_ust_do_tracepoint(ix, issue_write, 1);
    }
#endif

    if (s->data.conn.send_buf_start >= ((s->data.conn.send_buf_off + s->data.conn.send_buf_len) % SND_BUF_SIZE)) {
        s->data.conn.send_entry[0].base = s->data.conn.send_buffer + s->data.conn.send_buf_start;
        s->data.conn.send_entry[0].len = SND_BUF_SIZE - s->data.conn.send_buf_start;

        s->data.conn.send_entry[1].base = s->data.conn.send_buffer;
        s->data.conn.send_entry[1].len = (s->data.conn.send_buf_off + s->data.conn.send_buf_len) % SND_BUF_SIZE;
        s->data.conn.pending_send = true;
        socket_unlock(s);
        ix_tcp_sendv(s->data.conn.handle, (struct sg_entry*) &s->data.conn.send_entry, 2);
    } else {
        s->data.conn.send_entry[0].base = s->data.conn.send_buffer + s->data.conn.send_buf_start;
        s->data.conn.send_entry[0].len = s->data.conn.send_buf_len - WRAP_LENGTH(s->data.conn.send_buf_off, s->data.conn.send_buf_start, SND_BUF_SIZE);
        s->data.conn.pending_send = true;
        socket_unlock(s);
        ix_tcp_sendv(s->data.conn.handle, (struct sg_entry*) &s->data.conn.send_entry, 1);
    }

}

/* Reissue write half-closes whose FIN could not be queued, once per pass.
 * Also issue the closes of connections closed before their connect
 * returned: that return could not queue them. */
static void ix_issue_shutdowns() {
    struct socket* s;
    int n = 0;

    /* A failed reissue rejoins the tail; take only the sockets listed now. */
    TAILQ_FOREACH(s, &shutdown_chain[coreid], entry) {
        n++;
    }

    while (n-- > 0 && (s = TAILQ_FIRST(&shutdown_chain[coreid])) != NULL) {
        TAILQ_REMOVE(&shutdown_chain[coreid], s, entry);
        s->entry.tqe_prev = NULL;
        if (s->data.conn.flags & CONN_CLOSE_QUEUED) {
            /* Its return releases the descriptor; SO_LINGER resets. */
            ix_tcp_close(s->data.conn.handle, (s->flags & SOF_LINGER) ? 1 : 0);
            continue;
        }
        s->data.conn.flags &= ~CONN_TX_SHUT_RETRY;
        ix_tcp_shutdown(s->data.conn.handle);
    }
}

void ix_issue_writes() {
    struct socket* s;
    int nentry = 0;
    TAILQ_FOREACH(s, &active_chain[coreid], entry) {
        socket_lock(s);

        if (s->data.conn.pending_send) {
            socket_unlock(s);
            continue;
        }

        assert(s->data.conn.send_buf_len > 0);
        ix_issue_write(s);
    }
}

void ix_flush() {
    int i;
	int ret;

	ret = sys_bcall(karr->descs, karr->len);
	if (ret) {
		printf("libix: encountered a fatal memory fault\n");
		exit(-1);
	}

    for (i = 0; i < karr->len; i++) {
        ix_handle_return((struct bsys_ret *) &karr->descs[i]);
    }

	karr->len = 0;

    /* As after sys_bpoll(): the returns, then the events. */
    ix_handle_events();
}

/**
 * ix_poll - flush pending commands and check for new commands
 *
 * Returns the number of new commands received.
 */
void ix_poll(void)
{
	int i, ret;

	ret = sys_bpoll(karr->descs, karr->len);
    /* sys_bpoll() restarted uarr. */
    uarr_done = 0;

	if (ret) {
		printf("libix: encountered a fatal memory fault\n");
		exit(-1);
	}

    for (i = 0; i < karr->len; i++) {
        ix_handle_return((struct bsys_ret *) &karr->descs[i]);
    }

	karr->len = 0;
}

void ix_loop() {
    if (!TAILQ_EMPTY(&shutdown_chain[coreid]))
        ix_issue_shutdowns();
    ix_issue_writes();
    if (karr->len)
        log_debug("start poll ix, send %lu syscalls\n", karr->len);

    ix_poll();
    if (uarr->len)
        log_debug("poll ix end, get %lu usercalls\n", uarr->len);

    ix_handle_events();
}

int ix_enable() {
    int ret;
    int i;
    int num_flows;

    for (i = 0; i < MAX_CORES; i++) {
        TAILQ_INIT(&listen_chain[i]);
        TAILQ_INIT(&active_chain[i]);
        TAILQ_INIT(&shutdown_chain[i]);
    }

    num_flows = (int)pow(2, ceil(log2(max(CFG.maximum_flow, CFG.num_cpus * 2 * MEMPOOL_DEFAULT_CHUNKSIZE))));

    if (SND_BUF_SIZE < 65536) {
        num_flows = num_flows * 2;
    }

    log_info("prepare resource available for %d flows, requested %d flows, %d send rings of %d bytes\n",
            num_flows, CFG.maximum_flow, CFG.maximum_flow, SND_BUF_SIZE);

    if ((ret = mempool_create_datastore(&ix_socket_datastore, 65536, sizeof(struct socket), 0, 2 * MEMPOOL_DEFAULT_CHUNKSIZE, "socket")))
        panic("fail to create ix_socket_datastore datastore");

    if ((ret = mempool_create_datastore(&ix_epoll_datastore, 256, sizeof(struct epoll), 0, MEMPOOL_DEFAULT_CHUNKSIZE, "epoll")))
        panic("fail to create ix_epoll_datastore datastore");

    if ((ret = mempool_create_datastore(&ix_epoll_socket_datastore, 65536, sizeof(struct epoll_socket), 0, 2 * MEMPOOL_DEFAULT_CHUNKSIZE, "epoll_socket")))
        panic("fail to create ix_epoll_socket_datastore datastore");

    if ((ret = mempool_create_datastore(&ix_sock_buf_datastore, align_up(CFG.sock_bufs, 2 * MEMPOOL_DEFAULT_CHUNKSIZE), sizeof(struct sock_buf), 0, 2 * MEMPOOL_DEFAULT_CHUNKSIZE, "sock_buf")))
        panic("fail to create ix_sock_buf_datastore datastore");

    if ((ret = mempool_create_datastore(&ix_ip_tuple_datastore, 65536, sizeof(struct ip_tuple), 0, 2 * MEMPOOL_DEFAULT_CHUNKSIZE, "ip_tuple")))
        panic("fail to create ix_ip_tuple_datastore datastore");

    /* One send ring per flow, in chunks of one, which every thread takes
     * from the datastore itself (mempool_datastore_alloc()): a per-thread
     * cache would keep rings one thread freed from the others. */
    if ((ret = mempool_create_datastore(&ix_send_buf_datastore, CFG.maximum_flow, SND_BUF_SIZE, 0, 1, "send_buf")))
        panic("fail to create ix_send_buf_datastore datastore");

    if ((ret = mempool_create_datastore(&ix_socket_pending_datastore, num_flows, sizeof(struct socket_pending), 0, 2 * MEMPOOL_DEFAULT_CHUNKSIZE, "socket_pending")))
        panic("fail to create ix_socket_pending_datastore datastore");

    /* What IX runs with: it has ended where a ring (dp/core/dpdk.c
     * dpdk_check_queues()) or a pool is not as configured. */
    log_info("resources: per CPU an RX ring of %d and a TX ring of %d descriptors, LRO off; %d packet buffers of %d bytes, "
            "%d pbufs, %d tcp_segs, %d sock_bufs; per connection %d bytes to receive and %d to send\n",
            CFG.rx_descriptor, CFG.tx_descriptor, CFG.packet_buffers, CFG.packet_buffer_size, CFG.pbufs, CFG.tcp_segs,
            CFG.sock_bufs, CFG.recv_buffer, CFG.send_buffer);

    return ret;
}

#if defined (NO_DUNE)
int ix_init_thread(int batch_depth, int index)
#else
int ix_init_thread(int batch_depth)
#endif
{
    uint64_t gs_base = sys_query_gsbase(index);

#if defined (NO_DUNE)
    if (!gs_base)
        return -EINVAL;
    log_is_early_boot = false;
    if (gs_base) {
        syscall(SYS_arch_prctl, ARCH_SET_GS, gs_base);
        set_percpu_offset((void*) gs_base);
        log_info("update gs to %lx\n", gs_base);
        kern_sys_register_thread();
    }
#endif

    uarr = sys_baddr();
    ix_set_coreid(sys_coreid());

    log_info("let's init IX on %d\n", coreid);

	if (!uarr)
		return -EFAULT;

	karr = malloc(sizeof(struct bsys_arr) +
		      sizeof(struct bsys_desc) * batch_depth);
	if (!karr)
		return -ENOMEM;

	karr->len = 0;
	karr->max_len = batch_depth;

    if ((mempool_create(&ix_socket_pool, &ix_socket_datastore))) {
        panic("fail to create ix_socket_pool");
    }

    if ((mempool_create(&ix_epoll_pool, &ix_epoll_datastore))) {
        panic("fail to create ix_epoll_pool");
    }

    if ((mempool_create(&ix_epoll_socket_pool, &ix_epoll_socket_datastore))) {
        panic("fail to create ix_epoll_socket_pool");
    }

    if ((mempool_create(&ix_sock_buf_pool, &ix_sock_buf_datastore))) {
        panic("fail to create ix_sock_buf_pool");
    }

    if ((mempool_create(&ix_ip_tuple_pool, &ix_ip_tuple_datastore))) {
        panic("fail to create ix_ip_tuple_pool");
    }

    if ((mempool_create(&ix_socket_pending_pool, &ix_socket_pending_datastore))) {
        panic("fail to create ix_socket_pending_pool");
    }

    return 0;
}

/* This thread's descriptors that are closed but not yet released: a
 * connection whose close waits for the peer to acknowledge its data
 * (on_tcp_sent issues it), or a native close whose return is outstanding. */
static int ix_closing(void) {
    int i, n = 0;

    for (i = 0; i < CORE_MAX_SOCKS; i++) {
        if (bitmap_test(fds_bitmap[coreid], i) && fds[i + coreid * CORE_MAX_SOCKS].type == FD_RELEASED)
            n++;
    }
    return n;
}

int ix_close_wait(long timeout_ms) {
    struct timespec now, end;
    int closing;

    if (!karr)
        return -EINVAL;

    clock_gettime(CLOCK_MONOTONIC, &end);
    end.tv_sec += timeout_ms / 1000;
    end.tv_nsec += (timeout_ms % 1000) * 1000000;
    if (end.tv_nsec >= 1000000000) {
        end.tv_sec++;
        end.tv_nsec -= 1000000000;
    }

    while ((closing = ix_closing()) > 0) {
        clock_gettime(CLOCK_MONOTONIC, &now);
        if (now.tv_sec > end.tv_sec || (now.tv_sec == end.tv_sec && now.tv_nsec >= end.tv_nsec)) {
            log_err("%d closed descriptors of CPU %d are still open after %ld ms\n", closing, coreid, timeout_ms);
            return -ETIMEDOUT;
        }
        ix_loop();
    }
    /* Submit commands queued by the last event callbacks. */
    ix_flush();
    return 0;
}

void ix_fini() {
    if (!karr)
        return;
    log_info("finish IX processing.\n");
    ix_loop();
    /* Submit commands queued by the final event callbacks. */
    ix_flush();
}

int ix_init_global(int argc, char *argv[]) {
    sys_init_ix(argc, argv);

    size_t fds_len = sizeof(struct ix_file_handle) * CORE_MAX_SOCKS * MAX_CORES;
    size_t bitmap_len = sizeof(unsigned long) * BITMAP_LONG_SIZE(CORE_MAX_SOCKS);
    unsigned long *bitmaps;

    fds = mmap(NULL, fds_len, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS | MAP_HUGETLB, -1, 0);
    if (fds == MAP_FAILED)
        panic("unable to map the descriptor table (%zu bytes of hugepages): %s\n", fds_len, strerror(errno));

    /* One mapping for every CPU's bitmap: each is 4 KiB, which a mapping of
     * its own would round up to a whole hugepage. */
    bitmaps = mmap(NULL, bitmap_len * MAX_CORES, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS | MAP_HUGETLB, -1, 0);
    if (bitmaps == MAP_FAILED)
        panic("unable to map the descriptor bitmaps (%zu bytes of hugepages): %s\n", bitmap_len * MAX_CORES, strerror(errno));
    for (int i = 0; i < MAX_CORES; i++) {
        fds_bitmap[i] = bitmaps + i * BITMAP_LONG_SIZE(CORE_MAX_SOCKS);
    }

    ix_enable();
    return 0;
}
