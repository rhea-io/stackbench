#define _GNU_SOURCE
#include <arpa/inet.h>
#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

/* Stamp storage that fails on demand: the next g_alloc_fail stamp allocations return NULL. */
static unsigned g_alloc_fail;
static unsigned g_alloc_failed;
static void *test_stamp_alloc(size_t n)
{
    if (g_alloc_fail) {
        g_alloc_fail--;
        g_alloc_failed++;
        return NULL;
    }
    return malloc(n);
}
#define MUX_TRACE_STAMP_ALLOC(n) test_stamp_alloc(n)

/* Paused-counter storage that fails on demand (zeroed, as calloc's). */
static unsigned g_pcount_fail;
static void *test_pcount_alloc(size_t n)
{
    if (g_pcount_fail) {
        g_pcount_fail--;
        return NULL;
    }
    return calloc(1, n);
}
#define MUX_TRACE_PCOUNT_ALLOC(n) test_pcount_alloc(n)

/* Included (not linked) so static helpers such as parse_ring_mb() are testable. */
#include "mux_trace.c"

/*
 * The worker's compact ring read back as version-1 slots, as the joiners read it
 * (the header's tid, worker id and cpu filled in, a request's 4-tuple from its CONN record), CONN records left
 * out, so the version-1 assertions check the same fields. expand() appends the records published since its
 * last call to the one buffer (the ring only grows; a new ring starts it over) and returns it, in well under the
 * 2 us idle-coalescing gap the test times; nrec() is the number of expanded records (the version-1 write_idx).
 */
#define EXPAND_MAX 65536U
static union sb_trace_rec g_expanded[EXPAND_MAX];
static uint64_t g_nexpanded, g_expand_off;
static const struct sb_ring_header *g_expand_hdr;
static uint32_t conn_ip[2][65536];
static uint16_t conn_port[2][65536];

static const union sb_trace_rec *expand(const struct sb_ring_header *hdr)
{
    const struct sb_ring2_hdr_tail *tail = (const struct sb_ring2_hdr_tail *)hdr->reserved;
    const uint8_t *area = (const uint8_t *)hdr + sizeof(*hdr);
    uint64_t end = __atomic_load_n(&hdr->write_idx, __ATOMIC_ACQUIRE);

    assert(hdr->version == SB_RING_VERSION_COMPACT || hdr->version == SB_RING_VERSION_FRAMED);
    if (hdr != g_expand_hdr) {
        memset(g_expanded, 0, sizeof(g_expanded));
        g_nexpanded = g_expand_off = 0;
        g_expand_hdr = hdr;
    }
    uint64_t off = g_expand_off, n = g_nexpanded;
    while (off < end) {
        const uint8_t *r = area + off;
        uint32_t size = sb_rec2_size(r[0]);
        union sb_trace_rec *o = &g_expanded[n];
        uint16_t cpu = 0;
        uint8_t flags = 0;

        assert(size != 0 && off + size <= end && n < EXPAND_MAX);
        switch (r[0]) {
        case SB_REC_CLOCK_SYNC:
            memcpy(o, r, 64);
            n++;
            break;
        case SB_REC_CONN: {
            const struct sb_rec2_conn *c = (const struct sb_rec2_conn *)r;
            assert(c->conn_id < 65536U);
            conn_ip[0][c->conn_id] = c->cli_ip;
            conn_ip[1][c->conn_id] = c->srv_ip;
            conn_port[0][c->conn_id] = c->cli_port;
            conn_port[1][c->conn_id] = c->srv_port;
            break;
        }
        case SB_REC_IDLE_EDGE: {
            const struct sb_rec2_idle_edge *e = (const struct sb_rec2_idle_edge *)r;
            flags = e->flags;
            cpu = e->cpu;
            o->idle_edge.type = e->type;
            o->idle_edge.layer = e->layer;
            o->idle_edge.state = e->state;
            o->idle_edge.ts = e->ts;
            o->idle_edge.enter_ts = e->enter_ts;
            o->idle_edge.tid = hdr->tid;
            o->idle_edge.port_or_worker = hdr->port_or_worker;
            o->idle_edge.queue_id = hdr->queue_id;
            o->idle_edge.cpu = (flags & SB_REC2_F_CPU) ? cpu : tail->cpu2;
            assert((flags & SB_REC2_F_CPU) || (tail->flags2 & SB_RING2_F_CPU));
            n++;
            break;
        }
        case SB_REC_MUX_REQ:
        case SB_REC_MUX_REQ_FRAMED: {
            const struct sb_rec2_mux_req *m = (const struct sb_rec2_mux_req *)r;
            /* One ring holds one of the two: version 3 the framed records, version 2 the others. */
            assert((r[0] == SB_REC_MUX_REQ_FRAMED) == (hdr->version == SB_RING_VERSION_FRAMED));
            assert(m->conn_id < 65536U);
            o->mux_req.type = m->type;
            o->mux_req.flags = (uint8_t)(m->flags & ~SB_REC2_F_CPU);
            o->mux_req.cpu = (m->flags & SB_REC2_F_CPU) ? m->cpu : tail->cpu2;
            assert((m->flags & SB_REC2_F_CPU) || (tail->flags2 & SB_RING2_F_CPU));
            o->mux_req.tid = hdr->tid;
            o->mux_req.t5_send_exit = m->t5_send_exit;
            o->mux_req.dt3_epoll_ret = m->dt3_epoll_ret;
            o->mux_req.dt4_recv_enter = m->dt4_recv_enter;
            o->mux_req.dt4_recv_exit = m->dt4_recv_exit;
            o->mux_req.dt5_send_enter = m->dt5_send_enter;
            o->mux_req.cli_ip = conn_ip[0][m->conn_id];
            o->mux_req.srv_ip = conn_ip[1][m->conn_id];
            o->mux_req.cli_port = conn_port[0][m->conn_id];
            o->mux_req.srv_port = conn_port[1][m->conn_id];
            o->mux_req.rx_bytes_end = m->rx_bytes_end;
            o->mux_req.tx_bytes_end = m->tx_bytes_end;
            o->mux_req.worker_id = hdr->port_or_worker;
            n++;
            break;
        }
        case SB_REC_TX_SUBMIT: {
            const struct sb_rec2_tx_submit *t = (const struct sb_rec2_tx_submit *)r;
            o->tx_submit.type = t->type;
            o->tx_submit.flags = (uint8_t)(t->flags & ~SB_REC2_F_CPU);
            o->tx_submit.cpu = (t->flags & SB_REC2_F_CPU) ? t->cpu : tail->cpu2;
            o->tx_submit.tid = hdr->tid;
            o->tx_submit.enter_ts = t->enter_ts;
            o->tx_submit.exit_ts = t->exit_ts;
            o->tx_submit.worker_id = hdr->port_or_worker;
            o->tx_submit.submitted = t->submitted;
            n++;
            break;
        }
        default:
            assert(!"record type a compact mux ring never holds");
        }
        off += size;
    }
    g_nexpanded = n;
    g_expand_off = off;
    return g_expanded;
}

static uint64_t nrec(const struct sb_ring_header *hdr)
{
    expand(hdr);
    return g_nexpanded;
}

static void spin_cycles(uint64_t min_cycles)
{
    uint64_t start = mux_trace_rdtsc();
    while (mux_trace_rdtsc() - start < min_cycles) {
        __asm__ __volatile__("" ::: "memory");
    }
}

static struct sb_trace_ctrl *map_ctrl(const char *dir)
{
    char path[512];
    int n = snprintf(path, sizeof(path), "%s/ctrl", dir);
    assert(n > 0 && (size_t)n < sizeof(path));
    int fd = open(path, O_RDWR);
    assert(fd >= 0);
    struct stat st;
    assert(fstat(fd, &st) == 0);
    assert((size_t)st.st_size >= sizeof(struct sb_trace_ctrl));
    void *p = mmap(NULL, sizeof(struct sb_trace_ctrl), PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    close(fd);
    assert(p != MAP_FAILED);
    return (struct sb_trace_ctrl *)p;
}

static void *map_ring(const char *dir, uint32_t wid, size_t *size_out)
{
    char path[512];
    int n = snprintf(path, sizeof(path), "%s/mux_%u_w%u.ring", dir, (unsigned)getpid(), wid);
    assert(n > 0 && (size_t)n < sizeof(path));
    int fd = open(path, O_RDONLY);
    assert(fd >= 0);
    struct stat st;
    assert(fstat(fd, &st) == 0);
    *size_out = (size_t)st.st_size;
    void *p = mmap(NULL, *size_out, PROT_READ, MAP_SHARED, fd, 0);
    close(fd);
    assert(p != MAP_FAILED);
    return p;
}

static void test_wire_layout(void)
{
    assert(sizeof(struct sb_trace_ctrl) == 64);
    assert(sizeof(struct sb_ring_header) == 128);
    assert(sizeof(struct sb_rec_clock_sync) == 64);
    assert(sizeof(struct sb_rec_idle_edge) == 64);
    assert(sizeof(struct sb_rec_mux_req) == 64);
    assert(sizeof(struct sb_rec_tx_submit) == 64);
    assert(sizeof(union sb_trace_rec) == 64);

    /* Exact field offsets for sb_ring_header */
    assert(offsetof(struct sb_ring_header, magic) == 0);
    assert(offsetof(struct sb_ring_header, version) == 4);
    assert(offsetof(struct sb_ring_header, kind) == 8);
    assert(offsetof(struct sb_ring_header, pid) == 12);
    assert(offsetof(struct sb_ring_header, tid) == 16);
    assert(offsetof(struct sb_ring_header, port_or_worker) == 20);
    assert(offsetof(struct sb_ring_header, queue_id) == 24);
    assert(offsetof(struct sb_ring_header, hw_rx_ts) == 28);
    assert(offsetof(struct sb_ring_header, capacity) == 32);
    assert(offsetof(struct sb_ring_header, write_idx) == 40);
    assert(offsetof(struct sb_ring_header, dropped) == 48);
    assert(offsetof(struct sb_ring_header, tsc_hz_hint) == 56);
    assert(offsetof(struct sb_ring_header, driver_name) == 64);
    assert(offsetof(struct sb_ring_header, reserved) == 96);

    /* Exact field offsets for sb_rec_mux_req */
    assert(offsetof(struct sb_rec_mux_req, type) == 0);
    assert(offsetof(struct sb_rec_mux_req, flags) == 1);
    assert(offsetof(struct sb_rec_mux_req, cpu) == 2);
    assert(offsetof(struct sb_rec_mux_req, tid) == 4);
    assert(offsetof(struct sb_rec_mux_req, t5_send_exit) == 8);
    assert(offsetof(struct sb_rec_mux_req, dt3_epoll_ret) == 16);
    assert(offsetof(struct sb_rec_mux_req, dt4_recv_enter) == 20);
    assert(offsetof(struct sb_rec_mux_req, dt4_recv_exit) == 24);
    assert(offsetof(struct sb_rec_mux_req, dt5_send_enter) == 28);
    assert(offsetof(struct sb_rec_mux_req, cli_ip) == 32);
    assert(offsetof(struct sb_rec_mux_req, srv_ip) == 36);
    assert(offsetof(struct sb_rec_mux_req, cli_port) == 40);
    assert(offsetof(struct sb_rec_mux_req, srv_port) == 42);
    assert(offsetof(struct sb_rec_mux_req, rx_bytes_end) == 44);
    assert(offsetof(struct sb_rec_mux_req, tx_bytes_end) == 48);
    assert(offsetof(struct sb_rec_mux_req, rx_len) == 52);
    assert(offsetof(struct sb_rec_mux_req, tx_len) == 56);
    assert(offsetof(struct sb_rec_mux_req, worker_id) == 60);

    /* Exact field offsets for sb_rec_idle_edge */
    assert(offsetof(struct sb_rec_idle_edge, type) == 0);
    assert(offsetof(struct sb_rec_idle_edge, layer) == 1);
    assert(offsetof(struct sb_rec_idle_edge, state) == 2);
    assert(offsetof(struct sb_rec_idle_edge, cpu) == 4);
    assert(offsetof(struct sb_rec_idle_edge, ts) == 8);
    assert(offsetof(struct sb_rec_idle_edge, tid) == 16);
    assert(offsetof(struct sb_rec_idle_edge, port_or_worker) == 20);
    assert(offsetof(struct sb_rec_idle_edge, queue_id) == 24);
    assert(offsetof(struct sb_rec_idle_edge, enter_ts) == 32);
    assert(offsetof(struct sb_rec_idle_edge, pad) == 40);

    /* Exact field offsets for sb_rec_tx_submit */
    assert(offsetof(struct sb_rec_tx_submit, type) == 0);
    assert(offsetof(struct sb_rec_tx_submit, flags) == 1);
    assert(offsetof(struct sb_rec_tx_submit, cpu) == 2);
    assert(offsetof(struct sb_rec_tx_submit, tid) == 4);
    assert(offsetof(struct sb_rec_tx_submit, enter_ts) == 8);
    assert(offsetof(struct sb_rec_tx_submit, exit_ts) == 16);
    assert(offsetof(struct sb_rec_tx_submit, worker_id) == 24);
    assert(offsetof(struct sb_rec_tx_submit, submitted) == 28);
    assert(offsetof(struct sb_rec_tx_submit, pad) == 32);
}

static void test_disabled_without_env(void)
{
    unsetenv("STACKBENCH_TRACE_DIR");
    assert(mux_trace_enabled() == 0);
    assert(mux_trace_worker_init(0, "linux") == NULL);

    setenv("STACKBENCH_TRACE_DIR", "", 1);
    assert(mux_trace_enabled() == 0);
    assert(mux_trace_worker_init(0, "linux") == NULL);
}

static void test_ring_mb_env_and_ceiling(void)
{
    char dir_tmpl[] = "/tmp/mux_trace_ringmb_XXXXXX";
    char *dir = mkdtemp(dir_tmpl);
    assert(dir != NULL);

    setenv("STACKBENCH_TRACE_DIR", dir, 1);

    /* 1. STACKBENCH_MUX_RING_MB overrides STACKBENCH_TRACE_RING_MB. */
    setenv("STACKBENCH_TRACE_RING_MB", "1", 1);
    setenv("STACKBENCH_MUX_RING_MB", "2", 1);
    struct mux_trace_worker *w1 = mux_trace_worker_init(10, "linux");
    assert(w1 != NULL);
    size_t sz1 = 0;
    void *m1 = map_ring(dir, 10, &sz1);
    assert(sz1 == 2ULL * 1024ULL * 1024ULL);
    munmap(m1, sz1);
    mux_trace_worker_fini(w1);

    char path[512];
    snprintf(path, sizeof(path), "%s/mux_%u_w10.ring", dir, (unsigned)getpid());
    unlink(path);

    /* 2. Values > 256 MiB are accepted (256 MiB cap lifted to 4096 MiB). */
    setenv("STACKBENCH_MUX_RING_MB", "260", 1);
    struct mux_trace_worker *w2 = mux_trace_worker_init(11, "linux");
    assert(w2 != NULL);
    size_t sz2 = 0;
    void *m2 = map_ring(dir, 11, &sz2);
    assert(sz2 == 260ULL * 1024ULL * 1024ULL);
    munmap(m2, sz2);
    mux_trace_worker_fini(w2);

    snprintf(path, sizeof(path), "%s/mux_%u_w11.ring", dir, (unsigned)getpid());
    unlink(path);

    /* 3. Parser limits without allocating multi-GiB rings. */
    unsetenv("STACKBENCH_MUX_RING_MB");
    unsetenv("STACKBENCH_TRACE_RING_MB");
    assert(parse_ring_mb() == 16L);
    setenv("STACKBENCH_MUX_RING_MB", "1536", 1);
    assert(parse_ring_mb() == 1536L);
    setenv("STACKBENCH_MUX_RING_MB", "4096", 1);
    assert(parse_ring_mb() == 4096L);
    setenv("STACKBENCH_MUX_RING_MB", "8192", 1);
    assert(parse_ring_mb() == 4096L);
    setenv("STACKBENCH_MUX_RING_MB", "99999999999999999999", 1);
    assert(parse_ring_mb() == 4096L);
    setenv("STACKBENCH_MUX_RING_MB", "1536", 1);
    setenv("STACKBENCH_TRACE_RING_MB", "512", 1);
    assert(parse_ring_mb() == 1536L);
    setenv("STACKBENCH_MUX_RING_MB", "", 1);
    assert(parse_ring_mb() == 512L);
    unsetenv("STACKBENCH_MUX_RING_MB");
    assert(parse_ring_mb() == 512L);
    setenv("STACKBENCH_TRACE_RING_MB", "8192", 1);
    assert(parse_ring_mb() == 4096L);

    snprintf(path, sizeof(path), "%s/ctrl", dir);
    unlink(path);
    rmdir(dir);

    unsetenv("STACKBENCH_MUX_RING_MB");
    unsetenv("STACKBENCH_TRACE_RING_MB");
    unsetenv("STACKBENCH_TRACE_DIR");
}

/* Cut 3: the per-thread CPU cache serves rdtsc + cached CPU only while the
 * thread's affinity is that single CPU, and re-checks after the interval. */
static void test_cpu_cache(void)
{
    cpu_set_t orig, one;
    uint16_t cpu = 0xFFFF;
    assert(sched_getaffinity(0, sizeof(orig), &orig) == 0);
    __atomic_store_n(&cpu_check_interval_tsc, 200000ULL, __ATOMIC_RELAXED);
    memset(&mux_trace_tls_cpu, 0, sizeof(mux_trace_tls_cpu));

    int c0 = sched_getcpu();
    assert(c0 >= 0 && CPU_ISSET(c0, &orig));
    CPU_ZERO(&one);
    CPU_SET(c0, &one);
    assert(sched_setaffinity(0, sizeof(one), &one) == 0);

    uint64_t t = mux_trace_tsc_cpu(&cpu);
    assert(cpu == (uint16_t)c0);
    assert(mux_trace_tls_cpu.pinned == 1 && mux_trace_tls_cpu.cpu == (uint16_t)c0);
    assert(mux_trace_tls_cpu.check_tsc == t + 200000ULL);
    uint64_t check = mux_trace_tls_cpu.check_tsc;
    cpu = 0xFFFF;
    t = mux_trace_tsc_cpu(&cpu);
    assert(t < check && cpu == (uint16_t)c0 && mux_trace_tls_cpu.check_tsc == check);

    int c1 = -1;
    for (int i = 0; i < CPU_SETSIZE; i++) {
        if (i != c0 && CPU_ISSET(i, &orig)) {
            c1 = i;
            break;
        }
    }
    if (c1 >= 0) {
        /* Re-pinned to c1: picked up at the first hook after the deadline. */
        CPU_ZERO(&one);
        CPU_SET(c1, &one);
        assert(sched_setaffinity(0, sizeof(one), &one) == 0);
        while (mux_trace_rdtsc() < check)
            __asm__ __volatile__("" ::: "memory");
        t = mux_trace_tsc_cpu(&cpu);
        assert(cpu == (uint16_t)c1);
        assert(mux_trace_tls_cpu.pinned == 1 && mux_trace_tls_cpu.cpu == (uint16_t)c1);

        /* Several CPUs allowed: not pinned, rdtscp until the next check. */
        assert(sched_setaffinity(0, sizeof(orig), &orig) == 0);
        check = mux_trace_tls_cpu.check_tsc;
        while (mux_trace_rdtsc() < check)
            __asm__ __volatile__("" ::: "memory");
        t = mux_trace_tsc_cpu(&cpu);
        assert(mux_trace_tls_cpu.pinned == 0 && CPU_ISSET(cpu, &orig));
        assert(mux_trace_tls_cpu.check_tsc == t + 200000ULL);
    } else {
        printf("test_cpu_cache: one allowed CPU, re-pin and unpinned cases skipped\n");
    }

    assert(sched_setaffinity(0, sizeof(orig), &orig) == 0);
    memset(&mux_trace_tls_cpu, 0, sizeof(mux_trace_tls_cpu));
    __atomic_store_n(&cpu_check_interval_tsc, 1ULL, __ATOMIC_RELAXED);
}

/* ---------------------------------------------------------------------------
 * Framed workers (mux_trace_request_end / mux_trace_response_end): one record
 * per request with its exact stream offsets and stamps.
 * ------------------------------------------------------------------------ */

struct fx {
    char dir[64];
    uint32_t wid;
    struct mux_trace_worker *w;
    struct sb_trace_ctrl *ctrl;
    void *mem;
    size_t sz;
    const struct sb_ring_header *hdr;
};

static void fx_open(struct fx *f, uint32_t wid)
{
    memset(f, 0, sizeof(*f));
    strcpy(f->dir, "/tmp/mux_trace_framed_XXXXXX");
    assert(mkdtemp(f->dir) != NULL);
    setenv("STACKBENCH_TRACE_DIR", f->dir, 1);
    setenv("STACKBENCH_TRACE_RING_MB", "4", 1);
    f->wid = wid;
    f->w = mux_trace_worker_init(wid, "linux");
    assert(f->w != NULL);
    f->ctrl = map_ctrl(f->dir);
    f->mem = map_ring(f->dir, wid, &f->sz);
    f->hdr = (const struct sb_ring_header *)f->mem;
    mux_trace_on_bind_ip4(f->w, 3, 0x0A000002U, 2117);
}

static void fx_close(struct fx *f)
{
    mux_trace_worker_fini(f->w);
    munmap(f->mem, f->sz);
    g_expand_hdr = NULL; /* the next ring may map at the same address */
    munmap(f->ctrl, sizeof(*f->ctrl));
    char path[512];
    snprintf(path, sizeof(path), "%s/ctrl", f->dir);
    assert(unlink(path) == 0);
    snprintf(path, sizeof(path), "%s/mux_%u_w%u.ring", f->dir, (unsigned)getpid(), f->wid);
    assert(unlink(path) == 0);
    assert(rmdir(f->dir) == 0);
    unsetenv("STACKBENCH_TRACE_DIR");
    unsetenv("STACKBENCH_TRACE_RING_MB");
}

static uint64_t stamp_alloc_fail_of(const struct sb_ring_header *hdr)
{
    return ((const struct sb_ring2_hdr_tail *)hdr->reserved)->stamp_alloc_fail;
}

/* A hook's own rdtsc lies within [lo, hi]; enter is the t_enter it was given. */
struct ev {
    uint64_t enter, lo, hi;
};

static struct ev do_recv(struct mux_trace_worker *w, int fd, ssize_t n)
{
    struct ev e;
    spin_cycles(300);
    e.enter = mux_trace_rdtsc();
    spin_cycles(300);
    e.lo = mux_trace_rdtsc();
    mux_trace_on_recv(w, fd, n, e.enter);
    e.hi = mux_trace_rdtsc();
    return e;
}

static struct ev do_send(struct mux_trace_worker *w, int fd, ssize_t n)
{
    struct ev e;
    spin_cycles(300);
    e.enter = mux_trace_rdtsc();
    spin_cycles(300);
    e.lo = mux_trace_rdtsc();
    mux_trace_on_send(w, fd, n, e.enter);
    e.hi = mux_trace_rdtsc();
    return e;
}

static struct ev do_epoll(struct mux_trace_worker *w)
{
    struct ev e;
    spin_cycles(300);
    e.enter = 0;
    e.lo = mux_trace_rdtsc();
    mux_trace_on_epoll_ret(w, 1);
    e.hi = mux_trace_rdtsc();
    return e;
}

/* The framed records of the ring from expanded record `from` on, in order. */
static uint32_t framed_recs(const struct sb_ring_header *hdr, uint64_t from,
                            const struct sb_rec_mux_req **out, uint32_t max)
{
    const union sb_trace_rec *recs = expand(hdr);
    uint32_t n = 0;
    for (uint64_t i = from; i < g_nexpanded; i++) {
        assert(recs[i].type != SB_REC_MUX_REQ);
        if (recs[i].type == SB_REC_MUX_REQ_FRAMED) {
            assert(n < max);
            out[n++] = &recs[i].mux_req;
        }
    }
    return n;
}

/*
 * A request's record: RX/TX offsets exact, t4 enter of the recv of its first byte (and t3 the epoll return
 * before it, or none), t4 exit of the recv of its last byte, t5 enter of the send of its response's first
 * byte, t5 exit (the anchor) of the send of its last byte.
 */
static void check_rec(const struct sb_rec_mux_req *r, uint32_t rx_end, uint32_t tx_end,
                      const struct ev *first_recv, const struct ev *last_recv, const struct ev *t3,
                      const struct ev *first_send, const struct ev *last_send)
{
    assert(r->type == SB_REC_MUX_REQ_FRAMED);
    assert(r->rx_bytes_end == rx_end);
    assert(r->tx_bytes_end == tx_end);
    uint64_t t5x = r->t5_send_exit;
    assert(t5x >= last_send->lo && t5x <= last_send->hi);
    assert(t5x - r->dt5_send_enter == first_send->enter);
    assert(t5x - r->dt4_recv_enter == first_recv->enter);
    uint64_t t4x = t5x - r->dt4_recv_exit;
    assert(t4x >= last_recv->lo && t4x <= last_recv->hi);
    if (t3) {
        assert(r->flags & SB_MUX_FLAG_T3);
        uint64_t t = t5x - r->dt3_epoll_ret;
        assert(t >= t3->lo && t <= t3->hi);
    } else {
        assert(!(r->flags & SB_MUX_FLAG_T3) && r->dt3_epoll_ret == SB_DELTA_NONE);
    }
}

#define MAXREQ 2048U
static struct ev g_recv[MAXREQ], g_send[MAXREQ];
static uint32_t g_rx_end[MAXREQ], g_tx_end[MAXREQ];
static const struct sb_rec_mux_req *g_out[MAXREQ];

/* k requests (sizes 10 + i % 7) in one recv, each answered (20 + i % 5 bytes) before the next is parsed. */
static void run_batch(struct fx *f, int fd, uint32_t k, uint32_t *rx, uint32_t *tx)
{
    uint32_t bytes = 0;
    for (uint32_t i = 0; i < k; i++)
        bytes += 10U + i % 7U;
    uint64_t from = nrec(f->hdr);
    struct ev ep = do_epoll(f->w);
    struct ev rv = do_recv(f->w, fd, bytes);
    for (uint32_t i = 0; i < k; i++) {
        *rx += 10U + i % 7U;
        g_rx_end[i] = *rx;
        mux_trace_request_end(fd, *rx);
        g_send[i] = do_send(f->w, fd, 20 + i % 5U);
        *tx += 20U + i % 5U;
        g_tx_end[i] = *tx;
        mux_trace_response_end(fd, *tx);
    }
    assert(framed_recs(f->hdr, from, g_out, MAXREQ) == k);
    for (uint32_t i = 0; i < k; i++)
        check_rec(g_out[i], g_rx_end[i], g_tx_end[i], &rv, &rv, &ep, &g_send[i], &g_send[i]);
}

static void test_framed(void)
{
    struct fx f;
    fx_open(&f, 20);
    __atomic_store_n(&f.ctrl->active, 1U, __ATOMIC_RELEASE);
    assert(f.hdr->version == SB_RING_VERSION_COMPACT);
    /* The first framing hook frames the worker (an fd it does not know). */
    mux_trace_request_end(999, 1);
    assert(f.w->framed && f.hdr->version == SB_RING_VERSION_FRAMED);

    mux_trace_on_accept_ip4(f.w, 3, 40, 0x0A000001U, 40000, 0, 0);
    mux_trace_on_accept_ip4(f.w, 3, 41, 0x0A000001U, 40001, 0, 0);
    uint32_t rx = 0, tx = 0;

    /* (a) Depth-k batches: k requests in one recv, one record each, each at its own exact offsets. */
    const uint32_t ks[] = {1, 2, 8, 32, 200};
    for (size_t i = 0; i < sizeof(ks) / sizeof(ks[0]); i++)
        run_batch(&f, 40, ks[i], &rx, &tx);

    /* (b) A request split over three recvs, its response over two sends (a short write). */
    uint64_t from = nrec(f.hdr);
    struct ev ep = do_epoll(f.w);
    struct ev r1 = do_recv(f.w, 40, 5);
    do_epoll(f.w);
    do_recv(f.w, 40, 5);
    struct ev r3 = do_recv(f.w, 40, 5);
    rx += 15;
    mux_trace_request_end(40, rx);
    struct ev s1 = do_send(f.w, 40, 7);
    struct ev s2 = do_send(f.w, 40, 9);
    tx += 16;
    mux_trace_response_end(40, tx);
    assert(framed_recs(f.hdr, from, g_out, MAXREQ) == 1);
    check_rec(g_out[0], rx, tx, &r1, &r3, &ep, &s1, &s2);

    /* (c) One recv ends inside a request: the next recv completes it, and carries the next one whole. */
    from = nrec(f.hdr);
    ep = do_epoll(f.w);
    r1 = do_recv(f.w, 40, 10 + 4);           /* request A (10) + 4 bytes of B */
    mux_trace_request_end(40, rx + 10);
    s1 = do_send(f.w, 40, 30);
    mux_trace_response_end(40, tx + 30);
    struct ev ep2 = do_epoll(f.w);
    struct ev r2 = do_recv(f.w, 40, 8 + 12);  /* the rest of B (8) + C (12) */
    mux_trace_request_end(40, rx + 22);
    s2 = do_send(f.w, 40, 31);
    mux_trace_response_end(40, tx + 61);
    mux_trace_request_end(40, rx + 34);
    struct ev s3 = do_send(f.w, 40, 32);
    mux_trace_response_end(40, tx + 93);
    assert(framed_recs(f.hdr, from, g_out, MAXREQ) == 3);
    check_rec(g_out[0], rx + 10, tx + 30, &r1, &r1, &ep, &s1, &s1);
    check_rec(g_out[1], rx + 22, tx + 61, &r1, &r2, &ep, &s2, &s2);
    check_rec(g_out[2], rx + 34, tx + 93, &r2, &r2, &ep2, &s3, &s3);
    rx += 34;
    tx += 93;

    /* (d) Three requests parsed before any reply; one send carries all three responses. */
    from = nrec(f.hdr);
    ep = do_epoll(f.w);
    r1 = do_recv(f.w, 40, 33);
    mux_trace_request_end(40, rx + 11);
    mux_trace_request_end(40, rx + 22);
    mux_trace_request_end(40, rx + 33);
    s1 = do_send(f.w, 40, 60);
    mux_trace_response_end(40, tx + 20);
    mux_trace_response_end(40, tx + 40);
    mux_trace_response_end(40, tx + 60);
    assert(framed_recs(f.hdr, from, g_out, MAXREQ) == 3);
    for (uint32_t i = 0; i < 3; i++)
        check_rec(g_out[i], rx + 11 * (i + 1), tx + 20 * (i + 1), &r1, &r1, &ep, &s1, &s1);
    rx += 33;
    tx += 60;

    /* (e) Two connections interleaved, each request on its own connection's stamps. */
    from = nrec(f.hdr);
    uint32_t rx2 = 0, tx2 = 0;
    ep = do_epoll(f.w);
    r1 = do_recv(f.w, 40, 10);
    r2 = do_recv(f.w, 41, 20);
    mux_trace_request_end(41, rx2 + 20);
    mux_trace_request_end(40, rx + 10);
    s1 = do_send(f.w, 40, 5);
    s2 = do_send(f.w, 41, 6);
    mux_trace_response_end(41, tx2 + 6);
    mux_trace_response_end(40, tx + 5);
    assert(framed_recs(f.hdr, from, g_out, MAXREQ) == 2);
    check_rec(g_out[0], rx2 + 20, tx2 + 6, &r2, &r2, &ep, &s2, &s2);
    check_rec(g_out[1], rx + 10, tx + 5, &r1, &r1, &ep, &s1, &s1);
    assert(g_out[0]->cli_port == 40001 && g_out[1]->cli_port == 40000);
    rx += 10;
    tx += 5;
    rx2 += 20;
    tx2 += 6;

    /* (f) Depth 1024: 1024 recvs, then 1024 requests, 1024 sends, 1024 responses: all three rings grow. */
    from = nrec(f.hdr);
    ep = do_epoll(f.w);
    for (uint32_t i = 0; i < 1024; i++)
        g_recv[i] = do_recv(f.w, 40, 3);
    for (uint32_t i = 0; i < 1024; i++)
        mux_trace_request_end(40, rx + 3 * (i + 1));
    for (uint32_t i = 0; i < 1024; i++)
        g_send[i] = do_send(f.w, 40, 4);
    const struct mux_trace_conn *c40 = conn_find(f.w, 40);
    assert(c40 && c40->fr && c40->fr->r.cap == 1024 && c40->fr->q.cap == 1024 && c40->fr->s.cap == 1024);
    assert(c40->fr->r.count == 0 && c40->fr->q.count == 1024 && c40->fr->s.count == 1024);
    for (uint32_t i = 0; i < 1024; i++)
        mux_trace_response_end(40, tx + 4 * (i + 1));
    assert(c40->fr->q.count == 0 && c40->fr->s.count == 0);
    assert(framed_recs(f.hdr, from, g_out, MAXREQ) == 1024);
    for (uint32_t i = 0; i < 1024; i++)
        check_rec(g_out[i], rx + 3 * (i + 1), tx + 4 * (i + 1), &g_recv[i], &g_recv[i], &ep,
                  &g_send[i], &g_send[i]);
    rx += 3 * 1024;
    tx += 4 * 1024;

    /* (g) Paused mid-request: the request whose recv the pause missed gets no record; the next one does. */
    from = nrec(f.hdr);
    __atomic_store_n(&f.ctrl->active, 0U, __ATOMIC_RELEASE);
    do_recv(f.w, 40, 10);
    __atomic_store_n(&f.ctrl->active, 1U, __ATOMIC_RELEASE);
    mux_trace_request_end(40, rx + 10);
    do_send(f.w, 40, 10);
    mux_trace_response_end(40, tx + 10);
    ep = do_epoll(f.w);
    r1 = do_recv(f.w, 40, 10);
    mux_trace_request_end(40, rx + 20);
    s1 = do_send(f.w, 40, 10);
    mux_trace_response_end(40, tx + 20);
    assert(framed_recs(f.hdr, from, g_out, MAXREQ) == 1);
    check_rec(g_out[0], rx + 20, tx + 20, &r1, &r1, &ep, &s1, &s1);
    rx += 20;
    tx += 20;

    /* (h) Paused hooks only count: their requests leave no record and no stamp. */
    from = nrec(f.hdr);
    __atomic_store_n(&f.ctrl->active, 0U, __ATOMIC_RELEASE);
    for (uint32_t i = 0; i < 5; i++) {
        do_recv(f.w, 40, 10);
        mux_trace_request_end(40, rx + 10 * (i + 1));
        do_send(f.w, 40, 10);
        mux_trace_response_end(40, tx + 10 * (i + 1));
    }
    rx += 50;
    tx += 50;
    __atomic_store_n(&f.ctrl->active, 1U, __ATOMIC_RELEASE);
    run_batch(&f, 40, 4, &rx, &tx);
    assert(framed_recs(f.hdr, from, g_out, MAXREQ) == 4);

    /* (i) An epoll_uring short send: the tracer counted 50, 20 went; the rest resubmitted. */
    from = nrec(f.hdr);
    ep = do_epoll(f.w);
    r1 = do_recv(f.w, 40, 12);
    mux_trace_request_end(40, rx + 12);
    s1 = do_send(f.w, 40, 50);
    mux_trace_on_send_unsent(f.w, 40, 30);
    assert(c40->tx_bytes_total == (uint64_t)tx + 20);
    s2 = do_send(f.w, 40, 30);
    mux_trace_response_end(40, tx + 50);
    assert(framed_recs(f.hdr, from, g_out, MAXREQ) == 1);
    check_rec(g_out[0], rx + 12, tx + 50, &r1, &r1, &ep, &s1, &s2);
    rx += 12;
    tx += 50;

    /* (j) Offsets the stamps contradict (past the received bytes): no record, counted, never misattributed. */
    from = nrec(f.hdr);
    uint64_t dropped0 = f.hdr->dropped;
    assert(dropped0 == 0);
    do_recv(f.w, 40, 10);
    mux_trace_request_end(40, rx + 11);
    do_send(f.w, 40, 10);
    mux_trace_response_end(40, tx + 10);
    assert(f.w->frame_errors == 1 && f.hdr->dropped == dropped0 + 1);
    assert(framed_recs(f.hdr, from, g_out, MAXREQ) == 0);

    assert(f.hdr->dropped == dropped0 + 1 && stamp_alloc_fail_of(f.hdr) == 0);
    /* A closed connection's stamps are freed (ASan's leak check sees the rest at fini). */
    mux_trace_on_close(f.w, 41);
    assert(conn_find(f.w, 41) == NULL);
    fx_close(&f);
}

/* An application that frames after an unframed record was written: the worker stays unframed. */
static void test_framing_refused(void)
{
    struct fx f;
    fx_open(&f, 21);
    __atomic_store_n(&f.ctrl->active, 1U, __ATOMIC_RELEASE);
    mux_trace_on_accept_ip4(f.w, 3, 40, 0x0A000001U, 40000, 0, 0);
    do_recv(f.w, 40, 10);
    do_send(f.w, 40, 10);
    mux_trace_request_end(40, 20);
    mux_trace_response_end(40, 20);
    do_recv(f.w, 40, 10);
    do_send(f.w, 40, 10);
    assert(!f.w->framed && f.w->framing_refused && f.hdr->version == SB_RING_VERSION_COMPACT);
    const union sb_trace_rec *recs = expand(f.hdr);
    uint32_t n = 0;
    for (uint64_t i = 0; i < g_nexpanded; i++) {
        assert(recs[i].type != SB_REC_MUX_REQ_FRAMED);
        n += recs[i].type == SB_REC_MUX_REQ;
    }
    assert(n == 2);
    fx_close(&f);
}

static int g_err_fd = -1, g_saved_err = -1;
static char g_err_path[64];

static void capture_stderr(void)
{
    fflush(stderr);
    strcpy(g_err_path, "/tmp/mux_trace_stderr_XXXXXX");
    g_err_fd = mkstemp(g_err_path);
    assert(g_err_fd >= 0);
    g_saved_err = dup(2);
    assert(dup2(g_err_fd, 2) == 2);
}

/* The lines containing `needle` written to stderr since capture_stderr(). */
static unsigned release_stderr(const char *needle)
{
    fflush(stderr);
    assert(dup2(g_saved_err, 2) == 2);
    close(g_saved_err);
    char buf[8192];
    ssize_t n = pread(g_err_fd, buf, sizeof(buf) - 1, 0);
    assert(n >= 0);
    buf[n] = '\0';
    close(g_err_fd);
    unlink(g_err_path);
    fputs(buf, stderr);
    unsigned lines = 0;
    for (char *p = buf; (p = strstr(p, needle)) != NULL; p++)
        lines++;
    return lines;
}

/*
 * Stamp growth that fails: the stamps are not stored, every request they would have timed is dropped (counted
 * in dropped, the failures in stamp_alloc_fail, one stderr line), and no other request takes their stamps.
 */
static void test_framed_alloc_fail(void)
{
    struct fx f;
    fx_open(&f, 22);
    __atomic_store_n(&f.ctrl->active, 1U, __ATOMIC_RELEASE);
    mux_trace_request_end(999, 1);
    mux_trace_on_accept_ip4(f.w, 3, 40, 0x0A000001U, 40000, 0, 0);
    uint32_t rx = 0, tx = 0;
    run_batch(&f, 40, 1, &rx, &tx); /* Q, R and S hold 4 each */
    capture_stderr();

    /* (a) Q: 12 requests parsed before any reply. Request 4 finds Q (4 stamps) full and cannot grow it; 5
     * grows it to 8; 9 finds it full again and cannot: 5..8, stored since the lost range began, join it
     * (popped from Q's tail) and [4, 10) is dropped; 10 and 11 are stored again. */
    uint64_t from = nrec(f.hdr);
    struct ev ep = do_epoll(f.w);
    struct ev rv = do_recv(f.w, 40, 120);
    for (uint32_t i = 0; i < 12; i++) {
        if (i == 4 || i == 9)
            g_alloc_fail = 1;
        mux_trace_request_end(40, rx + 10 * (i + 1));
        assert(g_alloc_fail == 0);
    }
    assert(g_alloc_failed == 2 && stamp_alloc_fail_of(f.hdr) == 2);
    for (uint32_t i = 0; i < 12; i++) {
        g_send[i] = do_send(f.w, 40, 10);
        mux_trace_response_end(40, tx + 10 * (i + 1));
    }
    assert(f.hdr->dropped == 6);
    assert(framed_recs(f.hdr, from, g_out, MAXREQ) == 6);
    for (uint32_t i = 0; i < 6; i++) {
        uint32_t r = i < 4 ? i : i + 6;
        check_rec(g_out[i], rx + 10 * (r + 1), tx + 10 * (r + 1), &rv, &rv, &ep, &g_send[r], &g_send[r]);
    }
    rx += 120;
    tx += 120;

    /* (b) R: the fifth of five recvs before any parse is lost: the requests in its bytes are dropped. */
    from = nrec(f.hdr);
    uint64_t dropped0 = f.hdr->dropped;
    ep = do_epoll(f.w);
    for (uint32_t i = 0; i < 5; i++) {
        if (i == 4)
            g_alloc_fail = 1;
        g_recv[i] = do_recv(f.w, 40, i == 4 ? 20 : 10);
    }
    /* Requests: [0,10) [10,20) [20,30) [30,45) spans recv 3 and the lost recv 4, [45,60) in recv 4. */
    const uint32_t ends[] = {10, 20, 30, 45, 60};
    for (uint32_t i = 0; i < 5; i++)
        mux_trace_request_end(40, rx + ends[i]);
    for (uint32_t i = 0; i < 5; i++) {
        g_send[i] = do_send(f.w, 40, 7);
        mux_trace_response_end(40, tx + 7 * (i + 1));
    }
    assert(stamp_alloc_fail_of(f.hdr) == 3 && f.hdr->dropped == dropped0 + 2);
    assert(framed_recs(f.hdr, from, g_out, MAXREQ) == 3);
    for (uint32_t i = 0; i < 3; i++)
        check_rec(g_out[i], rx + ends[i], tx + 7 * (i + 1), &g_recv[i], &g_recv[i], &ep,
                  &g_send[i], &g_send[i]);
    rx += 60;
    tx += 35;

    /* (c) S: the fifth of five sends before any response end is lost: the responses in its bytes drop. */
    from = nrec(f.hdr);
    dropped0 = f.hdr->dropped;
    ep = do_epoll(f.w);
    rv = do_recv(f.w, 40, 25);
    for (uint32_t i = 0; i < 5; i++)
        mux_trace_request_end(40, rx + 5 * (i + 1));
    for (uint32_t i = 0; i < 5; i++) {
        if (i == 4)
            g_alloc_fail = 1;
        g_send[i] = do_send(f.w, 40, 10);
    }
    for (uint32_t i = 0; i < 5; i++)
        mux_trace_response_end(40, tx + 10 * (i + 1));
    assert(stamp_alloc_fail_of(f.hdr) == 4 && f.hdr->dropped == dropped0 + 1);
    assert(framed_recs(f.hdr, from, g_out, MAXREQ) == 4);
    for (uint32_t i = 0; i < 4; i++)
        check_rec(g_out[i], rx + 5 * (i + 1), tx + 10 * (i + 1), &rv, &rv, &ep, &g_send[i], &g_send[i]);
    rx += 25;
    tx += 50;

    /* (d) After the failures the connection traces as before. */
    run_batch(&f, 40, 8, &rx, &tx);

    /* (e) A connection whose stamps could not be allocated at accept: its requests are dropped. */
    g_alloc_fail = 1;
    mux_trace_on_accept_ip4(f.w, 3, 41, 0x0A000001U, 40001, 0, 0);
    assert(g_alloc_fail == 0 && conn_find(f.w, 41)->fr == NULL);
    from = nrec(f.hdr);
    dropped0 = f.hdr->dropped;
    for (uint32_t i = 0; i < 3; i++) {
        do_recv(f.w, 41, 10);
        mux_trace_request_end(41, 10 * (i + 1));
        do_send(f.w, 41, 10);
        mux_trace_response_end(41, 10 * (i + 1));
    }
    assert(stamp_alloc_fail_of(f.hdr) == 5 && f.hdr->dropped == dropped0 + 3);
    assert(framed_recs(f.hdr, from, g_out, MAXREQ) == 0);

    assert(release_stderr("no memory for") == 1);
    fx_close(&f);
}

/* The conn's framed counters as a tuple, wherever they are kept (see struct mux_fd_counts). */
static void counts_of(const struct mux_trace_worker *w, int fd, uint32_t out[6])
{
    if (!w->last_active && (uint32_t)fd < w->pcount_cap) {
        const struct mux_fd_counts *p = &w->pcount[fd];
        uint32_t v[6] = {p->rx, p->tx, p->nreq, p->nresp, p->req_end, p->resp_end};
        memcpy(out, v, sizeof(v));
        return;
    }
    const struct mux_trace_conn *c = conn_find((struct mux_trace_worker *)w, fd);
    assert(c);
    uint32_t v[6] = {(uint32_t)c->rx_bytes_total, (uint32_t)c->tx_bytes_total, c->nreq, c->nresp, c->req_end,
                     c->resp_end};
    memcpy(out, v, sizeof(v));
}

/* One paused request and response on fd: counted where the counters are kept, the connection untouched when
 * that is pcount. */
static void paused_request(struct fx *f, int fd, uint32_t *rx, uint32_t *tx, uint32_t nrx, uint32_t ntx)
{
    const struct mux_trace_conn *c = conn_find(f->w, fd);
    struct mux_trace_conn before = *c;
    uint32_t want[6], got[6];
    counts_of(f->w, fd, want);
    do_recv(f->w, fd, nrx);
    *rx += nrx;
    mux_trace_request_end(fd, *rx);
    do_send(f->w, fd, ntx);
    *tx += ntx;
    mux_trace_response_end(fd, *tx);
    want[0] += nrx;
    want[1] += ntx;
    want[2]++;
    want[3]++;
    want[4] = *rx;
    want[5] = *tx;
    counts_of(f->w, fd, got);
    assert(memcmp(got, want, sizeof(got)) == 0);
    if ((uint32_t)fd < f->w->pcount_cap)
        assert(memcmp(c, &before, sizeof(before)) == 0);
}

/*
 * A paused window: framed hooks count in pcount without touching their connection (in the connection for a
 * descriptor pcount does not cover), and when the window opens again every record has its exact offsets; a
 * request whose response crossed the pause, either way, has none; nothing is dropped or misattributed.
 */
static void test_framed_pause(void)
{
    struct fx f;
    fx_open(&f, 23);
    __atomic_store_n(&f.ctrl->active, 1U, __ATOMIC_RELEASE);
    mux_trace_request_end(999, 1);
    mux_trace_on_accept_ip4(f.w, 3, 40, 0x0A000001U, 40000, 0, 0);
    assert(f.w->pcount_cap == MUX_PCOUNT_MIN);
    uint32_t rx = 0, tx = 0;
    uint64_t from0 = nrec(f.hdr);
    run_batch(&f, 40, 4, &rx, &tx);

    /* (a) A request parsed before the pause, answered during it; one parsed during it, answered after. */
    do_epoll(f.w);
    do_recv(f.w, 40, 10);
    rx += 10;
    mux_trace_request_end(40, rx);
    __atomic_store_n(&f.ctrl->active, 0U, __ATOMIC_RELEASE);
    do_send(f.w, 40, 30); /* closes the window, then counts in pcount */
    tx += 30;
    mux_trace_response_end(40, tx);
    for (uint32_t i = 0; i < 3; i++)
        paused_request(&f, 40, &rx, &tx, 10 + i, 20 + i);
    do_recv(f.w, 40, 12);
    rx += 12;
    mux_trace_request_end(40, rx);
    __atomic_store_n(&f.ctrl->active, 1U, __ATOMIC_RELEASE);
    do_epoll(f.w); /* opens it */
    do_send(f.w, 40, 25);
    tx += 25;
    mux_trace_response_end(40, tx);
    run_batch(&f, 40, 2, &rx, &tx);
    assert(framed_recs(f.hdr, from0, g_out, MAXREQ) == 4 + 2);

    /* (b) A descriptor above MUX_PCOUNT_MAX counts in its connection while paused, as exactly. */
    const int big = (int)MUX_PCOUNT_MAX + 4464;
    mux_trace_on_accept_ip4(f.w, 3, big, 0x0A000001U, 40002, 0, 0);
    assert((uint32_t)big >= f.w->pcount_cap);
    uint32_t brx = 0, btx = 0;
    run_batch(&f, big, 3, &brx, &btx);
    __atomic_store_n(&f.ctrl->active, 0U, __ATOMIC_RELEASE);
    do_epoll(f.w);
    for (uint32_t i = 0; i < 4; i++)
        paused_request(&f, big, &brx, &btx, 7, 9);
    __atomic_store_n(&f.ctrl->active, 1U, __ATOMIC_RELEASE);
    run_batch(&f, big, 3, &brx, &btx);

    /* (c) pcount cannot grow for fd 2000 (paused): it counts in its connection. Fd 3000 grows pcount to 4096,
     * which takes fd 2000's counters from its connection; from then on fd 2000 counts in pcount. */
    __atomic_store_n(&f.ctrl->active, 0U, __ATOMIC_RELEASE);
    do_epoll(f.w);
    g_pcount_fail = 1;
    capture_stderr();
    mux_trace_on_accept_ip4(f.w, 3, 2000, 0x0A000001U, 40003, 0, 0);
    assert(release_stderr("paused counters") == 1);
    assert(g_pcount_fail == 0 && f.w->pcount_cap == MUX_PCOUNT_MIN && f.w->pcount_failed == 1);
    uint32_t crx = 0, ctx = 0;
    paused_request(&f, 2000, &crx, &ctx, 15, 16);
    const struct mux_trace_conn *c2000 = conn_find(f.w, 2000);
    assert(c2000->rx_bytes_total == 15 && c2000->nreq == 1);
    mux_trace_on_accept_ip4(f.w, 3, 3000, 0x0A000001U, 40004, 0, 0);
    assert(f.w->pcount_cap == 4096);
    paused_request(&f, 2000, &crx, &ctx, 15, 16);
    paused_request(&f, 3000, &(uint32_t){0}, &(uint32_t){0}, 5, 6);
    paused_request(&f, 40, &rx, &tx, 11, 12);
    __atomic_store_n(&f.ctrl->active, 1U, __ATOMIC_RELEASE);
    run_batch(&f, 2000, 5, &crx, &ctx);
    run_batch(&f, 40, 5, &rx, &tx);

    assert(f.hdr->dropped == 0 && f.w->frame_errors == 0 && stamp_alloc_fail_of(f.hdr) == 0);
    fx_close(&f);
}

/* A worker framed while paused: pcount starts from the bytes its connections counted unframed. */
static void test_framed_while_paused(void)
{
    struct fx f;
    fx_open(&f, 24);
    mux_trace_on_accept_ip4(f.w, 3, 40, 0x0A000001U, 40000, 0, 0);
    mux_trace_on_accept_ip4(f.w, 3, 41, 0x0A000001U, 40001, 0, 0);
    do_recv(f.w, 40, 100);
    do_send(f.w, 40, 60);
    do_recv(f.w, 41, 7);
    assert(!f.w->framed && f.w->pcount_cap == 0);
    uint32_t rx = 100, tx = 60;
    mux_trace_request_end(40, rx);
    mux_trace_response_end(40, tx);
    assert(f.w->framed && f.w->pcount_cap == MUX_PCOUNT_MIN);
    assert(f.w->pcount[40].rx == 100 && f.w->pcount[40].tx == 60 && f.w->pcount[41].rx == 7);
    for (uint32_t i = 0; i < 3; i++)
        paused_request(&f, 40, &rx, &tx, 30, 40);
    __atomic_store_n(&f.ctrl->active, 1U, __ATOMIC_RELEASE);
    run_batch(&f, 40, 8, &rx, &tx);
    assert(f.hdr->dropped == 0 && f.w->frame_errors == 0);
    fx_close(&f);
}

int main(void)
{
    test_wire_layout();
    test_disabled_without_env();
    test_ring_mb_env_and_ceiling();
    test_cpu_cache();
    test_framed();
    test_framing_refused();
    test_framed_alloc_fail();
    test_framed_pause();
    test_framed_while_paused();

    char dir_tmpl[] = "/tmp/mux_trace_test_XXXXXX";
    char *dir = mkdtemp(dir_tmpl);
    assert(dir != NULL);

    setenv("STACKBENCH_TRACE_DIR", dir, 1);
    setenv("STACKBENCH_TRACE_RING_MB", "1", 1);
    assert(mux_trace_enabled() == 1);

    const uint32_t wid = 3;
    struct mux_trace_worker *w = mux_trace_worker_init(wid, "ntcp");
    assert(w != NULL);

    struct sb_trace_ctrl *ctrl = map_ctrl(dir);
    assert(ctrl->magic == SB_CTRL_MAGIC);
    assert(ctrl->version == SB_CTRL_VERSION);
    assert(ctrl->active == 0);

    size_t ring_sz = 0;
    void *ring_mem = map_ring(dir, wid, &ring_sz);
    assert(ring_sz == 1024U * 1024U);

    const struct sb_ring_header *hdr = (const struct sb_ring_header *)ring_mem;
    const struct sb_ring_header *hdr0 = (const struct sb_ring_header *)ring_mem;
    const union sb_trace_rec *recs = expand(hdr0);

    assert(hdr->magic == SB_RING_MAGIC);
    assert(hdr->version == SB_RING_VERSION_COMPACT);
    assert(hdr->kind == SB_RING_MUX);
    assert(hdr->pid == (uint32_t)getpid());
    assert(hdr->port_or_worker == wid);
    assert(hdr->queue_id == 0);
    assert(hdr->hw_rx_ts == 0);
    assert(hdr->capacity == ((ring_sz - sizeof(struct sb_ring_header)) & ~(uint64_t)7U));
    assert(hdr->dropped == 0);
    assert(strcmp(hdr->driver_name, "ntcp") == 0);

    /* Initial CLOCK_SYNC emitted at worker init. */
    assert(nrec(hdr) == 1);
    assert(recs[0].type == SB_REC_CLOCK_SYNC);
    assert(recs[0].clock_sync.flags == 0);
    assert(recs[0].clock_sync.rdtsc_lo <= recs[0].clock_sync.rdtsc_mid);
    assert(recs[0].clock_sync.rdtsc_hi == recs[0].clock_sync.rdtsc_mid);
    assert(recs[0].clock_sync.mono_ns > 0);
    assert(recs[0].clock_sync.nic_clk_ticks == 0);
    assert(recs[0].clock_sync.aux == 0);

    /* Bind listener (tests host-byte-order conversion and listen_fd fallback). */
    struct sockaddr_in srv_sa;
    memset(&srv_sa, 0, sizeof(srv_sa));
    srv_sa.sin_family = AF_INET;
    srv_sa.sin_port = htons(2117);
    assert(inet_pton(AF_INET, "10.0.0.2", &srv_sa.sin_addr) == 1);
    mux_trace_on_bind(w, 10, (const struct sockaddr *)&srv_sa, sizeof(srv_sa));

    struct sockaddr_in cli_sa;
    memset(&cli_sa, 0, sizeof(cli_sa));
    cli_sa.sin_family = AF_INET;
    cli_sa.sin_port = htons(45678);
    assert(inet_pton(AF_INET, "10.0.0.1", &cli_sa.sin_addr) == 1);
    /* Pass local_addr=NULL to verify listener bind fallback. */
    mux_trace_on_accept(w, 10, 42, (const struct sockaddr *)&cli_sa, sizeof(cli_sa), NULL, 0);

    /* (a) ctrl->active == 0: warmup traffic updates cumulative byte offsets without emitting MUX_REQ. */
    uint64_t t_w = mux_trace_rdtsc();
    mux_trace_on_recv(w, 42, 100, t_w);
    mux_trace_on_send(w, 42, 60, mux_trace_rdtsc());
    mux_trace_on_recv(w, 42, 25, mux_trace_rdtsc());
    mux_trace_on_send(w, 42, 15, mux_trace_rdtsc());
    assert(nrec(hdr) == 1); /* Still only the initial CLOCK_SYNC. */

    /* Open measurement window (0 -> 1). */
    __atomic_store_n(&ctrl->active, 1U, __ATOMIC_RELEASE);

    /* (d) Idle coalescing: consecutive empty spins with < 2 us gap merge into 1 IDLE_EDGE SPAN record. */
    uint64_t t_idle_first = mux_trace_rdtsc();
    mux_trace_idle_enter(w); /* triggers 0->1 CLOCK_SYNC + starts pending idle (0 IDLE_EDGE yet) */
    assert(nrec(hdr) == 2);
    assert(recs[1].type == SB_REC_CLOCK_SYNC);
    assert(recs[1].clock_sync.mono_ns >= recs[0].clock_sync.mono_ns);
    assert(recs[1].clock_sync.rdtsc_lo <= recs[1].clock_sync.rdtsc_mid);

    spin_cycles(5000);
    mux_trace_idle_exit(w);  /* defers emit so next spin can coalesce */
    assert(nrec(hdr) == 2);

    mux_trace_on_epoll_poll_ret(w, 0); /* < 2 us gap: coalesces with pending idle (still 0 writes) */
    assert(nrec(hdr) == 2);

    spin_cycles(5000);
    mux_trace_on_epoll_poll_ret(w, 1); /* real event: flushes 1 merged span + records last_epoll_ret (t3) */

    assert(nrec(hdr) == 3);
    assert(recs[2].type == SB_REC_IDLE_EDGE);
    assert(recs[2].idle_edge.layer == SB_IDLE_LAYER_MUX_EPOLL);
    assert(recs[2].idle_edge.state == SB_IDLE_STATE_SPAN);
    assert(recs[2].idle_edge.port_or_worker == wid);
    assert(recs[2].idle_edge.enter_ts >= t_idle_first);
    assert(recs[2].idle_edge.ts > recs[2].idle_edge.enter_ts);
    assert(recs[2].idle_edge.ts - recs[2].idle_edge.enter_ts >= 10000ULL);

    /* (d2) Idle separation when epoll_ret intervenes -> 2 distinct spans. */
    uint64_t idx_sep_epoll = nrec(hdr);
    mux_trace_idle_enter(w);
    spin_cycles(5000);
    mux_trace_idle_exit(w);
    mux_trace_on_epoll_ret(w, 1); /* flushes span 1 */
    assert(nrec(hdr) == idx_sep_epoll + 1);
    mux_trace_idle_enter(w);
    spin_cycles(5000);
    mux_trace_idle_exit(w);
    mux_trace_on_epoll_ret(w, 1); /* flushes span 2 */
    assert(nrec(hdr) == idx_sep_epoll + 2);
    assert(recs[idx_sep_epoll + 0].type == SB_REC_IDLE_EDGE &&
           recs[idx_sep_epoll + 0].idle_edge.state == SB_IDLE_STATE_SPAN &&
           recs[idx_sep_epoll + 0].idle_edge.enter_ts < recs[idx_sep_epoll + 0].idle_edge.ts);
    assert(recs[idx_sep_epoll + 1].type == SB_REC_IDLE_EDGE &&
           recs[idx_sep_epoll + 1].idle_edge.state == SB_IDLE_STATE_SPAN &&
           recs[idx_sep_epoll + 1].idle_edge.enter_ts < recs[idx_sep_epoll + 1].idle_edge.ts);
    assert(recs[idx_sep_epoll + 1].idle_edge.enter_ts > recs[idx_sep_epoll + 0].idle_edge.ts);

    /* (d3) Idle separation when gap > 2 us (no intervening epoll_ret) -> 2 distinct spans. */
    uint64_t idx_sep_gap = nrec(hdr);
    uint64_t long_gap_cycles = (hdr->tsc_hz_hint >= 500000ULL)
        ? (hdr->tsc_hz_hint / 100000ULL) /* 10 us > 2 us coalesce threshold */
        : 40000ULL;
    mux_trace_idle_enter(w);
    spin_cycles(5000);
    mux_trace_idle_exit(w);
    assert(nrec(hdr) == idx_sep_gap); /* still deferred */
    spin_cycles(long_gap_cycles);
    mux_trace_on_epoll_poll_ret(w, 0); /* gap > 2 us -> flushes span 1, starts span 2 */
    assert(nrec(hdr) == idx_sep_gap + 1);
    spin_cycles(5000);
    mux_trace_on_epoll_poll_ret(w, 1); /* flushes span 2 + updates last_epoll_ret (t3) */
    assert(nrec(hdr) == idx_sep_gap + 2);
    assert(recs[idx_sep_gap + 0].type == SB_REC_IDLE_EDGE &&
           recs[idx_sep_gap + 0].idle_edge.state == SB_IDLE_STATE_SPAN &&
           recs[idx_sep_gap + 0].idle_edge.enter_ts < recs[idx_sep_gap + 0].idle_edge.ts);
    assert(recs[idx_sep_gap + 1].type == SB_REC_IDLE_EDGE &&
           recs[idx_sep_gap + 1].idle_edge.state == SB_IDLE_STATE_SPAN &&
           recs[idx_sep_gap + 1].idle_edge.enter_ts < recs[idx_sep_gap + 1].idle_edge.ts);
    assert(recs[idx_sep_gap + 1].idle_edge.enter_ts > recs[idx_sep_gap + 0].idle_edge.ts);

    uint64_t idx_before_req = nrec(hdr);

    /* (b) + (c) Multi-read request assembly + EAGAIN guard. */
    spin_cycles(5000);
    uint64_t t4_enter_first = mux_trace_rdtsc();
    spin_cycles(5000);
    mux_trace_on_recv(w, 42, 30, t4_enter_first);

    spin_cycles(10000);
    uint64_t t4_enter_second = mux_trace_rdtsc();
    spin_cycles(5000);
    mux_trace_on_recv(w, 42, 40, t4_enter_second);

    /* Simulate EAGAIN (n == -1) and EOF (n == 0) after full read: must NOT overwrite t4_recv_exit! */
    spin_cycles(30000);
    mux_trace_on_recv(w, 42, -1, mux_trace_rdtsc());
    mux_trace_on_recv(w, 42, 0, mux_trace_rdtsc());

    spin_cycles(5000);
    uint64_t t5_enter = mux_trace_rdtsc();
    spin_cycles(5000);
    mux_trace_on_send(w, 42, 50, t5_enter);

    assert(nrec(hdr) == idx_before_req + 1);
    const struct sb_rec_mux_req *req = &recs[idx_before_req].mux_req;
    assert(req->type == SB_REC_MUX_REQ);
    assert((req->flags & SB_MUX_FLAG_T3) != 0);
    assert(req->worker_id == wid);

    /* Server-centric host byte order IPs and ports */
    assert(req->cli_ip == 0x0A000001U); /* 10.0.0.1 */
    assert(req->srv_ip == 0x0A000002U); /* 10.0.0.2 */
    assert(req->cli_port == 45678U);
    assert(req->srv_port == 2117U);

    /* Cumulative byte offsets include warmup (100+25=125 RX, 60+15=75 TX) + this req (30+40=70 RX, 50 TX) */
    assert(req->rx_bytes_end == 195U);
    assert(req->tx_bytes_end == 125U);
    /* rx_len/tx_len are not written (bytes stay zero). */
    assert(req->rx_len == 0U);
    assert(req->tx_len == 0U);

    /* Monotonic delta ordering: dt3 > dt4_enter > dt4_exit > dt5_enter > 0 */
    assert(req->dt3_epoll_ret != SB_DELTA_NONE);
    assert(req->dt3_epoll_ret > req->dt4_recv_enter);
    assert(req->dt4_recv_enter > req->dt4_recv_exit);
    assert(req->dt4_recv_exit > req->dt5_send_enter);
    assert(req->dt5_send_enter > 0);

    /* Verify EAGAIN guard: t4_recv_exit must be BEFORE the 30000-cycle EAGAIN spin,
     * so dt4_recv_exit - dt5_send_enter >= 30000. */
    assert(req->dt4_recv_exit - req->dt5_send_enter >= 30000U);

    /* Verify earliest t4_recv_enter kept across the two reads:
     * t5_send_exit - dt4_recv_enter == t4_enter_first */
    assert(req->t5_send_exit - (uint64_t)req->dt4_recv_enter == t4_enter_first);

    /* Close and reuse fd 42: counters must reset to 0. */
    mux_trace_on_close(w, 42);
    mux_trace_on_accept_ip4(w, 10, 42, 0x0A000003U, 50000, 0, 0);
    mux_trace_on_recv(w, 42, 16, mux_trace_rdtsc());
    mux_trace_on_send(w, 42, 24, mux_trace_rdtsc());
    assert(nrec(hdr) == idx_before_req + 2);
    const struct sb_rec_mux_req *req2 = &recs[idx_before_req + 1].mux_req;
    assert(req2->type == SB_REC_MUX_REQ);
    assert(req2->cli_ip == 0x0A000003U);
    assert(req2->srv_ip == 0x0A000002U);
    assert(req2->cli_port == 50000U);
    assert(req2->srv_port == 2117U);
    assert(req2->rx_bytes_end == 16U);
    assert(req2->tx_bytes_end == 24U);
    assert(req2->rx_len == 0U);
    assert(req2->tx_len == 0U);

    /* Exercise hash table rehash (> 4096 active fds). */
    for (int fd = 1000; fd < 6000; fd++) {
        mux_trace_on_accept_ip4(w, 10, fd, 0x0A000010U, (uint16_t)(10000 + (fd % 50000)), 0, 0);
    }
    mux_trace_on_recv(w, 5999, 8, mux_trace_rdtsc());
    mux_trace_on_send(w, 5999, 9, mux_trace_rdtsc());
    assert(nrec(hdr) == idx_before_req + 3);
    const struct sb_rec_mux_req *req3 = &recs[idx_before_req + 2].mux_req;
    assert(req3->type == SB_REC_MUX_REQ);
    assert(req3->rx_bytes_end == 8U);
    assert(req3->tx_bytes_end == 9U);

    /* (e) SB_REC_TX_SUBMIT while active (+ pending idle flush ordering). */
    uint64_t idx_before_tx_sub = nrec(hdr);
    mux_trace_idle_enter(w);
    spin_cycles(2000);
    mux_trace_idle_exit(w);
    assert(nrec(hdr) == idx_before_tx_sub); /* deferred */

    /* submitted == 0 must emit nothing */
    mux_trace_on_tx_submit(w, mux_trace_rdtsc(), 0U);
    assert(nrec(hdr) == idx_before_tx_sub);

    uint64_t tx_sub_enter = mux_trace_rdtsc();
    spin_cycles(5000);
    mux_trace_on_tx_submit(w, tx_sub_enter, 4U);
    /* Must flush pending idle span BEFORE SB_REC_TX_SUBMIT. */
    assert(nrec(hdr) == idx_before_tx_sub + 2);
    assert(recs[idx_before_tx_sub + 0].type == SB_REC_IDLE_EDGE &&
           recs[idx_before_tx_sub + 0].idle_edge.state == SB_IDLE_STATE_SPAN &&
           recs[idx_before_tx_sub + 0].idle_edge.enter_ts <= recs[idx_before_tx_sub + 0].idle_edge.ts);
    const struct sb_rec_tx_submit *txs = &recs[idx_before_tx_sub + 1].tx_submit;
    assert(txs->type == SB_REC_TX_SUBMIT);
    assert(txs->flags == 0);
    assert(txs->tid == hdr->tid);
    assert(txs->worker_id == wid);
    assert(txs->submitted == 4U);
    assert(txs->enter_ts == tx_sub_enter);
    assert(txs->exit_ts >= txs->enter_ts + 5000ULL);

    /* (f) Window-close flush with pending coalesced idle span (1 -> 0):
     * pending idle must be flushed BEFORE closing CLOCK_SYNC, and paused hooks emit nothing. */
    uint64_t idx_before_close = nrec(hdr);
    mux_trace_idle_enter(w);
    spin_cycles(3000);
    mux_trace_idle_exit(w); /* pending idle (not yet written) */
    assert(nrec(hdr) == idx_before_close);

    __atomic_store_n(&ctrl->active, 0U, __ATOMIC_RELEASE);
    mux_trace_on_recv(w, 5999, 10, mux_trace_rdtsc());
    mux_trace_on_send(w, 5999, 11, mux_trace_rdtsc());
    mux_trace_on_tx_submit(w, mux_trace_rdtsc(), 3U); /* paused: must emit nothing */
    assert(nrec(hdr) == idx_before_close + 2);
    assert(recs[idx_before_close + 0].type == SB_REC_IDLE_EDGE &&
           recs[idx_before_close + 0].idle_edge.state == SB_IDLE_STATE_SPAN &&
           recs[idx_before_close + 0].idle_edge.ts > recs[idx_before_close + 0].idle_edge.enter_ts);
    assert(recs[idx_before_close + 1].type == SB_REC_CLOCK_SYNC);

    /* Re-open window (0 -> 1) and verify fd 5999 still accumulated the 10 RX / 11 TX bytes while paused. */
    uint64_t idx_before_reopen = nrec(hdr);
    __atomic_store_n(&ctrl->active, 1U, __ATOMIC_RELEASE);
    mux_trace_on_recv(w, 5999, 5, mux_trace_rdtsc());
    mux_trace_on_send(w, 5999, 6, mux_trace_rdtsc());
    /* One CLOCK_SYNC for 0->1 + one MUX_REQ */
    assert(nrec(hdr) == idx_before_reopen + 2);
    assert(recs[idx_before_reopen + 0].type == SB_REC_CLOCK_SYNC);
    const struct sb_rec_mux_req *req4 = &recs[idx_before_reopen + 1].mux_req;
    assert(req4->type == SB_REC_MUX_REQ);
    assert(req4->rx_bytes_end == 8U + 10U + 5U);
    assert(req4->tx_bytes_end == 9U + 11U + 6U);
    assert(req4->rx_len == 0U);
    assert(req4->tx_len == 0U);

    /* (g) Window-close flush with OPEN in_idle (1 -> 0) on next hook call. */
    uint64_t idx_open_close = nrec(hdr);
    mux_trace_idle_enter(w);
    spin_cycles(3000);
    assert(nrec(hdr) == idx_open_close);
    __atomic_store_n(&ctrl->active, 0U, __ATOMIC_RELEASE);
    mux_trace_idle_exit(w); /* closes open in_idle + flushes + emits closing CLOCK_SYNC */
    assert(nrec(hdr) == idx_open_close + 2);
    assert(recs[idx_open_close + 0].type == SB_REC_IDLE_EDGE &&
           recs[idx_open_close + 0].idle_edge.state == SB_IDLE_STATE_SPAN &&
           recs[idx_open_close + 0].idle_edge.ts >= recs[idx_open_close + 0].idle_edge.enter_ts + 3000ULL);
    assert(recs[idx_open_close + 1].type == SB_REC_CLOCK_SYNC);

    /* (h) worker_fini flushes open in_idle before unmapping. */
    __atomic_store_n(&ctrl->active, 1U, __ATOMIC_RELEASE);
    uint64_t idx_before_fini = nrec(hdr);
    mux_trace_idle_enter(w); /* emits 0->1 CLOCK_SYNC + starts open in_idle */
    spin_cycles(3000);
    assert(nrec(hdr) == idx_before_fini + 1);
    mux_trace_worker_fini(w);
    assert(nrec(hdr) == idx_before_fini + 2);
    assert(recs[idx_before_fini + 0].type == SB_REC_CLOCK_SYNC);
    assert(recs[idx_before_fini + 1].type == SB_REC_IDLE_EDGE &&
           recs[idx_before_fini + 1].idle_edge.state == SB_IDLE_STATE_SPAN &&
           recs[idx_before_fini + 1].idle_edge.ts >= recs[idx_before_fini + 1].idle_edge.enter_ts + 3000ULL);

    munmap((void *)ring_mem, ring_sz);
    munmap(ctrl, sizeof(struct sb_trace_ctrl));

    /* Cleanup temp directory. */
    char path[512];
    snprintf(path, sizeof(path), "%s/ctrl", dir);
    unlink(path);
    snprintf(path, sizeof(path), "%s/mux_%u_w%u.ring", dir, (unsigned)getpid(), wid);
    unlink(path);
    rmdir(dir);

    printf("mux_trace_test: all cases passed\n");
    return 0;
}
