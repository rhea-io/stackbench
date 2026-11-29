#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "mux_trace.h"

#ifdef MUX_LATENCY_TRACE

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <sched.h>
#include <netinet/in.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

#if defined(__x86_64__) || defined(__i386__)
#include <cpuid.h>
#endif

#if defined(USE_CALADAN)
#include <runtime/preempt.h>
extern int mux_caladan_in_runtime(void);
static inline int trace_preempt_disable(void)
{
    int in_rt = mux_caladan_in_runtime();
    if (in_rt) preempt_disable();
    return in_rt;
}
static inline void trace_preempt_enable(int was_in_rt)
{
    if (was_in_rt) preempt_enable();
}
#else
static inline int trace_preempt_disable(void) { return 0; }
static inline void trace_preempt_enable(int was_in_rt) { (void)was_in_rt; }
#endif

#define MUX_TRACE_INIT_CAP      4096U
#define MUX_TRACE_DEFAULT_MB    16L
#define MUX_TRACE_MIN_MB        1L
#define MUX_TRACE_MAX_MB        4096L
#define MUX_TRACE_IDLE_LAYER    SB_IDLE_LAYER_MUX_EPOLL

/* How record bytes reach the compact ring. 0: plain stores; 1: plain stores and
 * a prefetchw of the next record's line after each commit; 2: non-temporal stores (movnti), with an sfence
 * before each publish of write_idx. */
#define MUX_TRACE_STORE 0
#if !defined(__x86_64__)
#undef MUX_TRACE_STORE
#define MUX_TRACE_STORE 0
#endif
#if MUX_TRACE_STORE == 2
#include <immintrin.h>
#endif

typedef uint64_t __attribute__((may_alias)) mux_u64_alias;

static inline void put64(void *p, unsigned int i, uint64_t v)
{
#if MUX_TRACE_STORE == 2
    _mm_stream_si64((long long *)p + i, (long long)v);
#else
    ((mux_u64_alias *)p)[i] = v;
#endif
}

enum conn_slot_state {
    SLOT_EMPTY     = 0,
    SLOT_OCCUPIED  = 1,
    SLOT_TOMBSTONE = 2,
};

/*
 * A framed worker's per-connection stamps (see mux_trace_request_end()): R one
 * per recv (ts enter, end the RX offset after it, d1 exit - enter, d2 enter -
 * t3), Q one per request (ts its first recv's enter, end the RX offset after
 * the request, d1 its last recv's exit - ts, d2 the first recv's d2; ts 0 for
 * a request that started before its connection's stamps did), S one per send
 * (ts exit, end the TX offset after it, d1 exit - enter, d2 the CPU). Offsets
 * are mod 2^32 and compared as signed differences.
 */
struct mux_stamp {
    uint64_t ts;
    uint32_t end;
    uint32_t d1;
    uint32_t d2;
} __attribute__((packed));

/* A FIFO of stamps; cap is a power of two (0 before the first push), doubled when full. */
struct mux_stamp_ring {
    struct mux_stamp *buf;
    uint32_t head;
    uint32_t count;
    uint32_t cap;
};

struct mux_trace_frames {
    struct mux_stamp_ring r, q, s;
    uint32_t q_base;         /* requests below this index have no Q stamp (parsed before the window opened) */
    uint32_t lost_lo;        /* requests [lost_lo, lost_hi) lost their stamps: no record, counted dropped */
    uint32_t lost_hi;
    uint32_t rx_from;        /* every recv of RX bytes from here on has an R stamp, or a lost range */
    uint32_t tx_from;        /* the same for sends and TX bytes */
    uint32_t rx_lost_lo;     /* RX bytes [rx_lost_lo, rx_lost_hi) came in recvs whose stamps were lost */
    uint32_t rx_lost_hi;
    uint32_t tx_lost_lo;     /* the same for TX bytes and sends */
    uint32_t tx_lost_hi;
    uint8_t  rx_lost;        /* the RX lost range is set */
    uint8_t  tx_lost;
};

struct mux_trace_conn {
    int      fd;
    uint8_t  state;
    uint8_t  is_listener;
    uint8_t  has_pending_req; /* unframed worker */
    uint8_t  has_t3;          /* unframed worker */
    uint32_t cli_ip;
    uint32_t srv_ip;
    uint16_t cli_port;
    uint16_t srv_port;
    uint32_t conn_id;         /* the CONN record's id, 1.. per worker ring */
    uint64_t rx_bytes_total;
    uint64_t tx_bytes_total;
    union {
        struct {              /* unframed worker: the pending request */
            uint64_t t3_epoll_ret;
            uint64_t t4_recv_enter;
            uint64_t t4_recv_exit;
        };
        struct {              /* framed worker */
            struct mux_trace_frames *fr; /* NULL when its allocation failed: requests counted dropped */
            uint32_t nreq;    /* requests ended (the next request's index) */
            uint32_t nresp;   /* responses ended */
            uint32_t req_end; /* RX offset after the last request */
            uint32_t resp_end; /* TX offset after the last response */
        };
    };
};

/*
 * A framed worker's per-connection counters while the window is paused. A paused hook of a framed worker does
 * not look up its connection: it counts in pcount[fd], a per-worker array indexed by the descriptor, which
 * grows at accept up to MUX_PCOUNT_MAX entries (a descriptor above counts in its connection, as before). At
 * every moment one place holds a connection's counters: pcount[fd] while the window is paused and fd is below
 * pcount_cap, else the connection. Every hook updates that place, and each change of place copies them
 * (frames_window() when the window opens or closes, pcount_cover() when the array grows, framing_enable()), so
 * a pause loses no byte, request or response. A descriptor without a connection counts into an entry nothing
 * reads; accept zeroes the entry.
 */
struct mux_fd_counts {
    uint32_t rx, tx;          /* rx_bytes_total and tx_bytes_total, mod 2^32 */
    uint32_t nreq, nresp;
    uint32_t req_end, resp_end;
};
#define MUX_PCOUNT_MIN 1024U
#define MUX_PCOUNT_MAX (1U << 16)

_Static_assert(sizeof(struct mux_stamp) == 20, "mux_stamp must be 20 bytes");
_Static_assert(sizeof(struct mux_trace_conn) == 64, "mux_trace_conn must be 64 bytes");

struct mux_trace_worker {
    uint32_t              worker_id;
    uint32_t              tid;
    struct sb_trace_ctrl *ctrl;
    struct sb_ring_header *hdr;
    uint8_t              *area;            /* compact records (byte stream) */
    size_t                ring_bytes;
    uint64_t              capacity;        /* bytes */
    uint64_t              local_write_idx; /* bytes */
    uint64_t              published;       /* the write_idx last stored to the header */
    uint64_t              local_dropped;
    uint32_t              next_conn_id;
    uint16_t              hdr_cpu;
    uint8_t               cpu_set;         /* hdr_cpu is in the header (SB_RING2_F_CPU) */
    uint64_t              sync_interval_tsc;
    uint64_t              last_sync_tsc;
    uint64_t              last_epoll_ret;
    uint64_t              idle_coalesce_tsc;
    uint64_t              pending_idle_enter;
    uint64_t              pending_idle_exit;
    uint32_t              last_active;
    uint16_t              pending_idle_cpu;
    uint8_t               has_epoll_ret;
    uint8_t               in_idle;
    uint8_t               has_pending_idle;
    uint8_t               framed;          /* the application marks requests: version-3 ring */
    uint8_t               framing_refused; /* a framing hook came after an unframed MUX_REQ */
    uint64_t              unframed_reqs;   /* SB_REC_MUX_REQ records attempted */
    uint64_t              stamp_alloc_fail;
    uint64_t              frame_errors;    /* framing hook offsets the stamps contradict */
    struct mux_trace_conn *cache_conn;     /* the framing hooks' last connection */
    int                   cache_fd;
    uint32_t              pcount_cap;      /* entries of pcount: descriptors below count there while paused */
    uint32_t              pcount_failed;   /* pcount growths without memory */
    struct mux_fd_counts  *pcount;
    struct mux_trace_conn *table;
    uint32_t              table_cap;
    uint32_t              table_count;
    uint32_t              table_tombstones;
};

/*
 * The worker of the calling thread's last recv or send hook, which the
 * application's framing hooks act on. Caladan's uthreads move between
 * kthreads; their worker is the uthread's.
 */
static __thread struct mux_trace_worker *mux_trace_tls_worker;
#if defined(USE_CALADAN)
extern struct mux_trace_worker *mux_caladan_trace_worker(void);
static inline struct mux_trace_worker *app_worker(void) { return mux_caladan_trace_worker(); }
#else
static inline struct mux_trace_worker *app_worker(void) { return mux_trace_tls_worker; }
#endif
static inline void app_worker_set(struct mux_trace_worker *w)
{
#if defined(USE_CALADAN)
    (void)w;
#else
    mux_trace_tls_worker = w;
#endif
}

/* Stamp ring and paused-counter storage; the unit test substitutes allocators that fail on demand. */
#ifndef MUX_TRACE_STAMP_ALLOC
#define MUX_TRACE_STAMP_ALLOC(n) malloc(n)
#endif
#ifndef MUX_TRACE_PCOUNT_ALLOC
#define MUX_TRACE_PCOUNT_ALLOC(n) calloc(1, (n))
#endif
#define MUX_STAMP_INIT_CAP 4U

static inline uint64_t mux_trace_rdtsc_serialized(void)
{
#if defined(__x86_64__) || defined(__i386__)
    uint32_t lo, hi;
    __asm__ __volatile__("lfence\n\trdtsc" : "=a"(lo), "=d"(hi) :: "memory");
    return ((uint64_t)hi << 32) | lo;
#else
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
#endif
}

static inline uint64_t mux_trace_rdtscp(uint16_t *cpu_out)
{
#if defined(__x86_64__) || defined(__i386__)
    uint32_t lo, hi, aux;
    __asm__ __volatile__("rdtscp" : "=a"(lo), "=d"(hi), "=c"(aux));
    if (cpu_out) *cpu_out = (uint16_t)(aux & 0xFFFU);
    return ((uint64_t)hi << 32) | lo;
#else
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    if (cpu_out) *cpu_out = 0;
    return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
#endif
}

/*
 * Per-thread CPU cache. While the calling thread's affinity mask is exactly
 * the CPU rdtscp reports, a hook takes that CPU and a plain rdtsc; any other
 * thread (unpinned, or a mask of several CPUs) keeps rdtscp. The cache is per
 * OS thread, not per worker (a worker may run on several threads, as Caladan's
 * uthreads do). Each thread re-checks its mask with sched_getaffinity() on its
 * first hook after check_tsc, one clock-sync interval (~50 ms) after the last
 * check, so a thread re-pinned elsewhere is picked up within one interval.
 */
struct mux_trace_cpu_cache {
    uint64_t check_tsc;
    uint16_t cpu;
    uint8_t  pinned;
};

static __thread struct mux_trace_cpu_cache mux_trace_tls_cpu;
static uint64_t cpu_check_interval_tsc = 1;

#if defined(__x86_64__) || defined(__i386__)
static __attribute__((noinline)) uint64_t mux_trace_tsc_cpu_slow(uint16_t *cpu_out)
{
    struct mux_trace_cpu_cache *c = &mux_trace_tls_cpu;
    uint64_t t = mux_trace_rdtscp(cpu_out);
    if (t >= c->check_tsc) {
        cpu_set_t set;
        c->pinned = (sched_getaffinity(0, sizeof(set), &set) == 0 &&
                     CPU_COUNT(&set) == 1 && CPU_ISSET(*cpu_out, &set)) ? 1 : 0;
        c->cpu = *cpu_out;
        c->check_tsc = t + __atomic_load_n(&cpu_check_interval_tsc, __ATOMIC_RELAXED);
    }
    return t;
}
#endif

static inline uint64_t mux_trace_tsc_cpu(uint16_t *cpu_out)
{
#if defined(__x86_64__) || defined(__i386__)
    const struct mux_trace_cpu_cache *c = &mux_trace_tls_cpu;
    if (__builtin_expect(c->pinned, 1)) {
        uint64_t t = mux_trace_rdtsc();
        if (__builtin_expect(t < c->check_tsc, 1)) {
            *cpu_out = c->cpu;
            return t;
        }
    }
    return mux_trace_tsc_cpu_slow(cpu_out);
#else
    return mux_trace_rdtscp(cpu_out);
#endif
}

static uint64_t cached_tsc_hz = 0;

static uint64_t estimate_tsc_hz_hint(void)
{
    uint64_t hz = __atomic_load_n(&cached_tsc_hz, __ATOMIC_ACQUIRE);
    if (hz != 0)
        return hz;

#if defined(__x86_64__) || defined(__i386__)
    unsigned int max_leaf = __get_cpuid_max(0, NULL);
    if (max_leaf >= 0x15U) {
        unsigned int eax = 0, ebx = 0, ecx = 0, edx = 0;
        __cpuid(0x15U, eax, ebx, ecx, edx);
        if (eax != 0 && ebx != 0 && ecx != 0) {
            hz = ((uint64_t)ecx * (uint64_t)ebx) / (uint64_t)eax;
        }
    }
#endif

    if (hz == 0) {
        /* 500 us VDSO spin calibration (no syscalls, safe in Caladan). */
        struct timespec ts0, ts1;
        clock_gettime(CLOCK_MONOTONIC, &ts0);
        uint64_t t0 = mux_trace_rdtsc_serialized();
        uint64_t ns0 = (uint64_t)ts0.tv_sec * 1000000000ULL + (uint64_t)ts0.tv_nsec;
        uint64_t ns1 = ns0;
        uint64_t t1 = t0;
        while (ns1 - ns0 < 500000ULL) {
            clock_gettime(CLOCK_MONOTONIC, &ts1);
            t1 = mux_trace_rdtsc_serialized();
            ns1 = (uint64_t)ts1.tv_sec * 1000000000ULL + (uint64_t)ts1.tv_nsec;
        }
        uint64_t dns = ns1 - ns0;
        uint64_t dtsc = t1 - t0;
        if (dns > 0 && dtsc > 0) {
            hz = (uint64_t)((__uint128_t)dtsc * 1000000000ULL / dns);
        }
    }

    if (hz != 0)
        __atomic_store_n(&cached_tsc_hz, hz, __ATOMIC_RELEASE);
    return hz;
}

static inline uint32_t fd_hash(int fd)
{
    uint32_t x = (uint32_t)fd;
    x ^= x >> 16;
    x *= 0x45d9f3bU;
    x ^= x >> 16;
    return x;
}

static int table_rehash(struct mux_trace_worker *w, uint32_t new_cap)
{
    int in_rt = trace_preempt_disable();
    struct mux_trace_conn *new_tbl = calloc(new_cap, sizeof(*new_tbl));
    trace_preempt_enable(in_rt);
    if (!new_tbl)
        return -1;

    uint32_t mask = new_cap - 1U;
    uint32_t old_cap = w->table_cap;
    struct mux_trace_conn *old_tbl = w->table;

    for (uint32_t i = 0; i < old_cap; i++) {
        if (old_tbl[i].state != SLOT_OCCUPIED)
            continue;
        uint32_t idx = fd_hash(old_tbl[i].fd) & mask;
        while (new_tbl[idx].state == SLOT_OCCUPIED)
            idx = (idx + 1U) & mask;
        new_tbl[idx] = old_tbl[i];
    }

    w->table = new_tbl;
    w->table_cap = new_cap;
    w->table_tombstones = 0;
    w->cache_conn = NULL;

    in_rt = trace_preempt_disable();
    free(old_tbl);
    trace_preempt_enable(in_rt);
    return 0;
}

static struct mux_trace_conn *conn_find(struct mux_trace_worker *w, int fd)
{
    if (fd < 0 || !w->table)
        return NULL;
    uint32_t mask = w->table_cap - 1U;
    uint32_t idx = fd_hash(fd) & mask;
    for (;;) {
        struct mux_trace_conn *c = &w->table[idx];
        if (c->state == SLOT_EMPTY)
            return NULL;
        if (c->state == SLOT_OCCUPIED && c->fd == fd)
            return c;
        idx = (idx + 1U) & mask;
    }
}

static struct mux_trace_conn *conn_upsert(struct mux_trace_worker *w, int fd)
{
    if (fd < 0 || !w->table)
        return NULL;

    if ((uint64_t)(w->table_count + w->table_tombstones + 1U) * 10ULL >=
        (uint64_t)w->table_cap * 7ULL) {
        uint32_t new_cap = ((uint64_t)w->table_count * 10ULL >= (uint64_t)w->table_cap * 5ULL)
            ? (w->table_cap * 2U)
            : w->table_cap;
        if (new_cap >= w->table_cap) {
            if (table_rehash(w, new_cap) < 0 && w->table_count + 1U >= w->table_cap)
                return NULL;
        }
    }

    uint32_t mask = w->table_cap - 1U;
    uint32_t idx = fd_hash(fd) & mask;
    struct mux_trace_conn *first_tomb = NULL;

    for (;;) {
        struct mux_trace_conn *c = &w->table[idx];
        if (c->state == SLOT_EMPTY) {
            struct mux_trace_conn *dst = first_tomb ? first_tomb : c;
            if (dst->state == SLOT_TOMBSTONE)
                w->table_tombstones--;
            memset(dst, 0, sizeof(*dst));
            dst->fd = fd;
            dst->state = SLOT_OCCUPIED;
            w->table_count++;
            return dst;
        }
        if (c->state == SLOT_OCCUPIED && c->fd == fd) {
            return c;
        }
        if (c->state == SLOT_TOMBSTONE && !first_tomb) {
            first_tomb = c;
        }
        idx = (idx + 1U) & mask;
    }
}

static void frames_free(struct mux_trace_frames *fr)
{
    if (!fr)
        return;
    int in_rt = trace_preempt_disable();
    free(fr->r.buf);
    free(fr->q.buf);
    free(fr->s.buf);
    free(fr);
    trace_preempt_enable(in_rt);
}

/* Before a connection's slot is cleared or reused: its stamps go, the framing hooks' cache forgets it. */
static void conn_release(struct mux_trace_worker *w, struct mux_trace_conn *c)
{
    if (w->framed && !c->is_listener) {
        frames_free(c->fr);
        c->fr = NULL;
    }
    if (w->cache_conn == c)
        w->cache_conn = NULL;
}

static inline void conn_cache(struct mux_trace_worker *w, int fd, struct mux_trace_conn *c)
{
    w->cache_conn = c;
    w->cache_fd = fd;
}

/* conn_find() for the framing hooks, which mostly follow a recv or send hook on the same connection. */
static inline struct mux_trace_conn *conn_cached(struct mux_trace_worker *w, int fd)
{
    if (__builtin_expect(w->cache_conn != NULL && w->cache_fd == fd, 1))
        return w->cache_conn;
    struct mux_trace_conn *c = conn_find(w, fd);
    if (c)
        conn_cache(w, fd, c);
    return c;
}

/*
 * A stamp the tracer had no memory for: counted in the header (stamp_alloc_fail), one line on stderr the first
 * time; the requests it would have timed get no record and count in dropped.
 */
static void note_alloc_fail(struct mux_trace_worker *w, const char *what, size_t bytes)
{
    struct sb_ring2_hdr_tail *tail = (struct sb_ring2_hdr_tail *)w->hdr->reserved;
    if (w->stamp_alloc_fail++ == 0)
        fprintf(stderr, "mux_trace: worker %u: no memory for %s (%zu B): the requests it would time get no "
                "record (stamp_alloc_fail and dropped count them)\n", w->worker_id, what, bytes);
    __atomic_store_n(&tail->stamp_alloc_fail, w->stamp_alloc_fail, __ATOMIC_RELAXED);
}

/* A new connection's stamps, empty (its byte and request counts start at 0 too). */
static struct mux_trace_frames *frames_new(struct mux_trace_worker *w)
{
    int in_rt = trace_preempt_disable();
    struct mux_trace_frames *fr = MUX_TRACE_STAMP_ALLOC(sizeof(*fr));
    trace_preempt_enable(in_rt);
    if (!fr) {
        note_alloc_fail(w, "a connection's stamps", sizeof(*fr));
        return NULL;
    }
    memset(fr, 0, sizeof(*fr));
    return fr;
}

static void conn_remove(struct mux_trace_worker *w, int fd)
{
    struct mux_trace_conn *c = conn_find(w, fd);
    if (!c)
        return;
    conn_release(w, c);
    c->state = SLOT_TOMBSTONE;
    w->table_count--;
    w->table_tombstones++;
}

static inline void counts_to_pcount(struct mux_trace_worker *w, const struct mux_trace_conn *c)
{
    struct mux_fd_counts *p = &w->pcount[c->fd];
    p->rx = (uint32_t)c->rx_bytes_total;
    p->tx = (uint32_t)c->tx_bytes_total;
    p->nreq = c->nreq;
    p->nresp = c->nresp;
    p->req_end = c->req_end;
    p->resp_end = c->resp_end;
}

static inline void counts_from_pcount(const struct mux_trace_worker *w, struct mux_trace_conn *c)
{
    const struct mux_fd_counts *p = &w->pcount[c->fd];
    c->rx_bytes_total += (uint32_t)(p->rx - (uint32_t)c->rx_bytes_total);
    c->tx_bytes_total += (uint32_t)(p->tx - (uint32_t)c->tx_bytes_total);
    c->nreq = p->nreq;
    c->nresp = p->nresp;
    c->req_end = p->req_end;
    c->resp_end = p->resp_end;
}

/*
 * pcount covers descriptor fd from here on (a framed worker's accept and framing_enable()): the descriptors it
 * newly covers take their counters from their connections. Without memory pcount stays as it was, and those
 * descriptors keep counting in their connections while paused, as descriptors above MUX_PCOUNT_MAX do.
 */
static void pcount_cover(struct mux_trace_worker *w, int fd)
{
    if (fd < 0 || (uint32_t)fd < w->pcount_cap || (uint32_t)fd >= MUX_PCOUNT_MAX)
        return;
    uint32_t old = w->pcount_cap, cap = old ? old : MUX_PCOUNT_MIN;
    while (cap <= (uint32_t)fd)
        cap *= 2U;
    int in_rt = trace_preempt_disable();
    struct mux_fd_counts *p = MUX_TRACE_PCOUNT_ALLOC((size_t)cap * sizeof(*p));
    if (p) {
        if (old)
            memcpy(p, w->pcount, (size_t)old * sizeof(*p));
        free(w->pcount);
    }
    trace_preempt_enable(in_rt);
    if (!p) {
        if (w->pcount_failed++ == 0)
            fprintf(stderr, "mux_trace: worker %u: no memory for %u paused counters: descriptors from %u count "
                    "in their connections while paused\n", w->worker_id, cap, old);
        return;
    }
    w->pcount = p;
    w->pcount_cap = cap;
    for (uint32_t i = 0; i < w->table_cap; i++) {
        const struct mux_trace_conn *c = &w->table[i];
        if (c->state == SLOT_OCCUPIED && !c->is_listener && (uint32_t)c->fd >= old && (uint32_t)c->fd < cap)
            counts_to_pcount(w, c);
    }
}

/* A connection's stamps start over: the requests and responses before have no record. */
static void frames_reset(struct mux_trace_conn *c)
{
    struct mux_trace_frames *fr = c->fr;
    if (!fr)
        return;
    fr->r.head = fr->r.count = 0;
    fr->q.head = fr->q.count = 0;
    fr->s.head = fr->s.count = 0;
    fr->q_base = c->nreq;
    fr->lost_lo = fr->lost_hi = 0;
    fr->rx_from = (uint32_t)c->rx_bytes_total;
    fr->tx_from = (uint32_t)c->tx_bytes_total;
    fr->rx_lost = fr->tx_lost = 0;
}

/*
 * A framed worker's window opens (active) or closes, before last_active changes: the counters move between
 * pcount and the connections, and on opening every connection's stamps start over. Once per change of the
 * window, so no hook checks a connection's stamps against it.
 */
static __attribute__((noinline)) void frames_window(struct mux_trace_worker *w, uint32_t active)
{
    for (uint32_t i = 0; i < w->table_cap; i++) {
        struct mux_trace_conn *c = &w->table[i];
        if (c->state != SLOT_OCCUPIED || c->is_listener)
            continue;
        int counted_in_pcount = (uint32_t)c->fd < w->pcount_cap;
        if (active) {
            if (counted_in_pcount)
                counts_from_pcount(w, c);
            frames_reset(c);
        } else if (counted_in_pcount) {
            counts_to_pcount(w, c);
        }
    }
}

static int sockaddr_to_ip4(const struct sockaddr *sa, socklen_t len,
                           uint32_t *ip_out, uint16_t *port_out)
{
    if (!sa)
        return 0;
    if (sa->sa_family == AF_INET && len >= (socklen_t)sizeof(struct sockaddr_in)) {
        struct sockaddr_in in;
        memcpy(&in, sa, sizeof(in));
        *ip_out = ntohl(in.sin_addr.s_addr);
        *port_out = ntohs(in.sin_port);
        return 1;
    }
    if (sa->sa_family == AF_INET6 && len >= (socklen_t)sizeof(struct sockaddr_in6)) {
        struct sockaddr_in6 in6;
        memcpy(&in6, sa, sizeof(in6));
        static const uint8_t v4mapped[12] = {
            0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff
        };
        if (memcmp(in6.sin6_addr.s6_addr, v4mapped, 12) == 0) {
            uint32_t net_ip;
            memcpy(&net_ip, in6.sin6_addr.s6_addr + 12, sizeof(net_ip));
            *ip_out = ntohl(net_ip);
        } else {
            *ip_out = 0;
        }
        *port_out = ntohs(in6.sin6_port);
        return 1;
    }
    return 0;
}

static inline uint8_t *ring_reserve(struct mux_trace_worker *w, uint32_t n)
{
    uint64_t idx = w->local_write_idx;
    if (__builtin_expect(idx + n > w->capacity, 0)) {
        w->local_dropped++;
        __atomic_store_n(&w->hdr->dropped, w->local_dropped, __ATOMIC_RELAXED);
        return NULL;
    }
    return w->area + idx;
}

/* Takes n reserved bytes; the reader sees them at the next ring_publish(). */
static inline void ring_commit(struct mux_trace_worker *w, uint32_t n)
{
    w->local_write_idx += n;
#if MUX_TRACE_STORE == 1
    if (__builtin_expect(w->local_write_idx < w->capacity, 1))
        __asm__ __volatile__("prefetchw %0" : : "m"(w->area[w->local_write_idx]));
#endif
}

/* Stores write_idx once for every record committed since the last call (one per hook call). */
static inline void ring_publish(struct mux_trace_worker *w)
{
    if (w->local_write_idx != w->published) {
#if MUX_TRACE_STORE == 2
        _mm_sfence();
#endif
        w->published = w->local_write_idx;
        __atomic_store_n(&w->hdr->write_idx, w->published, __ATOMIC_RELEASE);
    }
}

static inline void ring_write(struct mux_trace_worker *w, const void *rec, uint32_t n)
{
    uint8_t *slot = ring_reserve(w, n);
    if (!slot)
        return;
    for (uint32_t i = 0; i < n / 8U; i++) {
        uint64_t v;
        memcpy(&v, (const uint8_t *)rec + 8U * i, sizeof(v));
        put64(slot, i, v);
    }
    ring_commit(w, n);
}

/*
 * The cpu field of a compact record written on `cpu` by the calling thread: 0 without SB_REC2_F_CPU while the
 * thread is pinned to the ring's header CPU (its first record while pinned puts that CPU in the header), else
 * `cpu` with SB_REC2_F_CPU. mux_trace_tsc_cpu() keeps mux_trace_tls_cpu.pinned current.
 */
static inline uint8_t ring_cpu_flag(struct mux_trace_worker *w, uint16_t cpu, uint16_t *rec_cpu)
{
    if (__builtin_expect(mux_trace_tls_cpu.pinned, 1)) {
        if (__builtin_expect(w->cpu_set && cpu == w->hdr_cpu, 1)) {
            *rec_cpu = 0;
            return 0;
        }
        if (!w->cpu_set) {
            struct sb_ring2_hdr_tail *tail = (struct sb_ring2_hdr_tail *)w->hdr->reserved;
            w->hdr_cpu = cpu;
            w->cpu_set = 1;
            tail->cpu2 = cpu;
            __atomic_store_n(&tail->flags2, (uint16_t)SB_RING2_F_CPU, __ATOMIC_RELEASE);
            *rec_cpu = 0;
            return 0;
        }
    }
    *rec_cpu = cpu;
    return SB_REC2_F_CPU;
}

static void emit_clock_sync(struct mux_trace_worker *w)
{
    struct timespec ts;
    uint16_t cpu = 0;
    uint64_t t_lo = mux_trace_rdtsc_serialized();
    clock_gettime(CLOCK_MONOTONIC, &ts);
    uint64_t t_mid = mux_trace_rdtscp(&cpu);
    uint64_t mono_ns = (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;

    w->last_sync_tsc = t_mid;

    struct sb_rec_clock_sync rec, *r = &rec;
    memset(r, 0, sizeof(*r));
    r->type = SB_REC_CLOCK_SYNC;
    r->flags = 0;
    r->cpu = cpu;
    r->tid = w->tid;
    r->rdtsc_lo = t_lo;
    r->mono_ns = mono_ns;
    r->rdtsc_mid = t_mid;
    r->nic_clk_ticks = 0;
    r->rdtsc_hi = t_mid;
    r->aux = 0;
    ring_write(w, &rec, sizeof(rec));
}

static void emit_idle_span(struct mux_trace_worker *w, uint64_t enter_ts,
                           uint64_t exit_ts, uint16_t cpu)
{
    uint8_t *p = ring_reserve(w, sizeof(struct sb_rec2_idle_edge));
    if (!p)
        return;
    uint16_t rec_cpu;
    uint8_t flags = ring_cpu_flag(w, cpu, &rec_cpu);
    put64(p, 0, (uint64_t)SB_REC_IDLE_EDGE | (uint64_t)MUX_TRACE_IDLE_LAYER << 8 |
                (uint64_t)SB_IDLE_STATE_SPAN << 16 | (uint64_t)flags << 24 | (uint64_t)rec_cpu << 32);
    put64(p, 1, exit_ts);
    put64(p, 2, enter_ts);
    ring_commit(w, sizeof(struct sb_rec2_idle_edge));
}

static void flush_pending_idle(struct mux_trace_worker *w)
{
    if (!w->has_pending_idle)
        return;
    emit_idle_span(w, w->pending_idle_enter, w->pending_idle_exit, w->pending_idle_cpu);
    w->has_pending_idle = 0;
}

static inline void enter_idle_or_coalesce(struct mux_trace_worker *w, uint64_t ts, uint16_t cpu)
{
    w->in_idle = 1;
    if (w->has_pending_idle &&
        ts >= w->pending_idle_exit &&
        (ts - w->pending_idle_exit) <= w->idle_coalesce_tsc) {
        /* Coalesce: keep pending_idle_enter/cpu; clear has_pending_idle while in_idle == 1. */
        w->has_pending_idle = 0;
    } else {
        flush_pending_idle(w);
        w->pending_idle_enter = ts;
        w->pending_idle_cpu = cpu;
    }
}

static inline int check_ctrl_active(struct mux_trace_worker *w, uint32_t active, uint64_t now_tsc)
{
    if (__builtin_expect(active != w->last_active, 0)) {
        if (w->last_active != 0 && active == 0) {
            if (w->in_idle) {
                w->in_idle = 0;
                w->pending_idle_exit = now_tsc;
                w->has_pending_idle = 1;
            }
            if (w->has_pending_idle) {
                flush_pending_idle(w);
            }
        }
        if (w->framed)
            frames_window(w, active);
        w->last_active = active;
        w->in_idle = 0;
        w->has_pending_idle = 0;
        emit_clock_sync(w);
    } else if (active &&
               __builtin_expect(now_tsc >= w->last_sync_tsc &&
                                (now_tsc - w->last_sync_tsc) >= w->sync_interval_tsc, 0)) {
        emit_clock_sync(w);
    }
    return active != 0;
}

static inline uint32_t calc_delta(uint64_t anchor, uint64_t earlier)
{
    if (earlier == 0 || anchor < earlier)
        return SB_DELTA_NONE;
    uint64_t diff = anchor - earlier;
    if (diff >= (uint64_t)SB_DELTA_NONE)
        return SB_DELTA_NONE;
    return (uint32_t)diff;
}

static long parse_ring_mb(void)
{
    const char *env = getenv("STACKBENCH_MUX_RING_MB");
    if (!env || !env[0])
        env = getenv("STACKBENCH_TRACE_RING_MB");
    if (!env || !env[0])
        return MUX_TRACE_DEFAULT_MB;
    errno = 0;
    char *end = NULL;
    long val = strtol(env, &end, 10);
    if (end == env || *end != '\0')
        return MUX_TRACE_DEFAULT_MB;
    if (errno == ERANGE)
        return (val == LONG_MAX) ? MUX_TRACE_MAX_MB : MUX_TRACE_DEFAULT_MB;
    if (val <= 0)
        return MUX_TRACE_DEFAULT_MB;
    if (val < MUX_TRACE_MIN_MB)
        val = MUX_TRACE_MIN_MB;
    if (val > MUX_TRACE_MAX_MB)
        val = MUX_TRACE_MAX_MB;
    return val;
}

static void prefault_ring_pages(void *map, size_t len)
{
    long page_sz = sysconf(_SC_PAGESIZE);
    size_t step = (page_sz > 0) ? (size_t)page_sz : 4096U;
    volatile uint8_t *p = (volatile uint8_t *)map;
    for (size_t off = 0; off < len; off += step) {
        p[off] = 0;
    }
}

int mux_trace_enabled(void)
{
    const char *dir = getenv("STACKBENCH_TRACE_DIR");
    return (dir != NULL && dir[0] != '\0');
}

struct mux_trace_worker *mux_trace_worker_init(uint32_t worker_id, const char *backend_name)
{
    const char *dir = getenv("STACKBENCH_TRACE_DIR");
    if (!dir || !dir[0])
        return NULL;

    uint64_t tsc_hz = estimate_tsc_hz_hint();

    int in_rt = trace_preempt_disable();

    struct mux_trace_worker *w = calloc(1, sizeof(*w));
    if (!w) {
        trace_preempt_enable(in_rt);
        fprintf(stderr, "mux_trace: worker %u calloc failed: %s\n",
                worker_id, strerror(errno));
        return NULL;
    }

    w->table = calloc(MUX_TRACE_INIT_CAP, sizeof(*w->table));
    if (!w->table) {
        free(w);
        trace_preempt_enable(in_rt);
        fprintf(stderr, "mux_trace: worker %u table calloc failed: %s\n",
                worker_id, strerror(errno));
        return NULL;
    }
    w->table_cap = MUX_TRACE_INIT_CAP;
    w->worker_id = worker_id;
    w->tid = (uint32_t)syscall(SYS_gettid);
    w->sync_interval_tsc = (tsc_hz > 0) ? (tsc_hz / 20ULL) : 150000000ULL;
    __atomic_store_n(&cpu_check_interval_tsc, w->sync_interval_tsc, __ATOMIC_RELAXED);
    w->idle_coalesce_tsc = (tsc_hz >= 500000ULL) ? (tsc_hz / 500000ULL) : 4000ULL;

    /* 1. Open and mmap <dir>/ctrl (64 bytes). */
    char ctrl_path[PATH_MAX];
    int n = snprintf(ctrl_path, sizeof(ctrl_path), "%s/ctrl", dir);
    if (n <= 0 || (size_t)n >= sizeof(ctrl_path)) {
        free(w->table);
        free(w);
        trace_preempt_enable(in_rt);
        fprintf(stderr, "mux_trace: ctrl path too long for dir=%s\n", dir);
        return NULL;
    }

    int ctrl_fd = open(ctrl_path, O_RDWR | O_CREAT, 0644);
    if (ctrl_fd < 0) {
        fprintf(stderr, "mux_trace: open(%s) failed: %s\n", ctrl_path, strerror(errno));
        free(w->table);
        free(w);
        trace_preempt_enable(in_rt);
        return NULL;
    }

    struct stat st;
    if (fstat(ctrl_fd, &st) < 0 || st.st_size < (off_t)sizeof(struct sb_trace_ctrl)) {
        if (ftruncate(ctrl_fd, (off_t)sizeof(struct sb_trace_ctrl)) < 0) {
            fprintf(stderr, "mux_trace: ftruncate(%s) failed: %s\n", ctrl_path, strerror(errno));
            close(ctrl_fd);
            free(w->table);
            free(w);
            trace_preempt_enable(in_rt);
            return NULL;
        }
        (void)posix_fallocate(ctrl_fd, 0, (off_t)sizeof(struct sb_trace_ctrl));
    }

    void *ctrl_map = mmap(NULL, sizeof(struct sb_trace_ctrl),
                          PROT_READ | PROT_WRITE, MAP_SHARED | MAP_POPULATE, ctrl_fd, 0);
    if (ctrl_map == MAP_FAILED) {
        ctrl_map = mmap(NULL, sizeof(struct sb_trace_ctrl),
                        PROT_READ | PROT_WRITE, MAP_SHARED, ctrl_fd, 0);
    }
    close(ctrl_fd);
    if (ctrl_map == MAP_FAILED) {
        fprintf(stderr, "mux_trace: mmap(%s) failed: %s\n", ctrl_path, strerror(errno));
        free(w->table);
        free(w);
        trace_preempt_enable(in_rt);
        return NULL;
    }
    w->ctrl = (struct sb_trace_ctrl *)ctrl_map;

    uint32_t expected_magic = 0;
    if (__atomic_compare_exchange_n(&w->ctrl->magic, &expected_magic, SB_CTRL_MAGIC,
                                    0, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
        __atomic_store_n(&w->ctrl->version, SB_CTRL_VERSION, __ATOMIC_RELEASE);
    } else {
        uint32_t expected_ver = 0;
        __atomic_compare_exchange_n(&w->ctrl->version, &expected_ver, SB_CTRL_VERSION,
                                    0, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE);
    }

    /* 2. Open and mmap <dir>/mux_<pid>_w<wid>.ring. */
    uint32_t pid = (uint32_t)getpid();
    char ring_path[PATH_MAX];
    n = snprintf(ring_path, sizeof(ring_path), "%s/mux_%u_w%u.ring", dir, pid, worker_id);
    if (n <= 0 || (size_t)n >= sizeof(ring_path)) {
        munmap(w->ctrl, sizeof(struct sb_trace_ctrl));
        free(w->table);
        free(w);
        trace_preempt_enable(in_rt);
        fprintf(stderr, "mux_trace: ring path too long for dir=%s\n", dir);
        return NULL;
    }

    long ring_mb = parse_ring_mb();
    size_t ring_bytes = (size_t)ring_mb * 1024ULL * 1024ULL;

    int ring_fd = open(ring_path, O_RDWR | O_CREAT | O_TRUNC, 0644);
    if (ring_fd < 0) {
        fprintf(stderr, "mux_trace: open(%s) failed: %s\n", ring_path, strerror(errno));
        munmap(w->ctrl, sizeof(struct sb_trace_ctrl));
        free(w->table);
        free(w);
        trace_preempt_enable(in_rt);
        return NULL;
    }

    if (ftruncate(ring_fd, (off_t)ring_bytes) < 0) {
        fprintf(stderr, "mux_trace: ftruncate(%s) failed: %s\n", ring_path, strerror(errno));
        close(ring_fd);
        munmap(w->ctrl, sizeof(struct sb_trace_ctrl));
        free(w->table);
        free(w);
        trace_preempt_enable(in_rt);
        return NULL;
    }
    (void)posix_fallocate(ring_fd, 0, (off_t)ring_bytes);

    void *ring_map = mmap(NULL, ring_bytes, PROT_READ | PROT_WRITE,
                          MAP_SHARED | MAP_POPULATE, ring_fd, 0);
    if (ring_map == MAP_FAILED) {
        ring_map = mmap(NULL, ring_bytes, PROT_READ | PROT_WRITE,
                        MAP_SHARED, ring_fd, 0);
    }
    close(ring_fd);
    if (ring_map == MAP_FAILED) {
        fprintf(stderr, "mux_trace: mmap(%s) failed: %s\n", ring_path, strerror(errno));
        munmap(w->ctrl, sizeof(struct sb_trace_ctrl));
        free(w->table);
        free(w);
        trace_preempt_enable(in_rt);
        return NULL;
    }

    /* Write-prefault every 4 KiB page before publishing magic so the first
     * active pulse never hits kernel page-mkwrite / block-allocation faults. */
    prefault_ring_pages(ring_map, ring_bytes);

    w->ring_bytes = ring_bytes;
    w->hdr = (struct sb_ring_header *)ring_map;
    w->area = (uint8_t *)ring_map + sizeof(struct sb_ring_header);
    w->capacity = (ring_bytes - sizeof(struct sb_ring_header)) & ~(uint64_t)7U;
    w->local_write_idx = 0;
    w->published = 0;
    w->local_dropped = 0;

    memset(w->hdr, 0, sizeof(*w->hdr));
    w->hdr->version = SB_RING_VERSION_COMPACT;
    w->hdr->kind = SB_RING_MUX;
    w->hdr->pid = pid;
    w->hdr->tid = w->tid;
    w->hdr->port_or_worker = worker_id;
    w->hdr->queue_id = 0;
    w->hdr->hw_rx_ts = 0;
    w->hdr->capacity = w->capacity;
    w->hdr->write_idx = 0;
    w->hdr->dropped = 0;
    w->hdr->tsc_hz_hint = tsc_hz;
    if (backend_name && backend_name[0]) {
        strncpy(w->hdr->driver_name, backend_name, sizeof(w->hdr->driver_name) - 1);
        w->hdr->driver_name[sizeof(w->hdr->driver_name) - 1] = '\0';
    }
    __atomic_store_n(&w->hdr->magic, SB_RING_MAGIC, __ATOMIC_RELEASE);

    w->last_active = __atomic_load_n(&w->ctrl->active, __ATOMIC_ACQUIRE);

    trace_preempt_enable(in_rt);

    /* Emit initial CLOCK_SYNC at worker init. */
    emit_clock_sync(w);
    ring_publish(w);
    app_worker_set(w);
    fprintf(stderr, "mux_trace: worker %u (%s) mapped %s (cap=%llu)\n",
            worker_id, (backend_name && backend_name[0]) ? backend_name : "unknown",
            ring_path, (unsigned long long)w->capacity);
    return w;
}

void mux_trace_worker_fini(struct mux_trace_worker *w)
{
    if (!w)
        return;

    if (w->hdr) {
        if (w->in_idle) {
            w->in_idle = 0;
            w->pending_idle_exit = mux_trace_rdtsc();
            w->has_pending_idle = 1;
        }
        if (w->has_pending_idle) {
            flush_pending_idle(w);
        }
        ring_publish(w);
    }

    if (w->framed) {
        for (uint32_t i = 0; i < w->table_cap; i++) {
            if (w->table[i].state == SLOT_OCCUPIED)
                conn_release(w, &w->table[i]);
        }
    }
    if (mux_trace_tls_worker == w)
        mux_trace_tls_worker = NULL;

    int in_rt = trace_preempt_disable();
    if (w->hdr)
        munmap(w->hdr, w->ring_bytes);
    if (w->ctrl)
        munmap(w->ctrl, sizeof(struct sb_trace_ctrl));
    free(w->table);
    free(w->pcount);
    free(w);
    trace_preempt_enable(in_rt);
}

void mux_trace_on_bind_ip4(struct mux_trace_worker *w, int fd,
                           uint32_t srv_ip, uint16_t srv_port)
{
    if (!w || fd < 0)
        return;
    struct mux_trace_conn *c = conn_upsert(w, fd);
    if (!c)
        return;
    conn_release(w, c);
    memset(c, 0, sizeof(*c));
    c->fd = fd;
    c->state = SLOT_OCCUPIED;
    c->is_listener = 1;
    c->srv_ip = srv_ip;
    c->srv_port = srv_port;
}

void mux_trace_on_bind(struct mux_trace_worker *w, int fd,
                       const struct sockaddr *addr, socklen_t addrlen)
{
    if (!w || fd < 0 || !addr)
        return;
    uint32_t ip = 0;
    uint16_t port = 0;
    if (!sockaddr_to_ip4(addr, addrlen, &ip, &port))
        return;
    mux_trace_on_bind_ip4(w, fd, ip, port);
}

void mux_trace_on_accept_ip4(struct mux_trace_worker *w, int listen_fd, int client_fd,
                             uint32_t cli_ip, uint16_t cli_port,
                             uint32_t srv_ip, uint16_t srv_port)
{
    if (!w || client_fd < 0)
        return;

    /* Fall back to listen_fd binding when local ip or port is missing. */
    if ((srv_ip == 0 || srv_port == 0) && listen_fd >= 0) {
        struct mux_trace_conn *lst = conn_find(w, listen_fd);
        if (lst && lst->is_listener) {
            if (srv_ip == 0)
                srv_ip = lst->srv_ip;
            if (srv_port == 0)
                srv_port = lst->srv_port;
        }
    }

    struct mux_trace_conn *c = conn_upsert(w, client_fd);
    if (!c)
        return;
    conn_release(w, c);
    memset(c, 0, sizeof(*c));
    c->fd = client_fd;
    c->state = SLOT_OCCUPIED;
    c->is_listener = 0;
    c->cli_ip = cli_ip;
    c->cli_port = cli_port;
    c->srv_ip = srv_ip;
    c->srv_port = srv_port;
    c->conn_id = ++w->next_conn_id;
    if (w->framed) {
        c->fr = frames_new(w);
        pcount_cover(w, client_fd);
        if ((uint32_t)client_fd < w->pcount_cap)
            memset(&w->pcount[client_fd], 0, sizeof(w->pcount[client_fd]));
    }

    /* The request records name this connection by conn_id from here on. */
    struct sb_rec2_conn rec;
    memset(&rec, 0, sizeof(rec));
    rec.type = SB_REC_CONN;
    rec.conn_id = c->conn_id;
    rec.cli_ip = cli_ip;
    rec.srv_ip = srv_ip;
    rec.cli_port = cli_port;
    rec.srv_port = srv_port;
    ring_write(w, &rec, sizeof(rec));
    ring_publish(w);
}

void mux_trace_on_accept(struct mux_trace_worker *w, int listen_fd, int client_fd,
                         const struct sockaddr *peer_addr, socklen_t peer_len,
                         const struct sockaddr *local_addr, socklen_t local_len)
{
    if (!w || client_fd < 0)
        return;

    uint32_t cli_ip = 0, srv_ip = 0;
    uint16_t cli_port = 0, srv_port = 0;
    if (peer_addr)
        sockaddr_to_ip4(peer_addr, peer_len, &cli_ip, &cli_port);
    if (local_addr)
        sockaddr_to_ip4(local_addr, local_len, &srv_ip, &srv_port);

    mux_trace_on_accept_ip4(w, listen_fd, client_fd,
                            cli_ip, cli_port, srv_ip, srv_port);
}

void mux_trace_on_close(struct mux_trace_worker *w, int fd)
{
    if (!w || fd < 0)
        return;
    conn_remove(w, fd);
}

/* ---------------------------------------------------------------------------
 * Framed workers: per-request records from the application's framing hooks.
 * ------------------------------------------------------------------------ */

static inline int32_t sdiff(uint32_t a, uint32_t b)
{
    return (int32_t)(a - b);
}

static inline struct mux_stamp *stamp_at(const struct mux_stamp_ring *r, uint32_t i)
{
    return &r->buf[(r->head + i) & (r->cap - 1U)];
}

static inline void stamp_pop(struct mux_stamp_ring *r)
{
    r->head = (r->head + 1U) & (r->cap - 1U);
    r->count--;
}

/* Drops the stamps whose stream offset is at most `end`: no later request or response starts before it. */
static inline void stamps_prune(struct mux_stamp_ring *r, uint32_t end)
{
    while (r->count && sdiff(stamp_at(r, 0)->end, end) <= 0)
        stamp_pop(r);
}

static __attribute__((noinline)) int stamp_grow(struct mux_trace_worker *w, struct mux_stamp_ring *r)
{
    if (r->cap >= (1U << 26)) {
        note_alloc_fail(w, "a stamp ring past 2^26 stamps", (size_t)r->cap * 2U * sizeof(struct mux_stamp));
        return -1;
    }
    uint32_t cap = r->cap ? r->cap * 2U : MUX_STAMP_INIT_CAP;
    size_t bytes = (size_t)cap * sizeof(struct mux_stamp);
    int in_rt = trace_preempt_disable();
    struct mux_stamp *buf = MUX_TRACE_STAMP_ALLOC(bytes);
    if (buf) {
        uint32_t first = r->cap - r->head;
        if (first > r->count)
            first = r->count;
        if (r->count) {
            memcpy(buf, r->buf + r->head, first * sizeof(*buf));
            memcpy(buf + first, r->buf, (r->count - first) * sizeof(*buf));
        }
        free(r->buf);
    }
    trace_preempt_enable(in_rt);
    if (!buf) {
        note_alloc_fail(w, "a stamp ring", bytes);
        return -1;
    }
    r->buf = buf;
    r->head = 0;
    r->cap = cap;
    return 0;
}

/* 0 when the ring was full and could not grow: the stamp is not stored. */
static inline int stamp_push(struct mux_trace_worker *w, struct mux_stamp_ring *r,
                             uint64_t ts, uint32_t end, uint32_t d1, uint32_t d2)
{
    if (__builtin_expect(r->count == r->cap, 0) && stamp_grow(w, r) < 0)
        return 0;
    struct mux_stamp *s = stamp_at(r, r->count);
    s->ts = ts;
    s->end = end;
    s->d1 = d1;
    s->d2 = d2;
    r->count++;
    return 1;
}

/* Stream bytes [a, b) into the lost range [*lo, *hi) (its hull when one is set). */
static inline void range_add(uint8_t *set, uint32_t *lo, uint32_t *hi, uint32_t a, uint32_t b)
{
    if (!*set) {
        *set = 1;
        *lo = a;
        *hi = b;
        return;
    }
    if (sdiff(a, *lo) < 0)
        *lo = a;
    if (sdiff(b, *hi) > 0)
        *hi = b;
}

static inline int range_hits(uint8_t set, uint32_t lo, uint32_t hi, uint32_t a, uint32_t b)
{
    return set && sdiff(b, lo) > 0 && sdiff(hi, a) > 0;
}

/*
 * Request `idx` lost its stamps. The lost requests stay one range: requests stored since the range's end sit
 * at Q's tail and join it (popped there, never from another request), unless every earlier lost request has
 * had its response.
 */
static void lost_add(struct mux_trace_frames *fr, uint32_t idx, uint32_t nresp)
{
    if (fr->lost_lo == fr->lost_hi || sdiff(fr->lost_hi, nresp) <= 0) {
        fr->lost_lo = idx;
        fr->lost_hi = idx + 1U;
        return;
    }
    fr->q.count -= idx - fr->lost_hi;
    fr->lost_hi = idx + 1U;
}

static inline void drop_record(struct mux_trace_worker *w)
{
    w->local_dropped++;
    __atomic_store_n(&w->hdr->dropped, w->local_dropped, __ATOMIC_RELAXED);
}

static __attribute__((noinline)) void frame_error(struct mux_trace_worker *w, const struct mux_trace_conn *c,
                                                  const char *what, uint32_t start, uint32_t end, uint64_t total)
{
    if (w->frame_errors++ == 0)
        fprintf(stderr, "mux_trace: worker %u conn %u: %s [%u, %u) against %llu bytes the tracer saw: "
                "its record is dropped\n", w->worker_id, c->conn_id, what, start, end, (unsigned long long)total);
}

/* A paused hook's RX or TX bytes (see struct mux_fd_counts). */
static inline void paused_rx(struct mux_trace_worker *w, int fd, uint32_t n)
{
    if (__builtin_expect((uint32_t)fd < w->pcount_cap, 1)) {
        w->pcount[fd].rx += n;
        return;
    }
    struct mux_trace_conn *c = conn_find(w, fd);
    if (c && !c->is_listener)
        c->rx_bytes_total += n;
}

static inline void paused_tx(struct mux_trace_worker *w, int fd, uint32_t n)
{
    if (__builtin_expect((uint32_t)fd < w->pcount_cap, 1)) {
        w->pcount[fd].tx += n;
        return;
    }
    struct mux_trace_conn *c = conn_find(w, fd);
    if (c && !c->is_listener)
        c->tx_bytes_total += n;
}

static inline void recv_stamp(struct mux_trace_worker *w, struct mux_trace_conn *c, uint32_t n,
                              uint64_t t_enter, uint64_t t_exit)
{
    struct mux_trace_frames *fr = c->fr;
    if (!fr)
        return;
    uint32_t end = (uint32_t)c->rx_bytes_total;
    if (t_enter == 0)
        t_enter = t_exit;
    uint32_t dt3 = (w->has_epoll_ret && w->last_epoll_ret <= t_enter)
        ? calc_delta(t_enter, w->last_epoll_ret) : SB_DELTA_NONE;
    if (!stamp_push(w, &fr->r, t_enter, end, calc_delta(t_exit, t_enter), dt3))
        range_add(&fr->rx_lost, &fr->rx_lost_lo, &fr->rx_lost_hi, end - n, end);
}

static inline void send_stamp(struct mux_trace_worker *w, struct mux_trace_conn *c, uint32_t n,
                              uint64_t t_enter, uint64_t t_exit, uint16_t cpu)
{
    struct mux_trace_frames *fr = c->fr;
    if (!fr)
        return;
    uint32_t end = (uint32_t)c->tx_bytes_total;
    if (!stamp_push(w, &fr->s, t_exit, end, calc_delta(t_exit, t_enter), cpu))
        range_add(&fr->tx_lost, &fr->tx_lost_lo, &fr->tx_lost_hi, end - n, end);
}

/*
 * Stream bytes [start, end) against a FIFO of recv or send stamps: pops, in order, every stamp ending at or
 * before `end` (each stamp is popped once, so a call costs O(1) amortised) and copies the stamp holding byte
 * `start` to *first and the one holding byte end - 1 to *last. 0 when the stamps end before `end`.
 */
static inline int stamps_cover(struct mux_stamp_ring *r, uint32_t start, uint32_t end,
                               struct mux_stamp *first, struct mux_stamp *last)
{
    uint32_t mask = r->cap - 1U, h = r->head, n = r->count;
    int found = 0;
    /* Mostly one stamp holds every byte: a response in one send, a request in one recv. */
    if (__builtin_expect(n != 0, 1)) {
        const struct mux_stamp *s = &r->buf[h];
        if (sdiff(s->end, start) > 0 && sdiff(s->end, end) >= 0) {
            *first = *s;
            *last = *s;
            if (s->end == end) {
                r->head = (h + 1U) & mask;
                r->count = n - 1U;
            }
            return 1;
        }
    }
    while (n && sdiff(r->buf[h].end, start) <= 0) {
        h = (h + 1U) & mask;
        n--;
    }
    if (n) {
        *first = r->buf[h];
        while (n && sdiff(r->buf[h].end, end) < 0) {
            h = (h + 1U) & mask;
            n--;
        }
        if (n) {
            *last = r->buf[h];
            found = 1;
            if (r->buf[h].end == end) {
                h = (h + 1U) & mask;
                n--;
            }
        }
    }
    r->head = h;
    r->count = n;
    return found;
}

static inline uint32_t clamp_delta(uint64_t d)
{
    return d >= (uint64_t)SB_DELTA_NONE ? SB_DELTA_NONE : (uint32_t)d;
}

/* The Q stamp of a request from its first (`first`) and last (`last`) recv; 0 when Q could not grow. */
static inline int request_push(struct mux_trace_worker *w, struct mux_trace_frames *fr, uint32_t end,
                               const struct mux_stamp *first, const struct mux_stamp *last)
{
    uint32_t d1 = (last->d1 != SB_DELTA_NONE) ? clamp_delta(last->ts + last->d1 - first->ts) : SB_DELTA_NONE;
    return stamp_push(w, &fr->q, first->ts, end, d1, first->d2);
}

/* request_stamp() off its steady state: offsets the stamps contradict, lost recv stamps, a request that began
 * before the window. */
static __attribute__((noinline)) void request_stamp_slow(struct mux_trace_worker *w, struct mux_trace_conn *c,
                                                         struct mux_trace_frames *fr, uint32_t idx,
                                                         uint32_t start, uint32_t end)
{
    if (sdiff(end, start) <= 0 || sdiff((uint32_t)c->rx_bytes_total, end) < 0) {
        frame_error(w, c, "request", start, end, c->rx_bytes_total);
        lost_add(fr, idx, c->nresp);
        return;
    }
    int lost = range_hits(fr->rx_lost, fr->rx_lost_lo, fr->rx_lost_hi, start, end);
    if (fr->rx_lost && sdiff(end, fr->rx_lost_hi) >= 0)
        fr->rx_lost = 0;
    if (!lost && sdiff(start, fr->rx_from) >= 0) {
        struct mux_stamp first, last;
        if (!stamps_cover(&fr->r, start, end, &first, &last)) {
            frame_error(w, c, "request without its recv", start, end, c->rx_bytes_total);
            lost_add(fr, idx, c->nresp);
        } else if (!request_push(w, fr, end, &first, &last)) {
            lost_add(fr, idx, c->nresp);
        }
        return;
    }
    stamps_prune(&fr->r, end);
    /* A request that began before the window holds its place in Q, with no stamp (ts 0). */
    if (lost || !stamp_push(w, &fr->q, 0, end, SB_DELTA_NONE, SB_DELTA_NONE))
        lost_add(fr, idx, c->nresp);
}

/* Request `idx`, RX bytes [start, end): its Q stamp from the recvs that returned its first and last byte. */
static inline void request_stamp(struct mux_trace_worker *w, struct mux_trace_conn *c,
                                 struct mux_trace_frames *fr, uint32_t idx, uint32_t start, uint32_t end)
{
    if (__builtin_expect(sdiff(end, start) <= 0 || sdiff((uint32_t)c->rx_bytes_total, end) < 0 || fr->rx_lost ||
                         sdiff(start, fr->rx_from) < 0, 0)) {
        request_stamp_slow(w, c, fr, idx, start, end);
        return;
    }
    struct mux_stamp first, last;
    if (__builtin_expect(!stamps_cover(&fr->r, start, end, &first, &last), 0)) {
        frame_error(w, c, "request without its recv", start, end, c->rx_bytes_total);
        lost_add(fr, idx, c->nresp);
        return;
    }
    if (!request_push(w, fr, end, &first, &last))
        lost_add(fr, idx, c->nresp);
}

static inline void emit_framed(struct mux_trace_worker *w, const struct mux_trace_conn *c, const struct mux_stamp *q,
                               const struct mux_stamp *first, const struct mux_stamp *last, uint32_t tx_end)
{
    if (__builtin_expect(w->has_pending_idle, 0))
        flush_pending_idle(w);
    uint8_t *p = ring_reserve(w, sizeof(struct sb_rec2_mux_req));
    if (!p)
        return;
    /* Deltas back from t5 exit, the anchor: each the t5_exit - t of calc_delta(), SB_DELTA_NONE past 32 bits. */
    uint64_t t5_exit = last->ts;
    uint32_t dt5 = (first->d1 != SB_DELTA_NONE) ? clamp_delta(t5_exit - first->ts + first->d1) : SB_DELTA_NONE;
    uint32_t dt4_enter = clamp_delta(t5_exit - q->ts);
    uint32_t dt4_exit = (q->d1 != SB_DELTA_NONE) ? clamp_delta(t5_exit - q->ts - q->d1) : SB_DELTA_NONE;
    uint32_t dt3 = (q->d2 != SB_DELTA_NONE) ? clamp_delta(t5_exit - q->ts + q->d2) : SB_DELTA_NONE;
    uint16_t rec_cpu;
    uint8_t flags = ring_cpu_flag(w, (uint16_t)last->d2, &rec_cpu);
    if (dt3 != SB_DELTA_NONE)
        flags |= SB_MUX_FLAG_T3;
    put64(p, 0, (uint64_t)SB_REC_MUX_REQ_FRAMED | (uint64_t)flags << 8 | (uint64_t)rec_cpu << 16 |
                (uint64_t)c->conn_id << 32);
    put64(p, 1, t5_exit);
    put64(p, 2, (uint64_t)dt3 | (uint64_t)dt4_enter << 32);
    put64(p, 3, (uint64_t)dt4_exit | (uint64_t)dt5 << 32);
    put64(p, 4, (uint64_t)q->end | (uint64_t)tx_end << 32);
    ring_commit(w, sizeof(struct sb_rec2_mux_req));
}

/* response_emit() off its steady state: no stamps, a request before the window or lost, offsets the stamps
 * contradict, lost send stamps, a response that began before the window. */
static __attribute__((noinline)) void response_emit_slow(struct mux_trace_worker *w, struct mux_trace_conn *c,
                                                         uint32_t idx, uint32_t start, uint32_t end)
{
    struct mux_trace_frames *fr = c->fr;
    if (!fr) {
        drop_record(w);
        return;
    }
    if (sdiff(idx, fr->q_base) < 0) {
        stamps_prune(&fr->s, end); /* its request came before the window */
        return;
    }
    if ((uint32_t)(idx - fr->lost_lo) < (uint32_t)(fr->lost_hi - fr->lost_lo)) {
        stamps_prune(&fr->s, end);
        drop_record(w);
        return;
    }
    if (fr->q.count == 0) {
        frame_error(w, c, "response without its request", start, end, c->tx_bytes_total);
        stamps_prune(&fr->s, end);
        drop_record(w);
        return;
    }
    struct mux_stamp q = *stamp_at(&fr->q, 0);
    stamp_pop(&fr->q);
    if (sdiff(end, start) <= 0 || sdiff((uint32_t)c->tx_bytes_total, end) < 0) {
        frame_error(w, c, "response", start, end, c->tx_bytes_total);
        drop_record(w);
        return;
    }
    int lost = range_hits(fr->tx_lost, fr->tx_lost_lo, fr->tx_lost_hi, start, end);
    if (fr->tx_lost && sdiff(end, fr->tx_lost_hi) >= 0)
        fr->tx_lost = 0;
    if (q.ts == 0 || (!lost && sdiff(start, fr->tx_from) < 0)) {
        stamps_prune(&fr->s, end); /* the request or its response began before the window */
        return;
    }
    if (lost) {
        stamps_prune(&fr->s, end);
        drop_record(w);
        return;
    }
    struct mux_stamp first, last;
    if (stamps_cover(&fr->s, start, end, &first, &last)) {
        emit_framed(w, c, &q, &first, &last, end);
    } else {
        frame_error(w, c, "response without its send", start, end, c->tx_bytes_total);
        drop_record(w);
    }
}

/* Response `idx`, TX bytes [start, end): its request's record, from the sends of its first and last byte. */
static inline void response_emit(struct mux_trace_worker *w, struct mux_trace_conn *c, uint32_t idx,
                                 uint32_t start, uint32_t end)
{
    struct mux_trace_frames *fr = c->fr;
    if (__builtin_expect(!fr || sdiff(idx, fr->q_base) < 0 ||
                         (uint32_t)(idx - fr->lost_lo) < (uint32_t)(fr->lost_hi - fr->lost_lo) ||
                         fr->q.count == 0 || fr->q.buf[fr->q.head].ts == 0 || sdiff(end, start) <= 0 ||
                         sdiff((uint32_t)c->tx_bytes_total, end) < 0 || fr->tx_lost ||
                         sdiff(start, fr->tx_from) < 0, 0)) {
        response_emit_slow(w, c, idx, start, end);
        return;
    }
    struct mux_stamp q = fr->q.buf[fr->q.head];
    stamp_pop(&fr->q);
    struct mux_stamp first, last;
    if (__builtin_expect(!stamps_cover(&fr->s, start, end, &first, &last), 0)) {
        frame_error(w, c, "response without its send", start, end, c->tx_bytes_total);
        drop_record(w);
        return;
    }
    emit_framed(w, c, &q, &first, &last, end);
}

/*
 * The first framing hook of a worker frames it: its ring turns version 3 and its connections get stamps,
 * starting from their current counts. A worker that already wrote an unframed MUX_REQ stays unframed, so one
 * ring never holds both record types.
 */
static __attribute__((noinline)) int framing_enable(struct mux_trace_worker *w)
{
    if (w->framing_refused)
        return 0;
    if (w->unframed_reqs) {
        w->framing_refused = 1;
        fprintf(stderr, "mux_trace: worker %u: framing hook after %llu unframed MUX_REQ records: "
                "the worker stays unframed\n", w->worker_id, (unsigned long long)w->unframed_reqs);
        return 0;
    }
    int max_fd = -1;
    for (uint32_t i = 0; i < w->table_cap; i++) {
        struct mux_trace_conn *c = &w->table[i];
        if (c->state != SLOT_OCCUPIED || c->is_listener)
            continue;
        c->has_pending_req = 0;
        c->has_t3 = 0;
        c->t3_epoll_ret = c->t4_recv_enter = c->t4_recv_exit = 0;
        c->fr = frames_new(w);
        frames_reset(c);
        if (c->fd > max_fd && (uint32_t)c->fd < MUX_PCOUNT_MAX)
            max_fd = c->fd;
    }
    w->framed = 1;
    pcount_cover(w, max_fd);
    __atomic_store_n(&w->hdr->version, SB_RING_VERSION_FRAMED, __ATOMIC_RELEASE);
    return 1;
}

static inline __attribute__((always_inline)) void mux_trace_on_recv_body(struct mux_trace_worker *w, int fd, ssize_t n, uint64_t t_enter)
{
    /* EAGAIN guard: n <= 0 must never touch t4_recv_enter, t4_recv_exit, or has_pending_req. */
    if (!w || n <= 0)
        return;

    uint32_t raw_active = __atomic_load_n(&w->ctrl->active, __ATOMIC_ACQUIRE);
    if (__builtin_expect(raw_active == 0 && w->last_active == 0, 1)) {
        if (w->framed) {
            paused_rx(w, fd, (uint32_t)n);
            return;
        }
        struct mux_trace_conn *c = conn_find(w, fd);
        if (c && !c->is_listener)
            c->rx_bytes_total += (uint64_t)n;
        return;
    }

    uint64_t t_exit = mux_trace_rdtsc();
    int active = check_ctrl_active(w, raw_active, t_exit);
    if (active && __builtin_expect(w->has_pending_idle, 0))
        flush_pending_idle(w);

    if (w->framed) {
        if (!active) {
            paused_rx(w, fd, (uint32_t)n);
            return;
        }
        struct mux_trace_conn *c = conn_find(w, fd);
        if (!c || c->is_listener)
            return;
        c->rx_bytes_total += (uint64_t)n;
        conn_cache(w, fd, c);
        recv_stamp(w, c, (uint32_t)n, t_enter, t_exit);
        return;
    }

    struct mux_trace_conn *c = conn_find(w, fd);
    if (!c || c->is_listener)
        return;

    /* Always track cumulative RX bytes even when ctrl->active == 0. */
    c->rx_bytes_total += (uint64_t)n;
    if (!active)
        return;

    if (!c->has_pending_req) {
        c->has_pending_req = 1;
        c->t4_recv_enter = t_enter;
        c->t4_recv_exit = t_exit;
        if (w->has_epoll_ret && w->last_epoll_ret <= t_enter) {
            c->t3_epoll_ret = w->last_epoll_ret;
            c->has_t3 = 1;
        } else {
            c->t3_epoll_ret = 0;
            c->has_t3 = 0;
        }
    } else {
        /* Multi-read assembly before send: keep earliest t4_recv_enter & t3_epoll_ret. */
        c->t4_recv_exit = t_exit;
    }
}

static inline __attribute__((always_inline)) void mux_trace_on_send_body(struct mux_trace_worker *w, int fd, ssize_t n, uint64_t t_enter)
{
    if (!w || n <= 0)
        return;

    uint32_t raw_active = __atomic_load_n(&w->ctrl->active, __ATOMIC_ACQUIRE);
    if (__builtin_expect(raw_active == 0 && w->last_active == 0, 1)) {
        if (w->framed) {
            paused_tx(w, fd, (uint32_t)n);
            return;
        }
        struct mux_trace_conn *c = conn_find(w, fd);
        if (c && !c->is_listener) {
            c->tx_bytes_total += (uint64_t)n;
            c->has_pending_req = 0;
            c->has_t3 = 0;
        }
        return;
    }

    uint16_t cpu = 0;
    uint64_t t5_exit = mux_trace_tsc_cpu(&cpu);
    int active = check_ctrl_active(w, raw_active, t5_exit);
    if (active && __builtin_expect(w->has_pending_idle, 0))
        flush_pending_idle(w);

    if (w->framed) {
        if (!active) {
            paused_tx(w, fd, (uint32_t)n);
            return;
        }
        /* A response's send mostly follows its request's framing hook on the same connection. */
        struct mux_trace_conn *c = conn_cached(w, fd);
        if (!c || c->is_listener)
            return;
        c->tx_bytes_total += (uint64_t)n;
        send_stamp(w, c, (uint32_t)n, t_enter, t5_exit, cpu);
        return;
    }

    struct mux_trace_conn *c = conn_find(w, fd);
    if (!c || c->is_listener)
        return;

    /* Always track cumulative TX bytes even when ctrl->active == 0. */
    c->tx_bytes_total += (uint64_t)n;

    if (active && c->has_pending_req) {
        w->unframed_reqs++;
        uint8_t *p = ring_reserve(w, sizeof(struct sb_rec2_mux_req));
        if (p) {
            uint16_t rec_cpu;
            uint8_t flags = ring_cpu_flag(w, cpu, &rec_cpu);
            uint32_t dt3 = c->has_t3 ? calc_delta(t5_exit, c->t3_epoll_ret) : SB_DELTA_NONE;
            if (dt3 != SB_DELTA_NONE)
                flags |= SB_MUX_FLAG_T3;
            put64(p, 0, (uint64_t)SB_REC_MUX_REQ | (uint64_t)flags << 8 | (uint64_t)rec_cpu << 16 |
                        (uint64_t)c->conn_id << 32);
            put64(p, 1, t5_exit);
            put64(p, 2, (uint64_t)dt3 | (uint64_t)calc_delta(t5_exit, c->t4_recv_enter) << 32);
            put64(p, 3, (uint64_t)calc_delta(t5_exit, c->t4_recv_exit) |
                        (uint64_t)calc_delta(t5_exit, t_enter) << 32);
            put64(p, 4, (uint64_t)(uint32_t)c->rx_bytes_total | (uint64_t)(uint32_t)c->tx_bytes_total << 32);
            ring_commit(w, sizeof(struct sb_rec2_mux_req));
        }
    }

    c->has_pending_req = 0;
    c->has_t3 = 0;
}

static inline __attribute__((always_inline)) void mux_trace_on_tx_submit_body(struct mux_trace_worker *w, uint64_t enter_ts, uint32_t submitted)
{
    if (!w || submitted == 0)
        return;

    uint32_t raw_active = __atomic_load_n(&w->ctrl->active, __ATOMIC_ACQUIRE);
    if (__builtin_expect(raw_active == 0 && w->last_active == 0, 1))
        return;

    uint16_t cpu = 0;
    uint64_t exit_ts = mux_trace_tsc_cpu(&cpu);
    if (!check_ctrl_active(w, raw_active, exit_ts))
        return;

    if (__builtin_expect(w->has_pending_idle, 0))
        flush_pending_idle(w);

    uint8_t *p = ring_reserve(w, sizeof(struct sb_rec2_tx_submit));
    if (p) {
        uint16_t rec_cpu;
        uint8_t flags = ring_cpu_flag(w, cpu, &rec_cpu);
        put64(p, 0, (uint64_t)SB_REC_TX_SUBMIT | (uint64_t)flags << 8 | (uint64_t)rec_cpu << 16 |
                    (uint64_t)submitted << 32);
        put64(p, 1, enter_ts);
        put64(p, 2, exit_ts);
        ring_commit(w, sizeof(struct sb_rec2_tx_submit));
    }
}

static inline __attribute__((always_inline)) void mux_trace_idle_enter_body(struct mux_trace_worker *w)
{
    if (!w)
        return;
    uint32_t raw_active = __atomic_load_n(&w->ctrl->active, __ATOMIC_ACQUIRE);
    if (__builtin_expect(raw_active == 0 && w->last_active == 0, 1))
        return;
    uint16_t cpu = 0;
    uint64_t ts = mux_trace_tsc_cpu(&cpu);
    if (!check_ctrl_active(w, raw_active, ts))
        return;
    if (!w->in_idle) {
        enter_idle_or_coalesce(w, ts, cpu);
    }
}

static inline __attribute__((always_inline)) void mux_trace_idle_exit_body(struct mux_trace_worker *w)
{
    if (!w)
        return;
    uint32_t raw_active = __atomic_load_n(&w->ctrl->active, __ATOMIC_ACQUIRE);
    if (__builtin_expect(raw_active == 0 && w->last_active == 0, 1))
        return;
    uint16_t cpu = 0;
    uint64_t ts = mux_trace_tsc_cpu(&cpu);
    if (!check_ctrl_active(w, raw_active, ts))
        return;
    if (w->in_idle) {
        w->in_idle = 0;
        w->pending_idle_exit = ts;
        w->has_pending_idle = 1;
    }
}

static inline __attribute__((always_inline)) void mux_trace_on_epoll_ret_body(struct mux_trace_worker *w, int rc)
{
    if (!w || rc <= 0)
        return;
    uint32_t raw_active = __atomic_load_n(&w->ctrl->active, __ATOMIC_ACQUIRE);
    if (__builtin_expect(raw_active == 0 && w->last_active == 0, 1))
        return;
    uint64_t ts = mux_trace_rdtsc();
    w->last_epoll_ret = ts;
    w->has_epoll_ret = 1;
    int active = check_ctrl_active(w, raw_active, ts);
    if (active && __builtin_expect(w->has_pending_idle, 0))
        flush_pending_idle(w);
}

static inline __attribute__((always_inline)) void mux_trace_on_epoll_poll_ret_body(struct mux_trace_worker *w, int rc)
{
    if (!w || rc < 0)
        return;
    uint32_t raw_active = __atomic_load_n(&w->ctrl->active, __ATOMIC_ACQUIRE);
    if (__builtin_expect(raw_active == 0 && w->last_active == 0, 1))
        return;
    uint16_t cpu = 0;
    uint64_t ts = mux_trace_tsc_cpu(&cpu);
    int active = check_ctrl_active(w, raw_active, ts);
    if (rc > 0) {
        w->last_epoll_ret = ts;
        w->has_epoll_ret = 1;
        if (active) {
            if (w->in_idle) {
                w->in_idle = 0;
                w->pending_idle_exit = ts;
                w->has_pending_idle = 1;
            }
            if (w->has_pending_idle) {
                flush_pending_idle(w);
            }
        }
    } else {
        /* rc == 0: edge-trigger enter_idle or coalesce with pending idle. */
        if (active && !w->in_idle) {
            enter_idle_or_coalesce(w, ts, cpu);
        }
    }
}

/* The hooks: the body, then one publish of write_idx for the call. */

void mux_trace_on_recv(struct mux_trace_worker *w, int fd, ssize_t n, uint64_t t_enter)
{
    mux_trace_on_recv_body(w, fd, n, t_enter);
    if (w) {
        app_worker_set(w);
        ring_publish(w);
    }
}

void mux_trace_on_send(struct mux_trace_worker *w, int fd, ssize_t n, uint64_t t_enter)
{
    mux_trace_on_send_body(w, fd, n, t_enter);
    if (w) {
        app_worker_set(w);
        ring_publish(w);
    }
}

void mux_trace_on_send_unsent(struct mux_trace_worker *w, int fd, uint64_t unsent)
{
    if (!w || fd < 0 || unsent == 0)
        return;
    if (w->framed && !w->last_active && (uint32_t)fd < w->pcount_cap) {
        w->pcount[fd].tx -= (uint32_t)unsent;
        return;
    }
    struct mux_trace_conn *c = conn_find(w, fd);
    if (!c || c->is_listener)
        return;
    uint32_t counted = (uint32_t)c->tx_bytes_total;
    c->tx_bytes_total -= unsent;
    /* A framed connection's stamp of that send ends where its bytes did. */
    if (w->framed && c->fr && c->fr->s.count) {
        struct mux_stamp *s = stamp_at(&c->fr->s, c->fr->s.count - 1U);
        if (s->end == counted)
            s->end = (uint32_t)c->tx_bytes_total;
    }
}

void mux_trace_on_tx_submit(struct mux_trace_worker *w, uint64_t enter_ts, uint32_t submitted)
{
    mux_trace_on_tx_submit_body(w, enter_ts, submitted);
    if (w)
        ring_publish(w);
}

void mux_trace_idle_enter(struct mux_trace_worker *w)
{
    mux_trace_idle_enter_body(w);
    if (w)
        ring_publish(w);
}

void mux_trace_idle_exit(struct mux_trace_worker *w)
{
    mux_trace_idle_exit_body(w);
    if (w)
        ring_publish(w);
}

void mux_trace_on_epoll_ret(struct mux_trace_worker *w, int rc)
{
    mux_trace_on_epoll_ret_body(w, rc);
    if (w)
        ring_publish(w);
}

void mux_trace_on_epoll_poll_ret(struct mux_trace_worker *w, int rc)
{
    mux_trace_on_epoll_poll_ret_body(w, rc);
    if (w)
        ring_publish(w);
}

/*
 * The application's framing hooks. Every request of a framed connection gets
 * mux_trace_request_end() with the RX stream offset after it, in order, and
 * every response mux_trace_response_end() with the TX offset after it once
 * its last byte was sent (both offsets count from the connection's accept).
 * They follow the window as the worker's last recv, send or epoll hook saw it
 * (last_active): while it is paused they only count (in pcount, see struct
 * mux_fd_counts), while it is open each response writes its request's
 * SB_REC_MUX_REQ_FRAMED.
 */
void mux_trace_request_end(int fd, uint64_t rx_offset)
{
    struct mux_trace_worker *w = app_worker();
    if (!w || fd < 0)
        return;
    if (__builtin_expect(!w->framed, 0) && !framing_enable(w))
        return;
    uint32_t end = (uint32_t)rx_offset;
    if (!w->last_active && __builtin_expect((uint32_t)fd < w->pcount_cap, 1)) {
        struct mux_fd_counts *p = &w->pcount[fd];
        p->nreq++;
        p->req_end = end;
        return;
    }
    struct mux_trace_conn *c = conn_cached(w, fd);
    if (!c || c->is_listener)
        return;
    uint32_t idx = c->nreq, start = c->req_end;
    c->nreq = idx + 1U;
    c->req_end = end;
    if (w->last_active && c->fr)
        request_stamp(w, c, c->fr, idx, start, end);
}

void mux_trace_response_end(int fd, uint64_t tx_offset)
{
    struct mux_trace_worker *w = app_worker();
    if (!w || fd < 0)
        return;
    if (__builtin_expect(!w->framed, 0) && !framing_enable(w))
        return;
    uint32_t end = (uint32_t)tx_offset;
    if (!w->last_active && __builtin_expect((uint32_t)fd < w->pcount_cap, 1)) {
        struct mux_fd_counts *p = &w->pcount[fd];
        p->nresp++;
        p->resp_end = end;
        return;
    }
    struct mux_trace_conn *c = conn_cached(w, fd);
    if (!c || c->is_listener)
        return;
    uint32_t idx = c->nresp, start = c->resp_end;
    c->nresp = idx + 1U;
    c->resp_end = end;
    if (w->last_active) {
        response_emit(w, c, idx, start, end);
        ring_publish(w);
    }
}

#endif /* MUX_LATENCY_TRACE */
