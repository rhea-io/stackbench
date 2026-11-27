#define _GNU_SOURCE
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

struct mux_trace_conn {
    int      fd;
    uint8_t  state;
    uint8_t  is_listener;
    uint8_t  has_pending_req;
    uint8_t  has_t3;
    uint32_t cli_ip;
    uint32_t srv_ip;
    uint16_t cli_port;
    uint16_t srv_port;
    uint32_t conn_id;         /* the CONN record's id, 1.. per worker ring */
    uint64_t rx_bytes_total;
    uint64_t tx_bytes_total;
    uint64_t t3_epoll_ret;
    uint64_t t4_recv_enter;
    uint64_t t4_recv_exit;
};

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
    struct mux_trace_conn *table;
    uint32_t              table_cap;
    uint32_t              table_count;
    uint32_t              table_tombstones;
};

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

static void conn_remove(struct mux_trace_worker *w, int fd)
{
    struct mux_trace_conn *c = conn_find(w, fd);
    if (!c)
        return;
    c->state = SLOT_TOMBSTONE;
    w->table_count--;
    w->table_tombstones++;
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

    int in_rt = trace_preempt_disable();
    if (w->hdr)
        munmap(w->hdr, w->ring_bytes);
    if (w->ctrl)
        munmap(w->ctrl, sizeof(struct sb_trace_ctrl));
    free(w->table);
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
    memset(c, 0, sizeof(*c));
    c->fd = client_fd;
    c->state = SLOT_OCCUPIED;
    c->is_listener = 0;
    c->cli_ip = cli_ip;
    c->cli_port = cli_port;
    c->srv_ip = srv_ip;
    c->srv_port = srv_port;
    c->conn_id = ++w->next_conn_id;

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

static inline __attribute__((always_inline)) void mux_trace_on_recv_body(struct mux_trace_worker *w, int fd, ssize_t n, uint64_t t_enter)
{
    /* EAGAIN guard: n <= 0 must never touch t4_recv_enter, t4_recv_exit, or has_pending_req. */
    if (!w || n <= 0)
        return;

    uint32_t raw_active = __atomic_load_n(&w->ctrl->active, __ATOMIC_ACQUIRE);
    if (__builtin_expect(raw_active == 0 && w->last_active == 0, 1)) {
        struct mux_trace_conn *c = conn_find(w, fd);
        if (c && !c->is_listener) {
            c->rx_bytes_total += (uint64_t)n;
        }
        return;
    }

    uint64_t t_exit = mux_trace_rdtsc();
    int active = check_ctrl_active(w, raw_active, t_exit);
    if (active && __builtin_expect(w->has_pending_idle, 0))
        flush_pending_idle(w);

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

    struct mux_trace_conn *c = conn_find(w, fd);
    if (!c || c->is_listener)
        return;

    /* Always track cumulative TX bytes even when ctrl->active == 0. */
    c->tx_bytes_total += (uint64_t)n;

    if (active && c->has_pending_req) {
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
    if (w)
        ring_publish(w);
}

void mux_trace_on_send(struct mux_trace_worker *w, int fd, ssize_t n, uint64_t t_enter)
{
    mux_trace_on_send_body(w, fd, n, t_enter);
    if (w)
        ring_publish(w);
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

#endif /* MUX_LATENCY_TRACE */
