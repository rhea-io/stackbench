/*
 * stackbench_trace_join.c - Offline -O3 C11 trace joiner & 5-bucket latency
 * attribution for Stackbench (exact parity port of tests/trace/join.py). The bucket
 * sum == latency check is an arithmetic self-check, not trace-validity evidence.
 */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <limits.h>
#include <math.h>
#include <pthread.h>
#include <sched.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#include "sb_trace_wire.h"

#define SB_REC_NONE 0U
#define LINUX_NET_RX_SOFTIRQ 3U
#define REC_SIZE 64U
#define RING_HDR_SIZE 128U

#define MAX_T0_SANITY_NS 50000000LL

/* One stderr line per phase as the join enters it, so a run killed by a time budget names its phase. */
static struct timespec g_join_start;

static void phase_log(const char *name, const char *fmt, ...) {
    struct timespec now;
    clock_gettime(CLOCK_MONOTONIC, &now);
    double t = (double)(now.tv_sec - g_join_start.tv_sec) + (double)(now.tv_nsec - g_join_start.tv_nsec) / 1e9;
    char rest[512];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(rest, sizeof(rest), fmt, ap);
    va_end(ap);
    fprintf(stderr, "stackbench-trace-join: phase=%s t=%.3f %s\n", name, t, rest);
}

/* The join reads K2's t0 flag where it reads the eBPF one. */
_Static_assert(SB_KTRACE_PKT_HAS_T0_HW == SB_EBPF_FLAG_HAS_T0_HW, "K2 and eBPF T0 flags differ");
#define MAX_SKB_TS_DIFF_NS 60000000000LL

static int get_num_threads(void) {
    cpu_set_t cs;
    CPU_ZERO(&cs);
    int n = 1;
    if (sched_getaffinity(0, sizeof(cs), &cs) == 0) {
        n = CPU_COUNT(&cs);
    } else {
        long sc = sysconf(_SC_NPROCESSORS_ONLN);
        if (sc > 0) n = (int)sc;
    }
    if (n < 1) n = 1;
    if (n > 8) n = 8;
    return n;
}

static inline void maybe_hugepage(void *p, size_t n) {
#ifdef MADV_HUGEPAGE
    if (n >= (2U << 20)) {
        madvise(p, n, MADV_HUGEPAGE);
    }
#else
    (void)p; (void)n;
#endif
}

static void *xmalloc(size_t n) {
    void *p = malloc(n ? n : 1);
    if (!p) {
        fprintf(stderr, "FATAL: malloc(%zu) failed\n", n);
        exit(1);
    }
    maybe_hugepage(p, n);
    return p;
}

static void *xcalloc(size_t nmemb, size_t size) {
    void *p = calloc(nmemb ? nmemb : 1, size ? size : 1);
    if (!p) {
        fprintf(stderr, "FATAL: calloc(%zu, %zu) failed\n", nmemb, size);
        exit(1);
    }
    maybe_hugepage(p, nmemb * size);
    return p;
}

static void *xrealloc(void *ptr, size_t n) {
    void *p = realloc(ptr, n ? n : 1);
    if (!p) {
        fprintf(stderr, "FATAL: realloc(%zu) failed\n", n);
        exit(1);
    }
    maybe_hugepage(p, n);
    return p;
}

#define VEC_DEFINE(Name, T) \
    typedef struct { T *data; size_t len; size_t cap; } Name; \
    static inline void Name##_push(Name *v, T item) { \
        if (v->len == v->cap) { \
            size_t nc = v->cap ? v->cap * 2 : 16; \
            v->data = (T *)xrealloc(v->data, nc * sizeof(T)); \
            v->cap = nc; \
        } \
        v->data[v->len++] = item; \
    } \
    static inline void Name##_reserve(Name *v, size_t need) { \
        if (need > v->cap) { \
            size_t nc; \
            if (need > 65536) { \
                nc = need; \
            } else { \
                nc = v->cap ? v->cap : 16; \
                while (nc < need) nc *= 2; \
            } \
            v->data = (T *)xrealloc(v->data, nc * sizeof(T)); \
            v->cap = nc; \
        } \
    } \
    static inline void Name##_free(Name *v) { \
        free(v->data); v->data = NULL; v->len = 0; v->cap = 0; \
    }

/* Exact round-half-to-even for (__int128 num) / (__int128 den), den > 0.
 * Matches Python's int(round(num / den)) without float64 precision loss.
 * Uses native 64-bit hardware division when operands fit (avoids __divti3). */
static inline int64_t div_round_half_even_i128(__int128 num, __int128 den) {
    int neg = 0;
    if (den < 0) {
        num = -num;
        den = -den;
    }
    if (num < 0) {
        neg = 1;
        num = -num;
    }
    if ((unsigned __int128)num <= (unsigned __int128)UINT64_MAX &&
        (unsigned __int128)den <= (unsigned __int128)(UINT64_MAX >> 1)) {
        uint64_t un = (uint64_t)num;
        uint64_t ud = (uint64_t)den;
        uint64_t q = un / ud;
        uint64_t r = un % ud;
        uint64_t r2 = r << 1;
        if (r2 > ud || (r2 == ud && (q & 1ULL))) {
            q += 1ULL;
        }
        return neg ? -(int64_t)q : (int64_t)q;
    }
    __int128 q = num / den;
    __int128 r = num % den;
    __int128 r2 = r * 2;
    if (r2 > den || (r2 == den && (q & 1))) {
        q += 1;
    }
    return (int64_t)(neg ? -q : q);
}

static inline uint64_t splitmix64(uint64_t x) {
    x += 0x9e3779b97f4a7c15ULL;
    x = (x ^ (x >> 30)) * 0xbf58476d1ce4e5b9ULL;
    x = (x ^ (x >> 27)) * 0x94d049bb133111ebULL;
    return x ^ (x >> 31);
}

static inline uint64_t hash_u64(uint64_t a) { return splitmix64(a); }
static inline uint64_t hash_2u64(uint64_t a, uint64_t b) {
    return splitmix64(a ^ splitmix64(b + 0x9e3779b97f4a7c15ULL));
}
static inline uint64_t hash_3u64(uint64_t a, uint64_t b, uint64_t c) {
    return hash_2u64(hash_2u64(a, b), c);
}

/* ============================================================================
 * Core Data Types
 * ============================================================================ */

typedef struct {
    int64_t lo;
    int64_t hi;
} Interval;

VEC_DEFINE(IvVec, Interval)
VEC_DEFINE(I64Vec, int64_t)
VEC_DEFINE(U32Vec, uint32_t)

typedef struct {
    bool present;
    uint32_t magic;
    uint32_t version;
    uint32_t active;
    uint32_t window_id;
    uint64_t open_mono_ns;
    uint64_t close_mono_ns;
} CtrlState;

typedef struct {
    uint32_t kind;
    uint32_t pid;
    uint32_t tid;
    uint32_t port_or_worker;
    uint32_t queue_id;
    bool hw_rx_ts;
    uint64_t capacity;
    uint64_t write_idx;
    uint64_t dropped;
    uint64_t tsc_hz_hint;
    char driver_name[33];
    uint32_t clock_domain;
    uint32_t version;
    uint64_t records;  /* records in the ring (write_idx for version 1, which counts slots) */
    uint64_t stamp_alloc_fail;  /* version 3: stamps the tracer had no memory for */
} RingHeader;
VEC_DEFINE(RingHdrVec, RingHeader)

typedef struct {
    int64_t phc_ns;
    int64_t mono_ns;
} PhcSample;
VEC_DEFINE(PhcSampleVec, PhcSample)

typedef struct {
    bool has_hw_rx_ts;
    bool hw_rx_ts;
    bool has_mono_minus_rt;
    int64_t mono_minus_rt_ns;
    bool has_bpf_dropped;
    int64_t bpf_dropped;
    bool has_ktrace_flags;
    int64_t ktrace_flags;
    char driver_name[128];
    char mode[64];
    PhcSampleVec phc_sync;
} EbpfMeta;

typedef struct {
    uint32_t ring_idx;
    uint32_t pid;
    uint32_t port_id;
    uint8_t flags;
    uint16_t cpu;
    uint32_t tid;
    uint64_t rdtsc_lo;
    uint64_t mono_ns;
    uint64_t rdtsc_mid;
    uint64_t nic_clk_ticks;
    uint64_t rdtsc_hi;
    uint64_t aux;
} ClockSyncRec;
VEC_DEFINE(ClockSyncVec, ClockSyncRec)

typedef struct {
    uint8_t dir;
    uint16_t cpu;
    uint32_t tid;
    uint64_t ts;
    uint32_t cli_ip;
    uint32_t srv_ip;
    uint16_t cli_port;
    uint16_t srv_port;
    uint32_t first_data_seq;
    uint64_t byte_offset;
    uint32_t ring_idx;
    uint32_t pid;
    int64_t mono_ns;
} ConnIsnRec;
VEC_DEFINE(ConnIsnVec, ConnIsnRec)

#define PKT_SRC_DPDK 0
#define PKT_SRC_EBPF 1

typedef struct {
    uint8_t source;
    uint8_t is_rx;
    uint8_t flags;
    uint8_t t1_sw_valid;
    uint8_t has_t0;
    uint8_t has_t0_tsc;  /* TSC-domain rings: t0_tsc_mono_ns holds t0_raw mapped PHC -> TSC -> MONO */
    uint16_t cpu;
    uint16_t cli_port;
    uint16_t srv_port;
    uint16_t port_id;
    uint16_t queue_id;
    uint16_t batch_len;
    uint16_t batch_idx;
    uint32_t ring_idx;
    uint32_t pid;
    uint32_t tid;
    uint32_t cli_ip;
    uint32_t srv_ip;
    uint32_t tcp_seq;
    uint32_t payload_len;
    uint64_t raw_ts;
    uint64_t t0_raw;
    uint64_t t1_sw_raw;
    int64_t t0_mono_ns;
    int64_t t1_mono_ns;
    int64_t t2_or_t6_mono_ns;
    int64_t t0_tsc_mono_ns;
} PktRec;
VEC_DEFINE(PktVec, PktRec)

typedef struct {
    uint32_t ring_idx;
    uint32_t pid;
    uint8_t layer;
    uint8_t state;
    uint16_t cpu;
    uint64_t raw_ts;
    uint64_t enter_raw_ts;
    uint32_t tid;
    uint32_t port_or_worker;
    uint32_t queue_id;
    int64_t mono_ns;
    int64_t enter_mono_ns;
} IdleEdgeRec;
VEC_DEFINE(IdleEdgeVec, IdleEdgeRec)

typedef struct {
    uint32_t ring_idx;
    uint32_t pid;
    uint8_t flags;
    uint8_t has_t3;
    uint8_t framed;  /* SB_REC_MUX_REQ_FRAMED: one request, its exact offsets */
    uint16_t cpu;
    uint32_t tid;
    uint64_t t5_send_exit_raw;
    uint32_t dt3_epoll_ret;
    uint32_t dt4_recv_enter;
    uint32_t dt4_recv_exit;
    uint32_t dt5_send_enter;
    uint32_t cli_ip;
    uint32_t srv_ip;
    uint16_t cli_port;
    uint16_t srv_port;
    uint32_t rx_bytes_end;
    uint32_t tx_bytes_end;
    uint32_t rx_len;
    uint32_t tx_len;
    uint32_t worker_id;
    int64_t t3_mono_ns;
    int64_t t4_enter_mono_ns;
    int64_t t4_exit_mono_ns;
    int64_t t5_enter_mono_ns;
    int64_t t5_exit_mono_ns;
} MuxReqRec;
VEC_DEFINE(MuxReqVec, MuxReqRec)

typedef struct {
    uint8_t subtype;
    uint16_t cpu;
    uint32_t tid;
    int64_t mono_ns;
    uint32_t prev_pid;
    uint32_t next_pid;
    uint64_t prev_state;
    uint32_t prev_tgid;
    uint32_t next_tgid;
    uint32_t ring_idx;
    uint32_t pid;
} SchedRec;
VEC_DEFINE(SchedVec, SchedRec)

typedef struct {
    uint32_t ring_idx;
    uint32_t pid;
    uint16_t cpu;
    uint32_t tid;
    uint64_t enter_ts;
    uint64_t exit_ts;
    uint32_t worker_id;
    uint32_t submitted;
} TxSubmitRec;
VEC_DEFINE(TxSubmitVec, TxSubmitRec)

/* ============================================================================
 * Minimal Recursive-Descent JSON Parser for ebpf_meta.json
 * ============================================================================ */

typedef struct {
    const char *s;
    size_t pos;
    size_t len;
} JsonCursor;

static void json_skip_ws(JsonCursor *c) {
    while (c->pos < c->len) {
        unsigned char ch = (unsigned char)c->s[c->pos];
        if (ch == ' ' || ch == '\t' || ch == '\r' || ch == '\n') c->pos++;
        else break;
    }
}

static bool json_parse_string(JsonCursor *c, char *out, size_t out_cap) {
    json_skip_ws(c);
    if (c->pos >= c->len || c->s[c->pos] != '"') return false;
    c->pos++;
    size_t w = 0;
    while (c->pos < c->len) {
        char ch = c->s[c->pos++];
        if (ch == '"') {
            if (out && out_cap > 0) out[w < out_cap ? w : out_cap - 1] = '\0';
            return true;
        }
        if (ch == '\\' && c->pos < c->len) {
            char esc = c->s[c->pos++];
            switch (esc) {
                case '"': ch = '"'; break;
                case '\\': ch = '\\'; break;
                case '/': ch = '/'; break;
                case 'b': ch = '\b'; break;
                case 'f': ch = '\f'; break;
                case 'n': ch = '\n'; break;
                case 'r': ch = '\r'; break;
                case 't': ch = '\t'; break;
                case 'u':
                    if (c->pos + 4 <= c->len) c->pos += 4;
                    ch = '?';
                    break;
                default: ch = esc; break;
            }
        }
        if (out && w + 1 < out_cap) out[w++] = ch;
    }
    return false;
}

static bool json_parse_i64(JsonCursor *c, int64_t *val) {
    json_skip_ws(c);
    if (c->pos >= c->len) return false;
    char *end = NULL;
    errno = 0;
    long long v = strtoll(c->s + c->pos, &end, 10);
    if (end == c->s + c->pos) return false;
    /* Handle trailing decimal/exponent if any (e.g. 1.0) */
    if (*end == '.' || *end == 'e' || *end == 'E') {
        char *dend = NULL;
        double dv = strtod(c->s + c->pos, &dend);
        c->pos = (size_t)(dend - c->s);
        *val = (int64_t)llround(dv);
        return true;
    }
    c->pos = (size_t)(end - c->s);
    *val = (int64_t)v;
    return true;
}

static bool json_parse_bool(JsonCursor *c, bool *val) {
    json_skip_ws(c);
    if (c->pos + 4 <= c->len && memcmp(c->s + c->pos, "true", 4) == 0) {
        c->pos += 4;
        *val = true;
        return true;
    }
    if (c->pos + 5 <= c->len && memcmp(c->s + c->pos, "false", 5) == 0) {
        c->pos += 5;
        *val = false;
        return true;
    }
    return false;
}

static bool json_skip_value(JsonCursor *c);

static bool json_skip_array(JsonCursor *c) {
    json_skip_ws(c);
    if (c->pos >= c->len || c->s[c->pos] != '[') return false;
    c->pos++;
    json_skip_ws(c);
    if (c->pos < c->len && c->s[c->pos] == ']') { c->pos++; return true; }
    while (c->pos < c->len) {
        if (!json_skip_value(c)) return false;
        json_skip_ws(c);
        if (c->pos < c->len && c->s[c->pos] == ',') { c->pos++; continue; }
        if (c->pos < c->len && c->s[c->pos] == ']') { c->pos++; return true; }
        return false;
    }
    return false;
}

static bool json_skip_object(JsonCursor *c) {
    json_skip_ws(c);
    if (c->pos >= c->len || c->s[c->pos] != '{') return false;
    c->pos++;
    json_skip_ws(c);
    if (c->pos < c->len && c->s[c->pos] == '}') { c->pos++; return true; }
    while (c->pos < c->len) {
        if (!json_parse_string(c, NULL, 0)) return false;
        json_skip_ws(c);
        if (c->pos >= c->len || c->s[c->pos] != ':') return false;
        c->pos++;
        if (!json_skip_value(c)) return false;
        json_skip_ws(c);
        if (c->pos < c->len && c->s[c->pos] == ',') { c->pos++; continue; }
        if (c->pos < c->len && c->s[c->pos] == '}') { c->pos++; return true; }
        return false;
    }
    return false;
}

static bool json_skip_value(JsonCursor *c) {
    json_skip_ws(c);
    if (c->pos >= c->len) return false;
    char ch = c->s[c->pos];
    if (ch == '"') return json_parse_string(c, NULL, 0);
    if (ch == '{') return json_skip_object(c);
    if (ch == '[') return json_skip_array(c);
    if (ch == 't' && c->pos + 4 <= c->len && memcmp(c->s + c->pos, "true", 4) == 0) { c->pos += 4; return true; }
    if (ch == 'f' && c->pos + 5 <= c->len && memcmp(c->s + c->pos, "false", 5) == 0) { c->pos += 5; return true; }
    if (ch == 'n' && c->pos + 4 <= c->len && memcmp(c->s + c->pos, "null", 4) == 0) { c->pos += 4; return true; }
    int64_t dummy = 0;
    return json_parse_i64(c, &dummy);
}

static void parse_phc_sync_array(JsonCursor *c, PhcSampleVec *out) {
    json_skip_ws(c);
    if (c->pos >= c->len || c->s[c->pos] != '[') { json_skip_value(c); return; }
    c->pos++;
    json_skip_ws(c);
    if (c->pos < c->len && c->s[c->pos] == ']') { c->pos++; return; }
    while (c->pos < c->len) {
        json_skip_ws(c);
        if (c->pos < c->len && c->s[c->pos] == '{') {
            c->pos++;
            bool has_p = false, has_m = false;
            int64_t p_val = 0, m_val = 0;
            json_skip_ws(c);
            if (c->pos < c->len && c->s[c->pos] == '}') {
                c->pos++;
            } else {
                while (c->pos < c->len) {
                    char key[64];
                    if (!json_parse_string(c, key, sizeof(key))) break;
                    json_skip_ws(c);
                    if (c->pos >= c->len || c->s[c->pos] != ':') break;
                    c->pos++;
                    if (strcmp(key, "phc_ns") == 0) {
                        has_p = json_parse_i64(c, &p_val);
                    } else if (strcmp(key, "mono_ns") == 0) {
                        has_m = json_parse_i64(c, &m_val);
                    } else {
                        json_skip_value(c);
                    }
                    json_skip_ws(c);
                    if (c->pos < c->len && c->s[c->pos] == ',') { c->pos++; continue; }
                    if (c->pos < c->len && c->s[c->pos] == '}') { c->pos++; break; }
                    break;
                }
            }
            if (has_p && has_m) {
                PhcSampleVec_push(out, (PhcSample){p_val, m_val});
            }
        } else {
            json_skip_value(c);
        }
        json_skip_ws(c);
        if (c->pos < c->len && c->s[c->pos] == ',') { c->pos++; continue; }
        if (c->pos < c->len && c->s[c->pos] == ']') { c->pos++; break; }
        break;
    }
}

static void read_ebpf_meta(const char *trace_dir, EbpfMeta *meta) {
    memset(meta, 0, sizeof(*meta));
    char path[PATH_MAX];
    snprintf(path, sizeof(path), "%s/ebpf_meta.json", trace_dir);
    FILE *f = fopen(path, "rb");
    if (!f) return;
    fseek(f, 0, SEEK_END);
    long sz = ftell(f);
    if (sz <= 0) { fclose(f); return; }
    fseek(f, 0, SEEK_SET);
    char *buf = (char *)xmalloc((size_t)sz + 1);
    size_t nr = fread(buf, 1, (size_t)sz, f);
    fclose(f);
    buf[nr] = '\0';

    JsonCursor cur = {buf, 0, nr};
    json_skip_ws(&cur);
    if (cur.pos < cur.len && cur.s[cur.pos] == '{') {
        cur.pos++;
        json_skip_ws(&cur);
        if (cur.pos < cur.len && cur.s[cur.pos] != '}') {
            while (cur.pos < cur.len) {
                char key[128];
                if (!json_parse_string(&cur, key, sizeof(key))) break;
                json_skip_ws(&cur);
                if (cur.pos >= cur.len || cur.s[cur.pos] != ':') break;
                cur.pos++;
                json_skip_ws(&cur);
                if (strcmp(key, "hw_rx_ts") == 0) {
                    bool b = false;
                    int64_t iv = 0;
                    if (json_parse_bool(&cur, &b)) {
                        meta->has_hw_rx_ts = true;
                        meta->hw_rx_ts = b;
                    } else if (json_parse_i64(&cur, &iv)) {
                        meta->has_hw_rx_ts = true;
                        meta->hw_rx_ts = (iv != 0);
                    } else {
                        json_skip_value(&cur);
                    }
                } else if (strcmp(key, "mono_minus_realtime_ns") == 0) {
                    if (cur.pos + 4 <= cur.len && memcmp(cur.s + cur.pos, "null", 4) == 0) {
                        cur.pos += 4;
                    } else if (json_parse_i64(&cur, &meta->mono_minus_rt_ns)) {
                        meta->has_mono_minus_rt = true;
                    } else {
                        json_skip_value(&cur);
                    }
                } else if (strcmp(key, "bpf_dropped") == 0) {
                    if (cur.pos + 4 <= cur.len && memcmp(cur.s + cur.pos, "null", 4) == 0) {
                        cur.pos += 4;
                    } else if (json_parse_i64(&cur, &meta->bpf_dropped)) {
                        meta->has_bpf_dropped = true;
                    } else {
                        json_skip_value(&cur);
                    }
                } else if (strcmp(key, "ktrace_flags") == 0) {
                    if (json_parse_i64(&cur, &meta->ktrace_flags)) {
                        meta->has_ktrace_flags = true;
                    } else {
                        json_skip_value(&cur);
                    }
                } else if (strcmp(key, "driver_name") == 0) {
                    if (cur.pos < cur.len && cur.s[cur.pos] == '"') {
                        json_parse_string(&cur, meta->driver_name, sizeof(meta->driver_name));
                    } else {
                        json_skip_value(&cur);
                    }
                } else if (strcmp(key, "mode") == 0) {
                    if (cur.pos < cur.len && cur.s[cur.pos] == '"') {
                        json_parse_string(&cur, meta->mode, sizeof(meta->mode));
                    } else {
                        json_skip_value(&cur);
                    }
                } else if (strcmp(key, "phc_sync") == 0) {
                    parse_phc_sync_array(&cur, &meta->phc_sync);
                } else {
                    json_skip_value(&cur);
                }
                json_skip_ws(&cur);
                if (cur.pos < cur.len && cur.s[cur.pos] == ',') { cur.pos++; continue; }
                if (cur.pos < cur.len && cur.s[cur.pos] == '}') { cur.pos++; break; }
                break;
            }
        }
    }
    free(buf);
}

/* ============================================================================
 * Binary Readers (ctrl + mmap'd .ring files)
 * ============================================================================ */

static CtrlState read_ctrl(const char *trace_dir) {
    CtrlState st;
    memset(&st, 0, sizeof(st));
    char path[PATH_MAX];
    snprintf(path, sizeof(path), "%s/ctrl", trace_dir);
    int fd = open(path, O_RDONLY);
    if (fd < 0) return st;
    struct stat sb;
    if (fstat(fd, &sb) != 0 || sb.st_size < (off_t)sizeof(struct sb_trace_ctrl)) {
        close(fd);
        return st;
    }
    struct sb_trace_ctrl raw;
    ssize_t n = read(fd, &raw, sizeof(raw));
    close(fd);
    if (n != (ssize_t)sizeof(raw)) return st;
    if (raw.magic != SB_CTRL_MAGIC || raw.version != SB_CTRL_VERSION) {
        fprintf(stderr, "ERROR: Invalid ctrl header in %s: magic=0x%08x ver=%u\n",
                path, raw.magic, raw.version);
        exit(1);
    }
    st.present = true;
    st.magic = raw.magic;
    st.version = raw.version;
    st.active = raw.active;
    st.window_id = raw.window_id;
    st.open_mono_ns = raw.open_mono_ns;
    st.close_mono_ns = raw.close_mono_ns;
    return st;
}

typedef struct {
    int64_t conn_isn;
    int64_t ebpf_rx;
    int64_t ebpf_tx;
    int64_t ebpf_sched;
    int64_t sched_switch;
    int64_t sched_waking;
    int64_t irq_entry;
    int64_t irq_exit;
    int64_t softirq_entry;
    int64_t softirq_exit;
    int64_t irq_span;
    int64_t softirq_span;
    /* SB_RING_KTRACE rings */
    int64_t kt_clock_sync;
    int64_t kt_rx;
    int64_t kt_tx;
    int64_t kt_irq_span;
    int64_t kt_softirq_span;
} EbpfCounters;

typedef struct {
    const union sb_trace_rec *recs;
    uint64_t lo, hi;
    uint32_t ring_idx, hdr_pid, cs_port;
    bool is_ebpf_ring;
    /* Pass 1 counts */
    size_t n_cs, n_isn, n_rx, n_tx, n_idle, n_mux, n_sched, n_tx_sub;
    EbpfCounters ec;
    /* Pass 2 output pointers */
    ClockSyncRec *out_cs;
    ConnIsnRec *out_isn;
    PktRec *out_rx;
    PktRec *out_tx;
    IdleEdgeRec *out_idle;
    MuxReqRec *out_mux;
    SchedRec *out_sched;
    TxSubmitRec *out_tx_sub;
} RingChunkCtx;

static void *ring_chunk_count_fn(void *arg) {
    RingChunkCtx *ctx = (RingChunkCtx *)arg;
    const union sb_trace_rec *recs = ctx->recs;
    bool is_ebpf = ctx->is_ebpf_ring;
    size_t n_cs = 0, n_isn = 0, n_rx = 0, n_tx = 0, n_idle = 0, n_mux = 0, n_sched = 0, n_tx_sub = 0;
    EbpfCounters ec;
    memset(&ec, 0, sizeof(ec));
    for (uint64_t i = ctx->lo; i < ctx->hi; i++) {
        uint8_t rtype = recs[i].type;
        switch (rtype) {
            case SB_REC_NONE: break;
            case SB_REC_CLOCK_SYNC: n_cs++; break;
            case SB_REC_CONN_ISN: n_isn++; if (is_ebpf) ec.conn_isn++; break;
            case SB_REC_DPDK_RX: n_rx++; break;
            case SB_REC_DPDK_TX: n_tx++; break;
            case SB_REC_IDLE_EDGE: n_idle++; break;
            case SB_REC_MUX_REQ: n_mux++; break;
            case SB_REC_EBPF_RX: n_rx++; if (is_ebpf) ec.ebpf_rx++; break;
            case SB_REC_EBPF_TX: n_tx++; if (is_ebpf) ec.ebpf_tx++; break;
            case SB_REC_EBPF_SCHED:
                n_sched++;
                if (is_ebpf) {
                    ec.ebpf_sched++;
                    switch (recs[i].ebpf_sched.subtype) {
                        case SB_SCHED_SWITCH: ec.sched_switch++; break;
                        case SB_SCHED_WAKING: ec.sched_waking++; break;
                        case SB_SCHED_IRQ_ENTRY: ec.irq_entry++; break;
                        case SB_SCHED_IRQ_EXIT: ec.irq_exit++; break;
                        case SB_SCHED_SOFTIRQ_ENTRY: ec.softirq_entry++; break;
                        case SB_SCHED_SOFTIRQ_EXIT: ec.softirq_exit++; break;
                        case SB_SCHED_IRQ_SPAN: ec.irq_span++; break;
                        case SB_SCHED_SOFTIRQ_SPAN: ec.softirq_span++; break;
                        default: break;
                    }
                }
                break;
            case SB_REC_TX_SUBMIT: n_tx_sub++; break;
            default: break;
        }
    }
    ctx->n_cs = n_cs; ctx->n_isn = n_isn; ctx->n_rx = n_rx; ctx->n_tx = n_tx;
    ctx->n_idle = n_idle; ctx->n_mux = n_mux; ctx->n_sched = n_sched; ctx->n_tx_sub = n_tx_sub;
    ctx->ec = ec;
    return NULL;
}

static void *ring_chunk_decode_fn(void *arg) {
    RingChunkCtx *ctx = (RingChunkCtx *)arg;
    const union sb_trace_rec *recs = ctx->recs;
    uint32_t ring_idx = ctx->ring_idx, hdr_pid = ctx->hdr_pid, cs_port = ctx->cs_port;
    ClockSyncRec *ocs = ctx->out_cs;
    ConnIsnRec *oisn = ctx->out_isn;
    PktRec *orx = ctx->out_rx;
    PktRec *otx = ctx->out_tx;
    IdleEdgeRec *oidle = ctx->out_idle;
    MuxReqRec *omux = ctx->out_mux;
    SchedRec *osched = ctx->out_sched;
    TxSubmitRec *otsub = ctx->out_tx_sub;

    for (uint64_t i = ctx->lo; i < ctx->hi; i++) {
        const union sb_trace_rec *r = &recs[i];
        uint8_t rtype = r->type;
        switch (rtype) {
        case SB_REC_NONE: break;
        case SB_REC_CLOCK_SYNC: {
            const struct sb_rec_clock_sync *c = &r->clock_sync;
            *ocs++ = (ClockSyncRec){
                .ring_idx = ring_idx, .pid = hdr_pid, .port_id = cs_port,
                .flags = c->flags, .cpu = c->cpu, .tid = c->tid,
                .rdtsc_lo = c->rdtsc_lo, .mono_ns = c->mono_ns,
                .rdtsc_mid = c->rdtsc_mid, .nic_clk_ticks = c->nic_clk_ticks,
                .rdtsc_hi = c->rdtsc_hi, .aux = c->aux
            };
            break;
        }
        case SB_REC_CONN_ISN: {
            const struct sb_rec_conn_isn *c = &r->conn_isn;
            *oisn++ = (ConnIsnRec){
                .dir = c->dir, .cpu = c->cpu, .tid = c->tid, .ts = c->ts,
                .cli_ip = c->cli_ip, .srv_ip = c->srv_ip,
                .cli_port = c->cli_port, .srv_port = c->srv_port,
                .first_data_seq = c->first_data_seq, .byte_offset = c->byte_offset,
                .ring_idx = ring_idx, .pid = hdr_pid
            };
            break;
        }
        case SB_REC_DPDK_RX:
        case SB_REC_DPDK_TX: {
            const struct sb_rec_dpdk_pkt *p = &r->dpdk_pkt;
            bool is_rx_rec = (rtype == SB_REC_DPDK_RX);
            PktRec *pr = is_rx_rec ? orx++ : otx++;
            *pr = (PktRec){
                .source = PKT_SRC_DPDK, .is_rx = is_rx_rec ? 1 : 0,
                .flags = p->flags, .t1_sw_valid = 0, .has_t0 = 0,
                .cpu = p->cpu, .cli_port = p->cli_port, .srv_port = p->srv_port,
                .port_id = p->port_id, .queue_id = p->queue_id,
                .batch_len = p->batch_len, .batch_idx = p->batch_idx,
                .ring_idx = ring_idx, .pid = hdr_pid, .tid = p->tid,
                .cli_ip = p->cli_ip, .srv_ip = p->srv_ip,
                .tcp_seq = p->tcp_seq, .payload_len = p->payload_len,
                .raw_ts = p->rdtsc, .t0_raw = p->t0_nic_raw, .t1_sw_raw = 0,
                .t0_mono_ns = 0, .t1_mono_ns = 0, .t2_or_t6_mono_ns = 0
            };
            break;
        }
        case SB_REC_IDLE_EDGE: {
            const struct sb_rec_idle_edge *e = &r->idle_edge;
            *oidle++ = (IdleEdgeRec){
                .ring_idx = ring_idx, .pid = hdr_pid,
                .layer = e->layer, .state = e->state, .cpu = e->cpu,
                .raw_ts = e->ts, .enter_raw_ts = e->enter_ts, .tid = e->tid,
                .port_or_worker = e->port_or_worker, .queue_id = e->queue_id,
                .mono_ns = 0, .enter_mono_ns = 0
            };
            break;
        }
        case SB_REC_MUX_REQ: {
            const struct sb_rec_mux_req *m = &r->mux_req;
            *omux++ = (MuxReqRec){
                .ring_idx = ring_idx, .pid = hdr_pid,
                .flags = m->flags, .has_t3 = 0, .cpu = m->cpu, .tid = m->tid,
                .t5_send_exit_raw = m->t5_send_exit,
                .dt3_epoll_ret = m->dt3_epoll_ret,
                .dt4_recv_enter = m->dt4_recv_enter,
                .dt4_recv_exit = m->dt4_recv_exit,
                .dt5_send_enter = m->dt5_send_enter,
                .cli_ip = m->cli_ip, .srv_ip = m->srv_ip,
                .cli_port = m->cli_port, .srv_port = m->srv_port,
                .rx_bytes_end = m->rx_bytes_end, .tx_bytes_end = m->tx_bytes_end,
                .rx_len = m->rx_len, .tx_len = m->tx_len,
                .worker_id = m->worker_id,
                .t3_mono_ns = 0, .t4_enter_mono_ns = 0, .t4_exit_mono_ns = 0,
                .t5_enter_mono_ns = 0, .t5_exit_mono_ns = 0
            };
            break;
        }
        case SB_REC_EBPF_RX:
        case SB_REC_EBPF_TX: {
            const struct sb_rec_ebpf_pkt *p = &r->ebpf_pkt;
            bool is_rx_rec = (rtype == SB_REC_EBPF_RX);
            PktRec *pr = is_rx_rec ? orx++ : otx++;
            int64_t ts = (int64_t)p->t2_or_t6_mono_ns;
            *pr = (PktRec){
                .source = PKT_SRC_EBPF, .is_rx = is_rx_rec ? 1 : 0,
                .flags = p->flags, .t1_sw_valid = 0, .has_t0 = 0,
                .cpu = p->cpu, .cli_port = p->cli_port, .srv_port = p->srv_port,
                .port_id = 0, .queue_id = 0, .batch_len = 0, .batch_idx = 0,
                .ring_idx = ring_idx, .pid = hdr_pid, .tid = p->tid,
                .cli_ip = p->cli_ip, .srv_ip = p->srv_ip,
                .tcp_seq = p->tcp_seq, .payload_len = p->payload_len,
                .raw_ts = p->t2_or_t6_mono_ns, .t0_raw = p->t0_hwtstamp_ns,
                .t1_sw_raw = p->t1_skb_tstamp_ns,
                .t0_mono_ns = 0, .t1_mono_ns = ts, .t2_or_t6_mono_ns = ts
            };
            break;
        }
        case SB_REC_EBPF_SCHED: {
            const struct sb_rec_ebpf_sched *s = &r->ebpf_sched;
            *osched++ = (SchedRec){
                .subtype = s->subtype, .cpu = s->cpu, .tid = s->tid,
                .mono_ns = (int64_t)s->mono_ns,
                .prev_pid = s->prev_pid, .next_pid = s->next_pid,
                .prev_state = s->prev_state,
                .prev_tgid = s->prev_tgid, .next_tgid = s->next_tgid,
                .ring_idx = ring_idx, .pid = hdr_pid
            };
            break;
        }
        case SB_REC_TX_SUBMIT: {
            const struct sb_rec_tx_submit *t = &r->tx_submit;
            *otsub++ = (TxSubmitRec){
                .ring_idx = ring_idx, .pid = hdr_pid, .cpu = t->cpu, .tid = t->tid,
                .enter_ts = t->enter_ts, .exit_ts = t->exit_ts,
                .worker_id = t->worker_id, .submitted = t->submitted
            };
            break;
        }
        default: break;
        }
    }
    return NULL;
}

/*
 * read_ring_file() of a compact (version 2) ring, as join.py's read_compact_ring():
 * the same records, the per-ring constants (tid, port or worker id, queue, the CPU of a pinned thread) from the
 * header, a request's 4-tuple from its connection's CONN record. Exits 1 on a record type the format lacks, a
 * zero type below write_idx, an EXT record that follows no packet flagged for one (or a missing one), a record
 * without a cpu in a ring without a header CPU, or a request without its CONN record in a ring that dropped
 * nothing. Returns the number of records.
 */
typedef struct { uint32_t cli_ip, srv_ip; uint16_t cli_port, srv_port; uint8_t known; } CompactConn;

static void compact_fail(const char *path, const char *what, uint64_t off) {
    fprintf(stderr, "ERROR: %s: compact ring: %s at byte %" PRIu64 "\n", path, what, off);
    exit(1);
}

static uint64_t read_compact_ring(
    const char *path, const uint8_t *area, uint64_t n_bytes, const struct sb_ring_header *rh, uint32_t ring_idx,
    ClockSyncVec *all_cs, ConnIsnVec *all_isn, PktVec *all_rx, PktVec *all_tx, IdleEdgeVec *all_idle,
    MuxReqVec *all_mux, TxSubmitVec *all_tx_sub
) {
    const struct sb_ring2_hdr_tail *tail = (const struct sb_ring2_hdr_tail *)rh->reserved;
    bool framed = (rh->version == SB_RING_VERSION_FRAMED);
    if (framed && rh->kind != SB_RING_MUX) {
        fprintf(stderr, "ERROR: %s: version-3 ring of kind %u, not socket-mux\n", path, rh->kind);
        exit(1);
    }
    bool has_hdr_cpu = (tail->flags2 & SB_RING2_F_CPU) != 0;
    uint16_t hdr_cpu = tail->cpu2;
    uint32_t pid = rh->pid, tid = rh->tid, pow_id = rh->port_or_worker, qid = rh->queue_id;
    uint32_t cs_port = (rh->kind == SB_RING_DPDK_RX || rh->kind == SB_RING_DPDK_TX) ? pow_id : 0;
    CompactConn *conns = NULL;
    size_t conns_cap = 0;
    size_t mux_first = all_mux->len;
    U32Vec req_conn = {0};
    PktRec *last_pkt = NULL;
    PktVec *last_vec = NULL;
    size_t last_at = 0;
    uint64_t off = 0, records = 0;

#define COMPACT_CPU(flags, cpu) \
    (((flags) & SB_REC2_F_CPU) ? (cpu) : (has_hdr_cpu ? hdr_cpu : (compact_fail(path, "record without cpu, header without one", off), 0)))

    while (off < n_bytes) {
        const uint8_t *r = area + off;
        uint8_t rtype = r[0];
        uint32_t size = sb_rec2_size(rtype);
        if (size == 0 || off + size > n_bytes) compact_fail(path, "unknown, zero or cut record type", off);
        records++;
        if (rtype == SB_REC_DPDK_EXT) {
            const struct sb_rec2_dpdk_ext *e = (const struct sb_rec2_dpdk_ext *)r;
            if (last_vec == NULL) compact_fail(path, "EXT record after no packet flagged for one", off);
            last_pkt = &last_vec->data[last_at];
            last_pkt->payload_len = e->payload_len;
            last_pkt->t0_raw = e->t0_nic_raw;
            last_vec = NULL;
            off += size;
            continue;
        }
        if (last_vec != NULL) compact_fail(path, "packet flagged for an EXT record without one", off);
        switch (rtype) {
        case SB_REC_CLOCK_SYNC: {
            const struct sb_rec_clock_sync *c = (const struct sb_rec_clock_sync *)r;
            ClockSyncVec_push(all_cs, (ClockSyncRec){
                .ring_idx = ring_idx, .pid = pid, .port_id = cs_port,
                .flags = c->flags, .cpu = c->cpu, .tid = c->tid,
                .rdtsc_lo = c->rdtsc_lo, .mono_ns = c->mono_ns,
                .rdtsc_mid = c->rdtsc_mid, .nic_clk_ticks = c->nic_clk_ticks,
                .rdtsc_hi = c->rdtsc_hi, .aux = c->aux
            });
            break;
        }
        case SB_REC_CONN_ISN: {
            const struct sb_rec2_conn_isn *c = (const struct sb_rec2_conn_isn *)r;
            ConnIsnVec_push(all_isn, (ConnIsnRec){
                .dir = c->dir, .cpu = COMPACT_CPU(c->flags, c->cpu), .tid = tid, .ts = c->ts,
                .cli_ip = c->cli_ip, .srv_ip = c->srv_ip,
                .cli_port = c->cli_port, .srv_port = c->srv_port,
                .first_data_seq = c->first_data_seq, .byte_offset = 0,
                .ring_idx = ring_idx, .pid = pid
            });
            break;
        }
        case SB_REC_DPDK_RX:
        case SB_REC_DPDK_TX: {
            const struct sb_rec2_dpdk_pkt *p = (const struct sb_rec2_dpdk_pkt *)r;
            PktVec *dst = (rtype == SB_REC_DPDK_RX) ? all_rx : all_tx;
            PktRec pr;
            memset(&pr, 0, sizeof(pr));
            pr.source = PKT_SRC_DPDK;
            pr.is_rx = (rtype == SB_REC_DPDK_RX) ? 1 : 0;
            pr.ring_idx = ring_idx;
            pr.pid = pid;
            pr.flags = (uint8_t)(p->flags & ~(SB_REC2_F_CPU | SB_REC2_F_EXT));
            pr.cpu = COMPACT_CPU(p->flags, p->cpu);
            pr.tid = tid;
            pr.raw_ts = p->rdtsc;
            pr.cli_ip = p->cli_ip;
            pr.srv_ip = p->srv_ip;
            pr.cli_port = p->cli_port;
            pr.srv_port = p->srv_port;
            pr.tcp_seq = p->tcp_seq;
            pr.payload_len = p->payload_len;
            pr.port_id = (uint16_t)pow_id;
            pr.queue_id = (uint16_t)qid;
            pr.batch_len = p->batch_len;
            PktVec_push(dst, pr);
            if (p->flags & SB_REC2_F_EXT) {
                last_vec = dst;
                last_at = dst->len - 1;
            } else if (p->payload_len == 0xFFFFU) {
                compact_fail(path, "payload_len 0xFFFF without an EXT record", off);
            }
            break;
        }
        case SB_REC_IDLE_EDGE: {
            const struct sb_rec2_idle_edge *e = (const struct sb_rec2_idle_edge *)r;
            IdleEdgeVec_push(all_idle, (IdleEdgeRec){
                .ring_idx = ring_idx, .pid = pid,
                .layer = e->layer, .state = e->state, .cpu = COMPACT_CPU(e->flags, e->cpu),
                .raw_ts = e->ts, .enter_raw_ts = e->enter_ts, .tid = tid,
                .port_or_worker = pow_id, .queue_id = qid,
                .mono_ns = 0, .enter_mono_ns = 0
            });
            break;
        }
        case SB_REC_MUX_REQ:
        case SB_REC_MUX_REQ_FRAMED: {
            const struct sb_rec2_mux_req *m = (const struct sb_rec2_mux_req *)r;
            if ((rtype == SB_REC_MUX_REQ_FRAMED) != framed) {
                fprintf(stderr, "ERROR: %s: MUX_REQ type %u in a version-%u ring at byte %" PRIu64 "\n",
                        path, (unsigned)rtype, rh->version, off);
                exit(1);
            }
            MuxReqRec mr;
            memset(&mr, 0, sizeof(mr));
            mr.framed = framed ? 1 : 0;
            mr.ring_idx = ring_idx;
            mr.pid = pid;
            mr.flags = (uint8_t)(m->flags & ~SB_REC2_F_CPU);
            mr.cpu = COMPACT_CPU(m->flags, m->cpu);
            mr.tid = tid;
            mr.t5_send_exit_raw = m->t5_send_exit;
            mr.dt3_epoll_ret = m->dt3_epoll_ret;
            mr.dt4_recv_enter = m->dt4_recv_enter;
            mr.dt4_recv_exit = m->dt4_recv_exit;
            mr.dt5_send_enter = m->dt5_send_enter;
            mr.rx_bytes_end = m->rx_bytes_end;
            mr.tx_bytes_end = m->tx_bytes_end;
            mr.worker_id = pow_id;
            MuxReqVec_push(all_mux, mr);
            U32Vec_push(&req_conn, m->conn_id);
            break;
        }
        case SB_REC_CONN: {
            const struct sb_rec2_conn *c = (const struct sb_rec2_conn *)r;
            if ((size_t)c->conn_id >= conns_cap) {
                size_t nc = conns_cap ? conns_cap : 1024;
                while (nc <= (size_t)c->conn_id) nc *= 2;
                conns = (CompactConn *)xrealloc(conns, nc * sizeof(*conns));
                memset(conns + conns_cap, 0, (nc - conns_cap) * sizeof(*conns));
                conns_cap = nc;
            }
            conns[c->conn_id] = (CompactConn){c->cli_ip, c->srv_ip, c->cli_port, c->srv_port, 1};
            break;
        }
        case SB_REC_TX_SUBMIT: {
            const struct sb_rec2_tx_submit *t = (const struct sb_rec2_tx_submit *)r;
            TxSubmitVec_push(all_tx_sub, (TxSubmitRec){
                .ring_idx = ring_idx, .pid = pid, .cpu = COMPACT_CPU(t->flags, t->cpu), .tid = tid,
                .enter_ts = t->enter_ts, .exit_ts = t->exit_ts,
                .worker_id = pow_id, .submitted = t->submitted
            });
            break;
        }
        default:
            compact_fail(path, "record type a compact ring never holds", off);
        }
        off += size;
    }
#undef COMPACT_CPU
    if (last_vec != NULL) compact_fail(path, "last packet flagged for an EXT record without one", off);
    for (size_t i = 0; i < req_conn.len; i++) {
        uint32_t id = req_conn.data[i];
        MuxReqRec *mr = &all_mux->data[mux_first + i];
        if ((size_t)id >= conns_cap || !conns[id].known) {
            if (rh->dropped == 0) compact_fail(path, "request without its CONN record", 0);
            continue;
        }
        mr->cli_ip = conns[id].cli_ip;
        mr->srv_ip = conns[id].srv_ip;
        mr->cli_port = conns[id].cli_port;
        mr->srv_port = conns[id].srv_port;
    }
    free(conns);
    free(req_conn.data);
    return records;
}

/* Exits 1 on a ring file shorter than the min(write_idx, capacity) records its header claims. */
static void read_ring_file(
    const char *path,
    uint32_t ring_idx,
    RingHdrVec *headers,
    ClockSyncVec *all_cs,
    ConnIsnVec *all_isn,
    PktVec *all_rx,
    PktVec *all_tx,
    IdleEdgeVec *all_idle,
    MuxReqVec *all_mux,
    SchedVec *all_sched,
    TxSubmitVec *all_tx_sub,
    EbpfCounters *ec
) {
    int fd = open(path, O_RDONLY);
    if (fd < 0) {
        fprintf(stderr, "ERROR: Failed to open ring file %s: %s\n", path, strerror(errno));
        exit(1);
    }
    struct stat sb;
    if (fstat(fd, &sb) != 0) {
        fprintf(stderr, "ERROR: fstat failed on %s: %s\n", path, strerror(errno));
        close(fd);
        exit(1);
    }
    if ((size_t)sb.st_size < RING_HDR_SIZE) {
        fprintf(stderr, "ERROR: Ring file %s smaller than 128-byte header (%lld B)\n",
                path, (long long)sb.st_size);
        close(fd);
        exit(1);
    }
    size_t fsize = (size_t)sb.st_size;
    void *map = mmap(NULL, fsize, PROT_READ, MAP_PRIVATE, fd, 0);
    close(fd);
    if (map == MAP_FAILED) {
        fprintf(stderr, "ERROR: mmap failed on %s: %s\n", path, strerror(errno));
        exit(1);
    }
    madvise(map, fsize, MADV_SEQUENTIAL);
    const struct sb_ring_header *rh = (const struct sb_ring_header *)map;
    if (rh->magic != SB_RING_MAGIC ||
        (rh->version != SB_RING_VERSION && rh->version != SB_RING_VERSION_COMPACT &&
         rh->version != SB_RING_VERSION_FRAMED)) {
        fprintf(stderr, "ERROR: Invalid ring header in %s: magic=0x%08x ver=%u\n",
                path, rh->magic, rh->version);
        munmap(map, fsize);
        exit(1);
    }

    RingHeader hdr;
    memset(&hdr, 0, sizeof(hdr));
    hdr.kind = rh->kind;
    hdr.pid = rh->pid;
    hdr.tid = rh->tid;
    hdr.port_or_worker = rh->port_or_worker;
    hdr.queue_id = rh->queue_id;
    hdr.hw_rx_ts = (rh->hw_rx_ts != 0);
    hdr.capacity = rh->capacity;
    hdr.write_idx = rh->write_idx;
    hdr.dropped = rh->dropped;
    hdr.tsc_hz_hint = rh->tsc_hz_hint;
    memcpy(hdr.driver_name, rh->driver_name, 32);
    hdr.driver_name[32] = '\0';
    memcpy(&hdr.clock_domain, rh->reserved, sizeof(hdr.clock_domain));
    hdr.version = rh->version;
    hdr.records = rh->write_idx;
    if (rh->version == SB_RING_VERSION_FRAMED)
        hdr.stamp_alloc_fail = ((const struct sb_ring2_hdr_tail *)rh->reserved)->stamp_alloc_fail;
    if (rh->version == SB_RING_VERSION_COMPACT || rh->version == SB_RING_VERSION_FRAMED) {
        uint64_t n_bytes = rh->write_idx;
        if (rh->capacity < n_bytes) n_bytes = rh->capacity;
        if (fsize - RING_HDR_SIZE < n_bytes) {
            fprintf(stderr, "ERROR: %s: %zu record bytes in the file, write_idx %" PRIu64 " claims %" PRIu64 "\n",
                    path, fsize - RING_HDR_SIZE, rh->write_idx, n_bytes);
            munmap(map, fsize);
            exit(1);
        }
        hdr.records = read_compact_ring(path, (const uint8_t *)map + RING_HDR_SIZE, n_bytes, rh, ring_idx,
                                        all_cs, all_isn, all_rx, all_tx, all_idle, all_mux, all_tx_sub);
        RingHdrVec_push(headers, hdr);
        munmap(map, fsize);
        return;
    }
    RingHdrVec_push(headers, hdr);

    uint64_t file_slots = (fsize - RING_HDR_SIZE) / REC_SIZE;
    uint64_t n_slots = rh->write_idx;
    if (rh->capacity < n_slots) n_slots = rh->capacity;
    if (file_slots < n_slots) {
        fprintf(stderr, "ERROR: Ring file %s holds %" PRIu64 " record slots, write_idx %" PRIu64
                " claims %" PRIu64 "\n", path, file_slots, rh->write_idx, n_slots);
        munmap(map, fsize);
        exit(1);
    }

    const union sb_trace_rec *recs = (const union sb_trace_rec *)((const uint8_t *)map + RING_HDR_SIZE);
    bool is_ebpf_ring = (hdr.kind == SB_RING_EBPF);
    if (hdr.kind == SB_RING_KTRACE) {
        for (uint64_t i = 0; i < n_slots; i++) {
            switch (recs[i].type) {
            case SB_REC_CLOCK_SYNC: ec->kt_clock_sync++; break;
            case SB_REC_EBPF_RX: ec->kt_rx++; break;
            case SB_REC_EBPF_TX: ec->kt_tx++; break;
            case SB_REC_EBPF_SCHED:
                if (recs[i].ebpf_sched.subtype == SB_SCHED_IRQ_SPAN) ec->kt_irq_span++;
                else if (recs[i].ebpf_sched.subtype == SB_SCHED_SOFTIRQ_SPAN) ec->kt_softirq_span++;
                break;
            default: break;
            }
        }
    }
    uint32_t cs_port = (hdr.kind == SB_RING_DPDK_RX || hdr.kind == SB_RING_DPDK_TX) ? hdr.port_or_worker : 0;

    int nt = get_num_threads();
    if (nt > 1 && n_slots >= 200000) {
        RingChunkCtx ctx[8];
        pthread_t th[8];
        for (int t = 0; t < nt; t++) {
            memset(&ctx[t], 0, sizeof(ctx[t]));
            ctx[t].recs = recs;
            ctx[t].lo = (n_slots * (uint64_t)t) / (uint64_t)nt;
            ctx[t].hi = (n_slots * (uint64_t)(t + 1)) / (uint64_t)nt;
            ctx[t].ring_idx = ring_idx;
            ctx[t].hdr_pid = hdr.pid;
            ctx[t].cs_port = cs_port;
            ctx[t].is_ebpf_ring = is_ebpf_ring;
        }
        for (int t = 1; t < nt; t++) pthread_create(&th[t], NULL, ring_chunk_count_fn, &ctx[t]);
        ring_chunk_count_fn(&ctx[0]);
        for (int t = 1; t < nt; t++) pthread_join(th[t], NULL);

        size_t tot_cs = 0, tot_isn = 0, tot_rx = 0, tot_tx = 0;
        size_t tot_idle = 0, tot_mux = 0, tot_sched = 0, tot_tx_sub = 0;
        for (int t = 0; t < nt; t++) {
            tot_cs += ctx[t].n_cs; tot_isn += ctx[t].n_isn;
            tot_rx += ctx[t].n_rx; tot_tx += ctx[t].n_tx;
            tot_idle += ctx[t].n_idle; tot_mux += ctx[t].n_mux;
            tot_sched += ctx[t].n_sched; tot_tx_sub += ctx[t].n_tx_sub;
            ec->conn_isn += ctx[t].ec.conn_isn;
            ec->ebpf_rx += ctx[t].ec.ebpf_rx;
            ec->ebpf_tx += ctx[t].ec.ebpf_tx;
            ec->ebpf_sched += ctx[t].ec.ebpf_sched;
            ec->sched_switch += ctx[t].ec.sched_switch;
            ec->sched_waking += ctx[t].ec.sched_waking;
            ec->irq_entry += ctx[t].ec.irq_entry;
            ec->irq_exit += ctx[t].ec.irq_exit;
            ec->softirq_entry += ctx[t].ec.softirq_entry;
            ec->softirq_exit += ctx[t].ec.softirq_exit;
            ec->irq_span += ctx[t].ec.irq_span;
            ec->softirq_span += ctx[t].ec.softirq_span;
        }
        if (tot_cs) ClockSyncVec_reserve(all_cs, all_cs->len + tot_cs);
        if (tot_isn) ConnIsnVec_reserve(all_isn, all_isn->len + tot_isn);
        if (tot_rx) PktVec_reserve(all_rx, all_rx->len + tot_rx);
        if (tot_tx) PktVec_reserve(all_tx, all_tx->len + tot_tx);
        if (tot_idle) IdleEdgeVec_reserve(all_idle, all_idle->len + tot_idle);
        if (tot_mux) MuxReqVec_reserve(all_mux, all_mux->len + tot_mux);
        if (tot_sched) SchedVec_reserve(all_sched, all_sched->len + tot_sched);
        if (tot_tx_sub) TxSubmitVec_reserve(all_tx_sub, all_tx_sub->len + tot_tx_sub);

        size_t o_cs = all_cs->len, o_isn = all_isn->len, o_rx = all_rx->len, o_tx = all_tx->len;
        size_t o_idle = all_idle->len, o_mux = all_mux->len, o_sched = all_sched->len, o_tsub = all_tx_sub->len;
        for (int t = 0; t < nt; t++) {
            ctx[t].out_cs = all_cs->data + o_cs; o_cs += ctx[t].n_cs;
            ctx[t].out_isn = all_isn->data + o_isn; o_isn += ctx[t].n_isn;
            ctx[t].out_rx = all_rx->data + o_rx; o_rx += ctx[t].n_rx;
            ctx[t].out_tx = all_tx->data + o_tx; o_tx += ctx[t].n_tx;
            ctx[t].out_idle = all_idle->data + o_idle; o_idle += ctx[t].n_idle;
            ctx[t].out_mux = all_mux->data + o_mux; o_mux += ctx[t].n_mux;
            ctx[t].out_sched = all_sched->data + o_sched; o_sched += ctx[t].n_sched;
            ctx[t].out_tx_sub = all_tx_sub->data + o_tsub; o_tsub += ctx[t].n_tx_sub;
        }
        all_cs->len = o_cs; all_isn->len = o_isn; all_rx->len = o_rx; all_tx->len = o_tx;
        all_idle->len = o_idle; all_mux->len = o_mux; all_sched->len = o_sched; all_tx_sub->len = o_tsub;

        for (int t = 1; t < nt; t++) pthread_create(&th[t], NULL, ring_chunk_decode_fn, &ctx[t]);
        ring_chunk_decode_fn(&ctx[0]);
        for (int t = 1; t < nt; t++) pthread_join(th[t], NULL);
        munmap(map, fsize);
        return;
    }

    if (hdr.kind == SB_RING_MUX) {
        MuxReqVec_reserve(all_mux, all_mux->len + (size_t)n_slots);
    } else if (hdr.kind == SB_RING_DPDK_RX) {
        PktVec_reserve(all_rx, all_rx->len + (size_t)n_slots);
    } else if (hdr.kind == SB_RING_DPDK_TX) {
        PktVec_reserve(all_tx, all_tx->len + (size_t)n_slots);
    } else if (hdr.kind == SB_RING_EBPF && n_slots > 64) {
        size_t est_pkt = (size_t)(n_slots * 2 / 5 + 1024);
        size_t est_sch = (size_t)(n_slots / 4 + 1024);
        PktVec_reserve(all_rx, all_rx->len + est_pkt);
        PktVec_reserve(all_tx, all_tx->len + est_pkt);
        SchedVec_reserve(all_sched, all_sched->len + est_sch);
    }

    for (uint64_t i = 0; i < n_slots; i++) {
        const union sb_trace_rec *r = &recs[i];
        uint8_t rtype = r->type;
        switch (rtype) {
        case SB_REC_NONE:
            break;
        case SB_REC_CLOCK_SYNC: {
            const struct sb_rec_clock_sync *c = &r->clock_sync;
            ClockSyncVec_push(all_cs, (ClockSyncRec){
                .ring_idx = ring_idx, .pid = hdr.pid, .port_id = cs_port,
                .flags = c->flags, .cpu = c->cpu, .tid = c->tid,
                .rdtsc_lo = c->rdtsc_lo, .mono_ns = c->mono_ns,
                .rdtsc_mid = c->rdtsc_mid, .nic_clk_ticks = c->nic_clk_ticks,
                .rdtsc_hi = c->rdtsc_hi, .aux = c->aux
            });
            break;
        }
        case SB_REC_CONN_ISN: {
            const struct sb_rec_conn_isn *c = &r->conn_isn;
            ConnIsnVec_push(all_isn, (ConnIsnRec){
                .dir = c->dir, .cpu = c->cpu, .tid = c->tid, .ts = c->ts,
                .cli_ip = c->cli_ip, .srv_ip = c->srv_ip,
                .cli_port = c->cli_port, .srv_port = c->srv_port,
                .first_data_seq = c->first_data_seq, .byte_offset = c->byte_offset,
                .ring_idx = ring_idx, .pid = hdr.pid
            });
            if (is_ebpf_ring) ec->conn_isn++;
            break;
        }
        case SB_REC_DPDK_RX:
        case SB_REC_DPDK_TX: {
            const struct sb_rec_dpdk_pkt *p = &r->dpdk_pkt;
            PktRec pr;
            memset(&pr, 0, sizeof(pr));
            pr.source = PKT_SRC_DPDK;
            pr.is_rx = (rtype == SB_REC_DPDK_RX) ? 1 : 0;
            pr.ring_idx = ring_idx;
            pr.pid = hdr.pid;
            pr.flags = p->flags;
            pr.cpu = p->cpu;
            pr.tid = p->tid;
            pr.raw_ts = p->rdtsc;
            pr.t0_raw = p->t0_nic_raw;
            pr.cli_ip = p->cli_ip;
            pr.srv_ip = p->srv_ip;
            pr.cli_port = p->cli_port;
            pr.srv_port = p->srv_port;
            pr.tcp_seq = p->tcp_seq;
            pr.payload_len = p->payload_len;
            pr.port_id = p->port_id;
            pr.queue_id = p->queue_id;
            pr.batch_len = p->batch_len;
            pr.batch_idx = p->batch_idx;
            if (pr.is_rx) PktVec_push(all_rx, pr);
            else PktVec_push(all_tx, pr);
            break;
        }
        case SB_REC_IDLE_EDGE: {
            const struct sb_rec_idle_edge *e = &r->idle_edge;
            IdleEdgeVec_push(all_idle, (IdleEdgeRec){
                .ring_idx = ring_idx, .pid = hdr.pid,
                .layer = e->layer, .state = e->state, .cpu = e->cpu,
                .raw_ts = e->ts, .enter_raw_ts = e->enter_ts, .tid = e->tid,
                .port_or_worker = e->port_or_worker, .queue_id = e->queue_id,
                .mono_ns = 0, .enter_mono_ns = 0
            });
            break;
        }
        case SB_REC_MUX_REQ: {
            const struct sb_rec_mux_req *m = &r->mux_req;
            MuxReqRec mr;
            memset(&mr, 0, sizeof(mr));
            mr.ring_idx = ring_idx;
            mr.pid = hdr.pid;
            mr.flags = m->flags;
            mr.cpu = m->cpu;
            mr.tid = m->tid;
            mr.t5_send_exit_raw = m->t5_send_exit;
            mr.dt3_epoll_ret = m->dt3_epoll_ret;
            mr.dt4_recv_enter = m->dt4_recv_enter;
            mr.dt4_recv_exit = m->dt4_recv_exit;
            mr.dt5_send_enter = m->dt5_send_enter;
            mr.cli_ip = m->cli_ip;
            mr.srv_ip = m->srv_ip;
            mr.cli_port = m->cli_port;
            mr.srv_port = m->srv_port;
            mr.rx_bytes_end = m->rx_bytes_end;
            mr.tx_bytes_end = m->tx_bytes_end;
            mr.rx_len = m->rx_len;
            mr.tx_len = m->tx_len;
            mr.worker_id = m->worker_id;
            MuxReqVec_push(all_mux, mr);
            break;
        }
        case SB_REC_EBPF_RX:
        case SB_REC_EBPF_TX: {
            const struct sb_rec_ebpf_pkt *p = &r->ebpf_pkt;
            bool is_rx_rec = (rtype == SB_REC_EBPF_RX);
            PktVec *dstv = is_rx_rec ? all_rx : all_tx;
            if (dstv->len == dstv->cap) PktVec_reserve(dstv, dstv->cap ? dstv->cap + (dstv->cap >> 1) + 64 : 64);
            PktRec *pr = &dstv->data[dstv->len++];
            pr->source = PKT_SRC_EBPF;
            pr->is_rx = is_rx_rec ? 1 : 0;
            pr->flags = p->flags;
            pr->t1_sw_valid = 0;
            pr->has_t0 = 0;
            pr->has_t0_tsc = 0;
            pr->t0_tsc_mono_ns = 0;
            pr->cpu = p->cpu;
            pr->cli_port = p->cli_port;
            pr->srv_port = p->srv_port;
            pr->port_id = 0;
            pr->queue_id = 0;
            pr->batch_len = 0;
            pr->batch_idx = 0;
            pr->ring_idx = ring_idx;
            pr->pid = hdr.pid;
            pr->tid = p->tid;
            pr->cli_ip = p->cli_ip;
            pr->srv_ip = p->srv_ip;
            pr->tcp_seq = p->tcp_seq;
            pr->payload_len = p->payload_len;
            pr->raw_ts = p->t2_or_t6_mono_ns;
            pr->t0_raw = p->t0_hwtstamp_ns;
            pr->t1_sw_raw = p->t1_skb_tstamp_ns;
            pr->t0_mono_ns = 0;
            pr->t1_mono_ns = (int64_t)p->t2_or_t6_mono_ns;
            pr->t2_or_t6_mono_ns = (int64_t)p->t2_or_t6_mono_ns;
            if (is_ebpf_ring) {
                if (is_rx_rec) ec->ebpf_rx++;
                else ec->ebpf_tx++;
            }
            break;
        }
        case SB_REC_EBPF_SCHED: {
            const struct sb_rec_ebpf_sched *s = &r->ebpf_sched;
            SchedVec_push(all_sched, (SchedRec){
                .subtype = s->subtype, .cpu = s->cpu, .tid = s->tid,
                .mono_ns = (int64_t)s->mono_ns,
                .prev_pid = s->prev_pid, .next_pid = s->next_pid,
                .prev_state = s->prev_state,
                .prev_tgid = s->prev_tgid, .next_tgid = s->next_tgid,
                .ring_idx = ring_idx, .pid = hdr.pid
            });
            if (is_ebpf_ring) {
                ec->ebpf_sched++;
                switch (s->subtype) {
                    case SB_SCHED_SWITCH: ec->sched_switch++; break;
                    case SB_SCHED_WAKING: ec->sched_waking++; break;
                    case SB_SCHED_IRQ_ENTRY: ec->irq_entry++; break;
                    case SB_SCHED_IRQ_EXIT: ec->irq_exit++; break;
                    case SB_SCHED_SOFTIRQ_ENTRY: ec->softirq_entry++; break;
                    case SB_SCHED_SOFTIRQ_EXIT: ec->softirq_exit++; break;
                    case SB_SCHED_IRQ_SPAN: ec->irq_span++; break;
                    case SB_SCHED_SOFTIRQ_SPAN: ec->softirq_span++; break;
                    default: break;
                }
            }
            break;
        }
        case SB_REC_TX_SUBMIT: {
            const struct sb_rec_tx_submit *t = &r->tx_submit;
            TxSubmitVec_push(all_tx_sub, (TxSubmitRec){
                .ring_idx = ring_idx, .pid = hdr.pid, .cpu = t->cpu, .tid = t->tid,
                .enter_ts = t->enter_ts, .exit_ts = t->exit_ts,
                .worker_id = t->worker_id, .submitted = t->submitted
            });
            break;
        }
        default:
            break;
        }
    }

    munmap(map, fsize);
}

/* ============================================================================
 * Modular Arithmetic & Clock Calibrators
 * ============================================================================ */

static inline int64_t mod_signed_diff(uint64_t a, uint64_t b, int width_bits) {
    if (width_bits >= 64) {
        return (int64_t)(a - b);
    }
    uint64_t mask = (1ULL << width_bits) - 1ULL;
    uint64_t half = 1ULL << (width_bits - 1);
    uint64_t d = (a - b) & mask;
    if (d >= half) {
        return (int64_t)d - (int64_t)(1ULL << width_bits);
    }
    return (int64_t)d;
}

typedef struct {
    __int128 tsc_x2;
    int64_t mono_ns;
    int64_t bracket;
} TscAnchor;
VEC_DEFINE(TscAnchorVec, TscAnchor)

typedef struct {
    __int128 *tscs_x2;
    int64_t *monos;
    size_t len;
    uint64_t tsc_hz_hint;
    size_t dropped_wide;
} TscCalibrator;

static int cmp_tsc_anchor(const void *a, const void *b) {
    const TscAnchor *x = (const TscAnchor *)a;
    const TscAnchor *y = (const TscAnchor *)b;
    if (x->tsc_x2 < y->tsc_x2) return -1;
    if (x->tsc_x2 > y->tsc_x2) return 1;
    if (x->bracket < y->bracket) return -1;
    if (x->bracket > y->bracket) return 1;
    return 0;
}

static int cmp_tsc_bracket(const void *a, const void *b) {
    int64_t x = *(const int64_t *)a;
    int64_t y = *(const int64_t *)b;
    return (x > y) - (x < y);
}

static void tsc_cal_init(TscCalibrator *cal, const TscAnchor *anchors, size_t n, uint64_t tsc_hz_hint) {
    memset(cal, 0, sizeof(*cal));
    cal->tsc_hz_hint = tsc_hz_hint;
    if (n == 0) return;

    /* The anchor places mono_ns at the midpoint of its [rdtsc_lo, rdtsc_mid]
     * bracket, so its error is up to half the bracket. An IRQ or softirq that
     * hits the emitting CPU inside the bracket widens it to several us, and as
     * a knot that anchor bends both adjacent segments (T5 lands after T6).
     * Drop anchors wider than max(2 x median, median + 1 us). */
    int64_t *brackets = (int64_t *)xmalloc(n * sizeof(int64_t));
    for (size_t i = 0; i < n; i++) brackets[i] = anchors[i].bracket;
    qsort(brackets, n, sizeof(int64_t), cmp_tsc_bracket);
    int64_t median = brackets[n / 2];
    free(brackets);
    int64_t slack = (tsc_hz_hint > 0)
        ? (int64_t)(((__int128)tsc_hz_hint * 1000) / 1000000000)
        : 1000;
    int64_t limit = (2 * median > median + slack) ? 2 * median : median + slack;

    TscAnchor *sorted_a = (TscAnchor *)xmalloc(n * sizeof(TscAnchor));
    size_t n_tight = 0;
    for (size_t i = 0; i < n; i++) {
        if (anchors[i].bracket <= limit) sorted_a[n_tight++] = anchors[i];
    }
    if (n_tight >= 2) {
        cal->dropped_wide = n - n_tight;
        n = n_tight;
    } else {
        memcpy(sorted_a, anchors, n * sizeof(TscAnchor));
    }
    qsort(sorted_a, n, sizeof(TscAnchor), cmp_tsc_anchor);

    TscAnchor *buckets = (TscAnchor *)xmalloc(n * sizeof(TscAnchor));
    size_t nb = 0;
    const int64_t MIN_SPACING = 10000000LL;
    for (size_t i = 0; i < n; i++) {
        if (nb == 0) {
            buckets[nb++] = sorted_a[i];
        } else if ((sorted_a[i].mono_ns - buckets[nb - 1].mono_ns) < MIN_SPACING) {
            if (sorted_a[i].bracket < buckets[nb - 1].bracket) {
                buckets[nb - 1] = sorted_a[i];
            }
        } else {
            buckets[nb++] = sorted_a[i];
        }
    }
    if (nb < 2 && n >= 2) {
        buckets[0] = sorted_a[0];
        buckets[1] = sorted_a[n - 1];
        nb = 2;
    }

    cal->tscs_x2 = (__int128 *)xmalloc(nb * sizeof(__int128));
    cal->monos = (int64_t *)xmalloc(nb * sizeof(int64_t));
    size_t nf = 0;
    for (size_t i = 0; i < nb; i++) {
        if (nf == 0 || (buckets[i].tsc_x2 > cal->tscs_x2[nf - 1] && buckets[i].mono_ns > cal->monos[nf - 1])) {
            cal->tscs_x2[nf] = buckets[i].tsc_x2;
            cal->monos[nf] = buckets[i].mono_ns;
            nf++;
        }
    }
    cal->len = nf;
    free(sorted_a);
    free(buckets);
}

static void tsc_cal_free(TscCalibrator *cal) {
    free(cal->tscs_x2);
    free(cal->monos);
    memset(cal, 0, sizeof(*cal));
}

static inline int64_t tsc_cal_to_mono_x2(const TscCalibrator *cal, __int128 tsc_x2) {
    size_t n = cal->len;
    if (n >= 2) {
        size_t lo = 0, hi = n;
        while (lo < hi) {
            size_t mid = lo + (hi - lo) / 2;
            if (cal->tscs_x2[mid] <= tsc_x2) lo = mid + 1;
            else hi = mid;
        }
        size_t idx = (lo == 0) ? 0 : (lo - 1);
        if (idx >= n - 1) idx = n - 2;
        __int128 t0 = cal->tscs_x2[idx], t1 = cal->tscs_x2[idx + 1];
        int64_t m0 = cal->monos[idx], m1 = cal->monos[idx + 1];
        __int128 dt = tsc_x2 - t0;
        return m0 + div_round_half_even_i128(dt * (__int128)(m1 - m0), t1 - t0);
    }
    if (n == 1) {
        __int128 dt = tsc_x2 - cal->tscs_x2[0];
        if (cal->tsc_hz_hint > 0) {
            return cal->monos[0] + div_round_half_even_i128(dt * (__int128)500000000LL, (__int128)cal->tsc_hz_hint);
        }
        /* Python floor division dt // 2 */
        return cal->monos[0] + (int64_t)((dt >= 0) ? (dt / 2) : ((dt - 1) / 2));
    }
    if (cal->tsc_hz_hint > 0) {
        return div_round_half_even_i128(tsc_x2 * (__int128)500000000LL, (__int128)cal->tsc_hz_hint);
    }
    return (int64_t)((tsc_x2 >= 0) ? (tsc_x2 / 2) : ((tsc_x2 - 1) / 2));
}

static inline int64_t tsc_cal_to_mono(const TscCalibrator *cal, uint64_t tsc) {
    return tsc_cal_to_mono_x2(cal, ((__int128)tsc) * 2);
}

typedef struct {
    int64_t mono_ns;
    uint64_t nic_ticks;
} NicAnchor;
VEC_DEFINE(NicAnchorVec, NicAnchor)
VEC_DEFINE(U64Vec, uint64_t)

static int cmp_nic_anchor(const void *a, const void *b) {
    const NicAnchor *x = (const NicAnchor *)a;
    const NicAnchor *y = (const NicAnchor *)b;
    if (x->mono_ns < y->mono_ns) return -1;
    if (x->mono_ns > y->mono_ns) return 1;
    return 0;
}

static int detect_nic_clock_bit_width(
    const NicAnchor *anchors, size_t n_anc,
    const uint64_t *pkt_t0s, size_t n_pkts
) {
    if (n_anc == 0) return 64;
    NicAnchor *sorted_anc = (NicAnchor *)xmalloc(n_anc * sizeof(NicAnchor));
    memcpy(sorted_anc, anchors, n_anc * sizeof(NicAnchor));
    qsort(sorted_anc, n_anc, sizeof(NicAnchor), cmp_nic_anchor);

    uint64_t max_pkt = 0;
    for (size_t i = 0; i < n_pkts; i++) {
        if (pkt_t0s[i] > max_pkt) max_pkt = pkt_t0s[i];
    }
    uint64_t max_anc = 0;
    for (size_t i = 0; i < n_anc; i++) {
        if (sorted_anc[i].nic_ticks > max_anc) max_anc = sorted_anc[i].nic_ticks;
    }

    const int widths[3] = {32, 40, 48};
    for (int wi = 0; wi < 3; wi++) {
        int bits = widths[wi];
        uint64_t limit = 1ULL << bits;
        uint64_t half = 1ULL << (bits - 1);
        if (max_anc >= limit) continue;
        if (n_pkts > 0 && max_pkt >= limit) continue;
        bool wrapped = false;
        for (size_t i = 0; i + 1 < n_anc; i++) {
            uint64_t c0 = sorted_anc[i].nic_ticks;
            uint64_t c1 = sorted_anc[i + 1].nic_ticks;
            if (c0 > c1 && (c0 - c1) > half) {
                wrapped = true;
                break;
            }
        }
        if (!wrapped && n_pkts > 0) {
            uint64_t anc0 = sorted_anc[0].nic_ticks;
            for (size_t i = 0; i < n_pkts; i++) {
                uint64_t v = pkt_t0s[i];
                uint64_t abs_raw = (v >= anc0) ? (v - anc0) : (anc0 - v);
                int64_t md = mod_signed_diff(v, anc0, bits);
                uint64_t abs_md = (md >= 0) ? (uint64_t)md : (uint64_t)(-md);
                if (abs_raw > half && abs_md < (half / 4)) {
                    wrapped = true;
                    break;
                }
            }
        }
        if (wrapped) {
            free(sorted_anc);
            return bits;
        }
    }

    if (n_pkts > 0) {
        for (int wi = 0; wi < 3; wi++) {
            int bits = widths[wi];
            uint64_t limit = 1ULL << bits;
            if (max_pkt < limit && max_anc >= limit) {
                free(sorted_anc);
                return bits;
            }
        }
    }

    free(sorted_anc);
    return 64;
}

typedef struct {
    int width_bits;
    NicAnchor *anchors;
    size_t len;
} NicClockCalibrator;

static void nic_cal_init(NicClockCalibrator *cal, const NicAnchor *anchors, size_t n, int width_bits) {
    cal->width_bits = width_bits;
    cal->len = n;
    if (n == 0) { cal->anchors = NULL; return; }
    cal->anchors = (NicAnchor *)xmalloc(n * sizeof(NicAnchor));
    memcpy(cal->anchors, anchors, n * sizeof(NicAnchor));
    qsort(cal->anchors, n, sizeof(NicAnchor), cmp_nic_anchor);
}

static void nic_cal_free(NicClockCalibrator *cal) {
    free(cal->anchors);
    cal->anchors = NULL;
    cal->len = 0;
}

static bool nic_cal_convert(const NicClockCalibrator *cal, uint64_t t0_nic_raw, int64_t t1_mono_ns, int64_t *out_t0) {
    size_t n = cal->len;
    if (n < 2 || t0_nic_raw == 0) return false;

    size_t lo = 0, hi = n;
    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2;
        if (cal->anchors[mid].mono_ns <= t1_mono_ns) lo = mid + 1;
        else hi = mid;
    }
    size_t idx = (lo == 0) ? 0 : (lo - 1);
    if (idx >= n - 1) idx = n - 2;

    int64_t m0 = cal->anchors[idx].mono_ns;
    uint64_t c0 = cal->anchors[idx].nic_ticks;
    int64_t m1 = cal->anchors[idx + 1].mono_ns;
    uint64_t c1 = cal->anchors[idx + 1].nic_ticks;
    int64_t dt_ns = m1 - m0;
    if (dt_ns <= 0) return false;

    int64_t d_ticks = mod_signed_diff(c1, c0, cal->width_bits);
    if (d_ticks <= 0) return false;

    int64_t d0 = (t1_mono_ns >= m0) ? (t1_mono_ns - m0) : (m0 - t1_mono_ns);
    int64_t d1 = (t1_mono_ns >= m1) ? (t1_mono_ns - m1) : (m1 - t1_mono_ns);
    int64_t ref_m = (d0 <= d1) ? m0 : m1;
    uint64_t ref_c = (d0 <= d1) ? c0 : c1;

    int64_t delta_ticks = mod_signed_diff(t0_nic_raw, ref_c, cal->width_bits);
    int64_t t0_mono = ref_m + div_round_half_even_i128((__int128)delta_ticks * (__int128)dt_ns, (__int128)d_ticks);
    int64_t diff = t1_mono_ns - t0_mono;
    if (diff < 0 || diff > MAX_T0_SANITY_NS) return false;
    *out_t0 = t0_mono;
    return true;
}

typedef struct {
    int64_t *phcs;
    int64_t *monos;
    size_t len;
} PhcCalibrator;

static int cmp_phc_sample(const void *a, const void *b) {
    const PhcSample *x = (const PhcSample *)a;
    const PhcSample *y = (const PhcSample *)b;
    if (x->phc_ns < y->phc_ns) return -1;
    if (x->phc_ns > y->phc_ns) return 1;
    return 0;
}

static void phc_cal_init(PhcCalibrator *cal, const PhcSample *samples, size_t n) {
    memset(cal, 0, sizeof(*cal));
    if (n == 0) return;
    PhcSample *ss = (PhcSample *)xmalloc(n * sizeof(PhcSample));
    memcpy(ss, samples, n * sizeof(PhcSample));
    qsort(ss, n, sizeof(PhcSample), cmp_phc_sample);

    cal->phcs = (int64_t *)xmalloc(n * sizeof(int64_t));
    cal->monos = (int64_t *)xmalloc(n * sizeof(int64_t));
    size_t nf = 0;
    for (size_t i = 0; i < n; i++) {
        if (nf == 0 || (ss[i].phc_ns > cal->phcs[nf - 1] && ss[i].mono_ns > cal->monos[nf - 1])) {
            cal->phcs[nf] = ss[i].phc_ns;
            cal->monos[nf] = ss[i].mono_ns;
            nf++;
        }
    }
    cal->len = nf;
    free(ss);
}

static void phc_cal_free(PhcCalibrator *cal) {
    free(cal->phcs);
    free(cal->monos);
    memset(cal, 0, sizeof(*cal));
}

static bool phc_cal_convert(const PhcCalibrator *cal, int64_t t0_phc_ns, int64_t t_ref_mono_ns, int64_t *out_t0) {
    size_t n = cal->len;
    if (n == 0 || t0_phc_ns == 0) return false;
    int64_t t0_mono;
    if (n >= 2) {
        size_t lo = 0, hi = n;
        while (lo < hi) {
            size_t mid = lo + (hi - lo) / 2;
            if (cal->phcs[mid] <= t0_phc_ns) lo = mid + 1;
            else hi = mid;
        }
        size_t idx = (lo == 0) ? 0 : (lo - 1);
        if (idx >= n - 1) idx = n - 2;
        int64_t p0 = cal->phcs[idx], p1 = cal->phcs[idx + 1];
        int64_t m0 = cal->monos[idx], m1 = cal->monos[idx + 1];
        __int128 dp = (__int128)t0_phc_ns - (__int128)p0;
        t0_mono = m0 + div_round_half_even_i128(dp * (__int128)(m1 - m0), (__int128)(p1 - p0));
    } else {
        t0_mono = cal->monos[0] + (t0_phc_ns - cal->phcs[0]);
    }
    int64_t diff = t_ref_mono_ns - t0_mono;
    if (diff < 0 || diff > MAX_T0_SANITY_NS) return false;
    *out_t0 = t0_mono;
    return true;
}

/* Least-squares line y = my + b * (x - mx) over small integer deltas. Plain double operations in
 * join.py's lsq_line order (the build is ISO C: no FMA contraction), so both joiners agree bit for bit. */
static void lsq_line(const int64_t *xs, const int64_t *ys, size_t n, double *mx, double *my, double *b) {
    double sx = 0.0, sy = 0.0;
    for (size_t i = 0; i < n; i++) {
        sx += (double)xs[i];
        sy += (double)ys[i];
    }
    *mx = sx / (double)n;
    *my = sy / (double)n;
    double sxx = 0.0, sxy = 0.0;
    for (size_t i = 0; i < n; i++) {
        double dx = (double)xs[i] - *mx;
        sxx += dx * dx;
        sxy += dx * ((double)ys[i] - *my);
    }
    *b = sxy / sxx;
}

static double lsq_max_residual(const int64_t *xs, const int64_t *ys, size_t n, double mx, double my, double b) {
    double worst = 0.0;
    for (size_t i = 0; i < n; i++) {
        double r = fabs((double)ys[i] - (my + b * ((double)xs[i] - mx)));
        if (r > worst) worst = r;
    }
    return worst;
}

/* Linux PHC ns -> RDTSC over one TSC-domain ring's SB_CLOCK_SYNC_HAS_PHC_NS anchors (nic_clk_ticks =
 * PHC ns, rdtsc_hi = TSC at the PHC sample's midpoint). Two anchors: the exact line through both.
 * Three or more: a least-squares line. Fewer than two: none (join.py's PhcTscCalibrator). */
typedef struct {
    uint64_t phc_ns;
    uint64_t tsc;
} PhcTscAnchor;
VEC_DEFINE(PhcTscAnchorVec, PhcTscAnchor)

typedef struct {
    PhcTscAnchor *anchors;
    size_t len;
    bool has_fit;
    double mx, my, b;
    bool has_residual;
    int64_t residual_ns;
} PhcTscCalibrator;

static int cmp_phc_tsc_anchor(const void *a, const void *b) {
    const PhcTscAnchor *x = (const PhcTscAnchor *)a;
    const PhcTscAnchor *y = (const PhcTscAnchor *)b;
    if (x->phc_ns != y->phc_ns) return (x->phc_ns > y->phc_ns) - (x->phc_ns < y->phc_ns);
    return (x->tsc > y->tsc) - (x->tsc < y->tsc);
}

static void phc_tsc_cal_init(PhcTscCalibrator *cal, const PhcTscAnchor *anchors, size_t n) {
    memset(cal, 0, sizeof(*cal));
    if (n == 0) return;
    PhcTscAnchor *s = (PhcTscAnchor *)xmalloc(n * sizeof(PhcTscAnchor));
    memcpy(s, anchors, n * sizeof(PhcTscAnchor));
    qsort(s, n, sizeof(PhcTscAnchor), cmp_phc_tsc_anchor);
    size_t nf = 0;
    for (size_t i = 0; i < n; i++) {
        if (nf == 0 || (s[i].phc_ns > s[nf - 1].phc_ns && s[i].tsc > s[nf - 1].tsc)) s[nf++] = s[i];
    }
    cal->anchors = s;
    cal->len = nf;
    if (nf < 2) return;
    cal->has_residual = true;
    if (nf == 2) return;
    int64_t *xs = (int64_t *)xmalloc(nf * sizeof(int64_t));
    int64_t *ys = (int64_t *)xmalloc(nf * sizeof(int64_t));
    for (size_t i = 0; i < nf; i++) {
        xs[i] = (int64_t)(s[i].phc_ns - s[0].phc_ns);
        ys[i] = (int64_t)(s[i].tsc - s[0].tsc);
    }
    lsq_line(xs, ys, nf, &cal->mx, &cal->my, &cal->b);
    cal->has_fit = true;
    /* residual in TSC ticks, over the slope (ticks per PHC ns) to ns */
    cal->residual_ns = (int64_t)rint(lsq_max_residual(xs, ys, nf, cal->mx, cal->my, cal->b) / cal->b);
    free(xs);
    free(ys);
}

static void phc_tsc_cal_free(PhcTscCalibrator *cal) {
    free(cal->anchors);
    memset(cal, 0, sizeof(*cal));
}

static bool phc_tsc_cal_to_tsc_x2(const PhcTscCalibrator *cal, uint64_t phc_ns, __int128 *out_tsc_x2) {
    if (cal->len < 2) return false;
    __int128 x = (__int128)phc_ns - (__int128)cal->anchors[0].phc_ns;
    __int128 tsc0_x2 = 2 * (__int128)cal->anchors[0].tsc;
    if (!cal->has_fit) {
        __int128 dtsc = (__int128)cal->anchors[1].tsc - (__int128)cal->anchors[0].tsc;
        __int128 dphc = (__int128)cal->anchors[1].phc_ns - (__int128)cal->anchors[0].phc_ns;
        *out_tsc_x2 = tsc0_x2 + div_round_half_even_i128(2 * x * dtsc, dphc);
    } else {
        *out_tsc_x2 = tsc0_x2 + (__int128)rint(2.0 * (cal->my + cal->b * ((double)x - cal->mx)));
    }
    return true;
}

/* Largest deviation (ns) of a port's NIC-tick anchors from one least-squares line; false below 2 anchors. */
static bool nic_cal_fit_residual_ns(const NicClockCalibrator *cal, int64_t *out) {
    size_t n = cal->len;
    if (n < 2) return false;
    if (n == 2) { *out = 0; return true; }
    int64_t *xs = (int64_t *)xmalloc(n * sizeof(int64_t));
    int64_t *ys = (int64_t *)xmalloc(n * sizeof(int64_t));
    xs[0] = 0;
    ys[0] = 0;
    int64_t xmin = 0, xmax = 0;
    for (size_t i = 1; i < n; i++) {
        xs[i] = xs[i - 1] + mod_signed_diff(cal->anchors[i].nic_ticks, cal->anchors[i - 1].nic_ticks, cal->width_bits);
        ys[i] = cal->anchors[i].mono_ns - cal->anchors[0].mono_ns;
        if (xs[i] < xmin) xmin = xs[i];
        if (xs[i] > xmax) xmax = xs[i];
    }
    bool ok = xmin != xmax;
    if (ok) {
        double mx, my, b;
        lsq_line(xs, ys, n, &mx, &my, &b);
        *out = (int64_t)rint(lsq_max_residual(xs, ys, n, mx, my, b));
    }
    free(xs);
    free(ys);
    return ok;
}

/* ============================================================================
 * CONN_ISN Lookup Hash Table & Flat CSR PacketIndex
 * ============================================================================ */

/* A CONN_ISN record under its 4-tuple (srv_ip 0 in a 3-tuple map), stamp in CLOCK_MONOTONIC ns */
typedef struct {
    uint32_t cli_ip;
    uint32_t srv_ip;
    uint16_t cli_port;
    uint16_t srv_port;
    uint8_t prio;
    int64_t mono_ns;
    uint32_t base_seq;
} IsnEntry;
VEC_DEFINE(IsnEntryVec, IsnEntry)

/* A key's connection instances, inst[first .. first + n) by first stamp: a 4-tuple a closed connection freed
 * may carry a later one */
typedef struct {
    uint32_t cli_ip;
    uint32_t srv_ip;
    uint16_t cli_port;
    uint16_t srv_port;
    uint8_t prio;
    uint32_t first;
    uint32_t n;
} IsnSlot;

typedef struct {
    int64_t mono_ns;
    uint32_t base_seq;
} IsnInst;

typedef struct {
    IsnSlot *slots;
    size_t cap;
    size_t len;
    IsnInst *inst;
} IsnMap;

static void isn_map_free(IsnMap *m) {
    free(m->slots);
    free(m->inst);
    m->slots = NULL;
    m->inst = NULL;
    m->cap = m->len = 0;
}

static inline uint64_t hash_conn_key(uint32_t cli_ip, uint16_t cli_port, uint32_t srv_ip, uint16_t srv_port) {
    uint64_t a = ((uint64_t)cli_ip << 32) | (uint64_t)srv_ip;
    uint64_t b = ((uint64_t)cli_port << 16) | (uint64_t)srv_port;
    return hash_2u64(a, b);
}

/* By key, then priority (highest first), stamp and base sequence number */
static int cmp_isn_entry(const void *a, const void *b) {
    const IsnEntry *x = (const IsnEntry *)a, *y = (const IsnEntry *)b;
    if (x->cli_ip != y->cli_ip) return x->cli_ip < y->cli_ip ? -1 : 1;
    if (x->cli_port != y->cli_port) return x->cli_port < y->cli_port ? -1 : 1;
    if (x->srv_ip != y->srv_ip) return x->srv_ip < y->srv_ip ? -1 : 1;
    if (x->srv_port != y->srv_port) return x->srv_port < y->srv_port ? -1 : 1;
    if (x->prio != y->prio) return x->prio > y->prio ? -1 : 1;
    if (x->mono_ns != y->mono_ns) return x->mono_ns < y->mono_ns ? -1 : 1;
    if (x->base_seq != y->base_seq) return x->base_seq < y->base_seq ? -1 : 1;
    return 0;
}

/*
 * join.py's isn_map_put() and isn_map_finish(): each key's records of its highest priority, by stamp, as
 * connection instances. A run of records of one ISN (a retransmitted SYN, a handshake recorded twice) is one
 * instance, at its first stamp. Exits 1 on two ISNs of one key at one stamp: neither connection comes first.
 * Sorts e.
 */
static void isn_map_build(IsnMap *m, IsnEntryVec *e) {
    size_t c = 64;
    while (c < e->len * 2) c *= 2;
    m->slots = (IsnSlot *)xcalloc(c, sizeof(IsnSlot));
    m->cap = c;
    m->len = 0;
    m->inst = (IsnInst *)xmalloc((e->len ? e->len : 1) * sizeof(IsnInst));
    if (e->len) qsort(e->data, e->len, sizeof(IsnEntry), cmp_isn_entry);
    uint32_t n_inst = 0;
    for (size_t i = 0; i < e->len;) {
        const IsnEntry *k = &e->data[i];
        size_t j = i;
        uint32_t first = n_inst;
        for (; j < e->len; j++) {
            const IsnEntry *r = &e->data[j];
            if (r->cli_ip != k->cli_ip || r->cli_port != k->cli_port || r->srv_ip != k->srv_ip ||
                r->srv_port != k->srv_port)
                break;
            if (r->prio != k->prio) continue;
            if (j > i && r->mono_ns == r[-1].mono_ns && r->base_seq != r[-1].base_seq) {
                fprintf(stderr, "ERROR: CONN_ISN: %08x:%u -> %08x:%u carries base sequence numbers %u and %u at one "
                        "stamp %" PRId64 "\n", r->cli_ip, r->cli_port, r->srv_ip, r->srv_port, r[-1].base_seq,
                        r->base_seq, r->mono_ns);
                exit(1);
            }
            if (n_inst > first && m->inst[n_inst - 1].base_seq == r->base_seq) continue;
            m->inst[n_inst++] = (IsnInst){r->mono_ns, r->base_seq};
        }
        size_t h = (size_t)(hash_conn_key(k->cli_ip, k->cli_port, k->srv_ip, k->srv_port) & (m->cap - 1));
        while (m->slots[h].prio != 0) h = (h + 1) & (m->cap - 1);
        m->slots[h] = (IsnSlot){k->cli_ip, k->srv_ip, k->cli_port, k->srv_port, k->prio, first, n_inst - first};
        m->len++;
        i = j;
    }
}

static const IsnSlot *isn_map_slot(const IsnMap *m, uint32_t cli_ip, uint16_t cli_port, uint32_t srv_ip, uint16_t srv_port) {
    if (m->cap == 0) return NULL;
    size_t h = (size_t)(hash_conn_key(cli_ip, cli_port, srv_ip, srv_port) & (m->cap - 1));
    while (m->slots[h].prio != 0) {
        if (m->slots[h].cli_ip == cli_ip && m->slots[h].cli_port == cli_port &&
            m->slots[h].srv_ip == srv_ip && m->slots[h].srv_port == srv_port)
            return &m->slots[h];
        h = (h + 1) & (m->cap - 1);
    }
    return NULL;
}

/* The base sequence number of the connection instance on the key whose CONN_ISN record is the latest at or
 * before t */
static bool isn_map_get(const IsnMap *m, uint32_t cli_ip, uint16_t cli_port, uint32_t srv_ip, uint16_t srv_port, int64_t t, uint32_t *out_base) {
    const IsnSlot *s = isn_map_slot(m, cli_ip, cli_port, srv_ip, srv_port);
    if (!s) return false;
    const IsnInst *in = &m->inst[s->first];
    size_t lo = 0, hi = s->n; /* the first instance after t */
    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2;
        if (in[mid].mono_ns <= t) lo = mid + 1;
        else hi = mid;
    }
    if (lo == 0) return false;
    *out_base = in[lo - 1].base_seq;
    return true;
}

static inline bool seq_in_packet(uint32_t target_seq, uint32_t pkt_seq, uint32_t payload_len) {
    if (payload_len == 0) return false;
    return (uint32_t)(target_seq - pkt_seq) < payload_len;
}

/* Fast single-pass L3-resident chained PacketIndex for end4 + lazy fallback
 * for end3, ts4, ts3 (only built on first end4 miss or srv_ip == 0 query).
 */
typedef struct {
    uint32_t cli_ip;
    uint32_t srv_ip;
    uint16_t cli_port;
    uint16_t srv_port;
    uint32_t start;
    uint32_t count;
    uint32_t max_len;   /* longest payload of the connection's segments */
    uint8_t cov_all;    /* every ring of the connection's segments dropped records */
    int64_t cov_cut;    /* then the latest coverage end of those rings */
} ConnTsSlot;

/* A segment's sequence number and its position in its connection's time-sorted list */
typedef struct { uint32_t seq; uint32_t pos; } SeqPos;

typedef struct {
    const PktRec *pkts;
    size_t n_pkts;
    size_t valid;
    /* Eager single-pass 4-tuple end_seq hash chain */
    uint32_t *end4_head;
    uint32_t *end4_next;
    size_t end4_cap;
    /* Lazy fallback tables (end3, ts4, ts3) */
    bool fallback_built;
    uint32_t *end3_head;
    uint32_t *end3_next;
    size_t end3_cap;
    ConnTsSlot *ts4_ht; size_t ts4_cap; uint32_t *ts4_ids; int64_t *ts4_ts;
    ConnTsSlot *ts3_ht; size_t ts3_cap; uint32_t *ts3_ids; int64_t *ts3_ts;
    /* Per connection, laid out as ts4_ids / ts3_ids: its segments sorted by sequence number */
    SeqPos *ts4_seq; SeqPos *ts3_seq;
    /* Coverage end of each ring that dropped records (cov_has[ring]); set before the first lookup */
    const int64_t *cov_end; const uint8_t *cov_has;
    uint8_t cov_all_any; int64_t cov_cut_any;  /* as ConnTsSlot's, over every ring of the index */
} PacketIndex;

static inline uint64_t hash_end_key(uint32_t cli_ip, uint16_t cli_port, uint32_t srv_ip, uint16_t srv_port, uint32_t end_seq) {
    return hash_2u64(hash_conn_key(cli_ip, cli_port, srv_ip, srv_port), (uint64_t)end_seq);
}

typedef struct { int64_t ts; uint32_t idx; } TsIdxPair;
static int cmp_ts_idx_pair(const void *a, const void *b) {
    const TsIdxPair *x = (const TsIdxPair *)a;
    const TsIdxPair *y = (const TsIdxPair *)b;
    if (x->ts < y->ts) return -1;
    if (x->ts > y->ts) return 1;
    if (x->idx < y->idx) return -1;
    if (x->idx > y->idx) return 1;
    return 0;
}

static void pkt_index_build(PacketIndex *ix, const PktRec *pkts, size_t n_pkts) {
    memset(ix, 0, sizeof(*ix));
    ix->pkts = pkts;
    ix->n_pkts = n_pkts;
    if (n_pkts == 0) return;

    size_t cap = 64;
    while (cap < n_pkts * 2) cap *= 2;
    ix->end4_cap = cap;
    ix->end4_head = (uint32_t *)xcalloc(cap, sizeof(uint32_t));
    ix->end4_next = (uint32_t *)xmalloc(n_pkts * sizeof(uint32_t));

    size_t valid = 0;
    size_t mask = cap - 1;
    for (size_t i = 0; i < n_pkts; i++) {
        const PktRec *p = &pkts[i];
        if (p->payload_len == 0) {
            ix->end4_next[i] = 0;
            continue;
        }
        valid++;
        uint32_t eseq = p->tcp_seq + p->payload_len;
        size_t h4 = (size_t)(hash_end_key(p->cli_ip, p->cli_port, p->srv_ip, p->srv_port, eseq) & mask);
        ix->end4_next[i] = ix->end4_head[h4];
        ix->end4_head[h4] = (uint32_t)(i + 1);
    }
    ix->valid = valid;
}

static void pkt_cov_add(const PacketIndex *ix, uint32_t ring_idx, uint8_t *all, int64_t *cut) {
    if (!ix->cov_has[ring_idx]) {
        *all = 0;
    } else if (ix->cov_end[ring_idx] > *cut) {
        *cut = ix->cov_end[ring_idx];
    }
}

static int cmp_seq_pos(const void *a, const void *b) {
    const SeqPos *x = (const SeqPos *)a;
    const SeqPos *y = (const SeqPos *)b;
    if (x->seq != y->seq) return x->seq < y->seq ? -1 : 1;
    return x->pos < y->pos ? -1 : (x->pos > y->pos);
}

/* Each connection's segments sorted by sequence number, its longest payload and its rings' coverage */
static void pkt_index_seq_slots(const PacketIndex *ix, ConnTsSlot *ht, size_t cap, const uint32_t *ids, SeqPos *seq) {
    for (size_t i = 0; i < cap; i++) {
        ConnTsSlot *s = &ht[i];
        if (!s->count) continue;
        s->max_len = 0;
        s->cov_all = 1;
        s->cov_cut = INT64_MIN;
        for (uint32_t k = 0; k < s->count; k++) {
            const PktRec *p = &ix->pkts[ids[s->start + k]];
            seq[s->start + k] = (SeqPos){p->tcp_seq, k};
            if (p->payload_len > s->max_len) s->max_len = p->payload_len;
            pkt_cov_add(ix, p->ring_idx, &s->cov_all, &s->cov_cut);
        }
        if (s->count > 1) qsort(seq + s->start, s->count, sizeof(SeqPos), cmp_seq_pos);
    }
}

static uint32_t seq_lower_bound(const SeqPos *a, uint32_t n, uint32_t seq) {
    uint32_t lo = 0, hi = n;
    while (lo < hi) {
        uint32_t mid = lo + (hi - lo) / 2;
        if (a[mid].seq < seq) lo = mid + 1;
        else hi = mid;
    }
    return lo;
}

static int cmp_u32(const void *a, const void *b) {
    uint32_t x = *(const uint32_t *)a, y = *(const uint32_t *)b;
    return x < y ? -1 : (x > y);
}

static const ConnTsSlot *pkt_find_ts4(const PacketIndex *ix, uint32_t cli_ip, uint16_t cli_port, uint32_t srv_ip, uint16_t srv_port);
static const ConnTsSlot *pkt_find_ts3(const PacketIndex *ix, uint32_t cli_ip, uint16_t cli_port, uint16_t srv_port);

static void pkt_index_ensure_fallback(PacketIndex *ix) {
    if (ix->fallback_built || ix->valid == 0) return;
    ix->fallback_built = true;

    const PktRec *pkts = ix->pkts;
    size_t n_pkts = ix->n_pkts;
    size_t valid = ix->valid;

    ix->end3_cap = ix->end4_cap;
    ix->end3_head = (uint32_t *)xcalloc(ix->end3_cap, sizeof(uint32_t));
    ix->end3_next = (uint32_t *)xmalloc(n_pkts * sizeof(uint32_t));

    size_t ts_cap = 64;
    while (ts_cap < (valid < 65536 ? valid : 65536) * 2) ts_cap *= 2;
    ix->ts4_ht = (ConnTsSlot *)xcalloc(ts_cap, sizeof(ConnTsSlot));
    ix->ts4_cap = ts_cap;
    size_t ts4_used = 0;
    ix->ts3_ht = (ConnTsSlot *)xcalloc(ts_cap, sizeof(ConnTsSlot));
    ix->ts3_cap = ts_cap;
    size_t ts3_used = 0;

    size_t mask3 = ix->end3_cap - 1;
    for (size_t i = 0; i < n_pkts; i++) {
        const PktRec *p = &pkts[i];
        if (p->payload_len == 0) { ix->end3_next[i] = 0; continue; }
        uint32_t eseq = p->tcp_seq + p->payload_len;
        size_t h3 = (size_t)(hash_end_key(p->cli_ip, p->cli_port, 0, p->srv_port, eseq) & mask3);
        ix->end3_next[i] = ix->end3_head[h3];
        ix->end3_head[h3] = (uint32_t)(i + 1);

        if (ts4_used * 2 >= ix->ts4_cap) {
            size_t nc = ix->ts4_cap * 2;
            ConnTsSlot *ns = (ConnTsSlot *)xcalloc(nc, sizeof(ConnTsSlot));
            for (size_t k = 0; k < ix->ts4_cap; k++) {
                if (ix->ts4_ht[k].count) {
                    size_t nh = (size_t)(hash_conn_key(ix->ts4_ht[k].cli_ip, ix->ts4_ht[k].cli_port, ix->ts4_ht[k].srv_ip, ix->ts4_ht[k].srv_port) & (nc - 1));
                    while (ns[nh].count) nh = (nh + 1) & (nc - 1);
                    ns[nh] = ix->ts4_ht[k];
                }
            }
            free(ix->ts4_ht);
            ix->ts4_ht = ns;
            ix->ts4_cap = nc;
        }
        size_t th4 = (size_t)(hash_conn_key(p->cli_ip, p->cli_port, p->srv_ip, p->srv_port) & (ix->ts4_cap - 1));
        while (ix->ts4_ht[th4].count) {
            ConnTsSlot *s = &ix->ts4_ht[th4];
            if (s->cli_ip == p->cli_ip && s->cli_port == p->cli_port && s->srv_ip == p->srv_ip && s->srv_port == p->srv_port) break;
            th4 = (th4 + 1) & (ix->ts4_cap - 1);
        }
        if (ix->ts4_ht[th4].count == 0) {
            ix->ts4_ht[th4] = (ConnTsSlot){p->cli_ip, p->srv_ip, p->cli_port, p->srv_port, 0, 1, 0, 0, 0};
            ts4_used++;
        } else {
            ix->ts4_ht[th4].count++;
        }

        if (ts3_used * 2 >= ix->ts3_cap) {
            size_t nc = ix->ts3_cap * 2;
            ConnTsSlot *ns = (ConnTsSlot *)xcalloc(nc, sizeof(ConnTsSlot));
            for (size_t k = 0; k < ix->ts3_cap; k++) {
                if (ix->ts3_ht[k].count) {
                    size_t nh = (size_t)(hash_conn_key(ix->ts3_ht[k].cli_ip, ix->ts3_ht[k].cli_port, 0, ix->ts3_ht[k].srv_port) & (nc - 1));
                    while (ns[nh].count) nh = (nh + 1) & (nc - 1);
                    ns[nh] = ix->ts3_ht[k];
                }
            }
            free(ix->ts3_ht);
            ix->ts3_ht = ns;
            ix->ts3_cap = nc;
        }
        size_t th3 = (size_t)(hash_conn_key(p->cli_ip, p->cli_port, 0, p->srv_port) & (ix->ts3_cap - 1));
        while (ix->ts3_ht[th3].count) {
            ConnTsSlot *s = &ix->ts3_ht[th3];
            if (s->cli_ip == p->cli_ip && s->cli_port == p->cli_port && s->srv_port == p->srv_port) break;
            th3 = (th3 + 1) & (ix->ts3_cap - 1);
        }
        if (ix->ts3_ht[th3].count == 0) {
            ix->ts3_ht[th3] = (ConnTsSlot){p->cli_ip, 0, p->cli_port, p->srv_port, 0, 1, 0, 0, 0};
            ts3_used++;
        } else {
            ix->ts3_ht[th3].count++;
        }
    }

    uint32_t toff4 = 0, toff3 = 0;
    for (size_t i = 0; i < ix->ts4_cap; i++) {
        if (ix->ts4_ht[i].count) { ix->ts4_ht[i].start = toff4; toff4 += ix->ts4_ht[i].count; ix->ts4_ht[i].count = 0; }
    }
    for (size_t i = 0; i < ix->ts3_cap; i++) {
        if (ix->ts3_ht[i].count) { ix->ts3_ht[i].start = toff3; toff3 += ix->ts3_ht[i].count; ix->ts3_ht[i].count = 0; }
    }
    TsIdxPair *tmp4 = (TsIdxPair *)xmalloc(valid * sizeof(TsIdxPair));
    TsIdxPair *tmp3 = (TsIdxPair *)xmalloc(valid * sizeof(TsIdxPair));
    for (size_t i = 0; i < n_pkts; i++) {
        const PktRec *p = &pkts[i];
        if (p->payload_len == 0) continue;
        size_t th4 = (size_t)(hash_conn_key(p->cli_ip, p->cli_port, p->srv_ip, p->srv_port) & (ix->ts4_cap - 1));
        while (!(ix->ts4_ht[th4].cli_ip == p->cli_ip && ix->ts4_ht[th4].cli_port == p->cli_port &&
                 ix->ts4_ht[th4].srv_ip == p->srv_ip && ix->ts4_ht[th4].srv_port == p->srv_port)) {
            th4 = (th4 + 1) & (ix->ts4_cap - 1);
        }
        tmp4[ix->ts4_ht[th4].start + ix->ts4_ht[th4].count++] = (TsIdxPair){p->t2_or_t6_mono_ns, (uint32_t)i};

        size_t th3 = (size_t)(hash_conn_key(p->cli_ip, p->cli_port, 0, p->srv_port) & (ix->ts3_cap - 1));
        while (!(ix->ts3_ht[th3].cli_ip == p->cli_ip && ix->ts3_ht[th3].cli_port == p->cli_port &&
                 ix->ts3_ht[th3].srv_port == p->srv_port)) {
            th3 = (th3 + 1) & (ix->ts3_cap - 1);
        }
        tmp3[ix->ts3_ht[th3].start + ix->ts3_ht[th3].count++] = (TsIdxPair){p->t2_or_t6_mono_ns, (uint32_t)i};
    }

    ix->ts4_ids = (uint32_t *)xmalloc(valid * sizeof(uint32_t));
    ix->ts4_ts  = (int64_t *)xmalloc(valid * sizeof(int64_t));
    for (size_t i = 0; i < ix->ts4_cap; i++) {
        if (ix->ts4_ht[i].count) {
            uint32_t st = ix->ts4_ht[i].start, cnt = ix->ts4_ht[i].count;
            if (cnt > 1) qsort(tmp4 + st, cnt, sizeof(TsIdxPair), cmp_ts_idx_pair);
            for (uint32_t k = 0; k < cnt; k++) {
                ix->ts4_ts[st + k] = tmp4[st + k].ts;
                ix->ts4_ids[st + k] = tmp4[st + k].idx;
            }
        }
    }
    ix->ts3_ids = (uint32_t *)xmalloc(valid * sizeof(uint32_t));
    ix->ts3_ts  = (int64_t *)xmalloc(valid * sizeof(int64_t));
    for (size_t i = 0; i < ix->ts3_cap; i++) {
        if (ix->ts3_ht[i].count) {
            uint32_t st = ix->ts3_ht[i].start, cnt = ix->ts3_ht[i].count;
            if (cnt > 1) qsort(tmp3 + st, cnt, sizeof(TsIdxPair), cmp_ts_idx_pair);
            for (uint32_t k = 0; k < cnt; k++) {
                ix->ts3_ts[st + k] = tmp3[st + k].ts;
                ix->ts3_ids[st + k] = tmp3[st + k].idx;
            }
        }
    }
    free(tmp4);
    free(tmp3);

    ix->ts4_seq = (SeqPos *)xmalloc(valid * sizeof(SeqPos));
    ix->ts3_seq = (SeqPos *)xmalloc(valid * sizeof(SeqPos));
    pkt_index_seq_slots(ix, ix->ts4_ht, ix->ts4_cap, ix->ts4_ids, ix->ts4_seq);
    pkt_index_seq_slots(ix, ix->ts3_ht, ix->ts3_cap, ix->ts3_ids, ix->ts3_seq);
    ix->cov_all_any = 1;
    ix->cov_cut_any = INT64_MIN;
    for (size_t i = 0; i < n_pkts; i++) {
        const PktRec *p = &pkts[i];
        if (p->payload_len == 0) continue;
        pkt_cov_add(ix, p->ring_idx, &ix->cov_all_any, &ix->cov_cut_any);
    }
}

/* Whether a segment of this connection at ref_ts cannot be on the rings: every ring the connection's
 * segments came from (any ring of the index, for a connection without one) dropped records, and ref_ts is
 * after the last record of each. A ring that did not fill keeps the connection's later segments. */
static bool pkt_index_beyond_coverage(PacketIndex *ix, uint32_t cli_ip, uint16_t cli_port, uint32_t srv_ip,
                                      uint16_t srv_port, int64_t ref_ts) {
    if (ix->valid == 0) return false;
    pkt_index_ensure_fallback(ix);
    const ConnTsSlot *s = (srv_ip != 0) ? pkt_find_ts4(ix, cli_ip, cli_port, srv_ip, srv_port) : NULL;
    if (s == NULL) s = pkt_find_ts3(ix, cli_ip, cli_port, srv_port);
    if (s == NULL) return ix->cov_all_any && ref_ts > ix->cov_cut_any;
    return s->cov_all && ref_ts > s->cov_cut;
}

static void pkt_index_free(PacketIndex *ix) {
    free(ix->end4_head); free(ix->end4_next);
    free(ix->end3_head); free(ix->end3_next);
    free(ix->ts4_ht);  free(ix->ts4_ids); free(ix->ts4_ts);
    free(ix->ts3_ht);  free(ix->ts3_ids); free(ix->ts3_ts);
    free(ix->ts4_seq); free(ix->ts3_seq);
    memset(ix, 0, sizeof(*ix));
}

static const PktRec *pkt_pick_closest(const PktRec *pkts, const uint32_t *ids, uint32_t cnt, int64_t ref_ts, bool prefer_before) {
    if (cnt == 0) return NULL;
    if (cnt == 1) return &pkts[ids[0]];
    bool any_pref = false;
    for (uint32_t i = 0; i < cnt; i++) {
        int64_t ts = pkts[ids[i]].t2_or_t6_mono_ns;
        if (prefer_before ? (ts <= ref_ts + 500000LL) : (ts >= ref_ts - 500000LL)) {
            any_pref = true;
            break;
        }
    }
    const PktRec *best = NULL;
    int64_t best_d = INT64_MAX;
    for (uint32_t i = 0; i < cnt; i++) {
        const PktRec *p = &pkts[ids[i]];
        int64_t ts = p->t2_or_t6_mono_ns;
        if (any_pref) {
            bool ok = prefer_before ? (ts <= ref_ts + 500000LL) : (ts >= ref_ts - 500000LL);
            if (!ok) continue;
        }
        int64_t d = (ts >= ref_ts) ? (ts - ref_ts) : (ref_ts - ts);
        if (d < best_d) {
            best_d = d;
            best = p;
        }
    }
    return best;
}

static const ConnTsSlot *pkt_find_ts4(const PacketIndex *ix, uint32_t cli_ip, uint16_t cli_port, uint32_t srv_ip, uint16_t srv_port) {
    if (ix->ts4_cap == 0) return NULL;
    size_t h = (size_t)(hash_conn_key(cli_ip, cli_port, srv_ip, srv_port) & (ix->ts4_cap - 1));
    while (ix->ts4_ht[h].count) {
        const ConnTsSlot *s = &ix->ts4_ht[h];
        if (s->cli_ip == cli_ip && s->cli_port == cli_port && s->srv_ip == srv_ip && s->srv_port == srv_port) return s;
        h = (h + 1) & (ix->ts4_cap - 1);
    }
    return NULL;
}

static const ConnTsSlot *pkt_find_ts3(const PacketIndex *ix, uint32_t cli_ip, uint16_t cli_port, uint16_t srv_port) {
    if (ix->ts3_cap == 0) return NULL;
    size_t h = (size_t)(hash_conn_key(cli_ip, cli_port, 0, srv_port) & (ix->ts3_cap - 1));
    while (ix->ts3_ht[h].count) {
        const ConnTsSlot *s = &ix->ts3_ht[h];
        if (s->cli_ip == cli_ip && s->cli_port == cli_port && s->srv_port == srv_port) return s;
        h = (h + 1) & (ix->ts3_cap - 1);
    }
    return NULL;
}

static inline const PktRec *pkt_index_find_end4_fast(
    const PacketIndex *ix, size_t h4,
    uint32_t cli_ip, uint16_t cli_port, uint32_t srv_ip, uint16_t srv_port,
    uint32_t end_seq, int64_t ref_ts, bool prefer_before
) {
    uint32_t cur = ix->end4_head[h4];
    if (cur == 0) return NULL;
    uint32_t idx0 = cur - 1;
    uint32_t next0 = ix->end4_next[idx0];
    if (next0 == 0) {
        const PktRec *p = &ix->pkts[idx0];
        if (p->cli_ip == cli_ip && p->cli_port == cli_port &&
            p->srv_ip == srv_ip && p->srv_port == srv_port &&
            (uint32_t)(p->tcp_seq + p->payload_len) == end_seq) {
            return p;
        }
        return NULL;
    }
    uint32_t cbuf[32];
    uint32_t n_c = 0;
    while (cur != 0) {
        uint32_t idx = cur - 1;
        const PktRec *p = &ix->pkts[idx];
        if (p->cli_ip == cli_ip && p->cli_port == cli_port &&
            p->srv_ip == srv_ip && p->srv_port == srv_port &&
            (uint32_t)(p->tcp_seq + p->payload_len) == end_seq) {
            if (n_c < 32) cbuf[n_c++] = idx;
            else return NULL; /* rare >32 collisions: let serial fallback handle */
        }
        cur = ix->end4_next[idx];
    }
    if (n_c == 0) return NULL;
    if (n_c == 1) return &ix->pkts[cbuf[0]];
    for (uint32_t a = 0, b = n_c - 1; a < b; a++, b--) {
        uint32_t t = cbuf[a]; cbuf[a] = cbuf[b]; cbuf[b] = t;
    }
    return pkt_pick_closest(ix->pkts, cbuf, n_c, ref_ts, prefer_before);
}

static const PktRec *pkt_index_find_covering(
    PacketIndex *ix,
    uint32_t cli_ip, uint16_t cli_port, uint32_t srv_ip, uint16_t srv_port,
    uint32_t end_seq, int64_t ref_ts, bool prefer_before
) {
    if (ix->valid == 0) return NULL;
    uint32_t target_seq = end_seq - 1U;

    /* Fast path: exact 4-tuple end_seq match in L3-resident chained hash table */
    if (srv_ip != 0) {
        size_t h4 = (size_t)(hash_end_key(cli_ip, cli_port, srv_ip, srv_port, end_seq) & (ix->end4_cap - 1));
        uint32_t cur = ix->end4_head[h4];
        if (cur != 0) {
            uint32_t cbuf[32];
            uint32_t n_c = 0;
            U32Vec overflow = {0};
            while (cur != 0) {
                uint32_t idx = cur - 1;
                const PktRec *p = &ix->pkts[idx];
                if (p->cli_ip == cli_ip && p->cli_port == cli_port &&
                    p->srv_ip == srv_ip && p->srv_port == srv_port &&
                    (uint32_t)(p->tcp_seq + p->payload_len) == end_seq) {
                    if (n_c < 32 && overflow.len == 0) {
                        cbuf[n_c++] = idx;
                    } else {
                        if (overflow.len == 0) {
                            U32Vec_reserve(&overflow, 64);
                            for (uint32_t k = 0; k < n_c; k++) U32Vec_push(&overflow, cbuf[k]);
                        }
                        U32Vec_push(&overflow, idx);
                    }
                }
                cur = ix->end4_next[idx];
            }
            if (overflow.len > 0) {
                for (size_t a = 0, b = overflow.len - 1; a < b; a++, b--) {
                    uint32_t t = overflow.data[a]; overflow.data[a] = overflow.data[b]; overflow.data[b] = t;
                }
                const PktRec *res = pkt_pick_closest(ix->pkts, overflow.data, (uint32_t)overflow.len, ref_ts, prefer_before);
                U32Vec_free(&overflow);
                return res;
            }
            if (n_c == 1) return &ix->pkts[cbuf[0]];
            if (n_c > 1) {
                for (uint32_t a = 0, b = n_c - 1; a < b; a++, b--) {
                    uint32_t t = cbuf[a]; cbuf[a] = cbuf[b]; cbuf[b] = t;
                }
                return pkt_pick_closest(ix->pkts, cbuf, n_c, ref_ts, prefer_before);
            }
        }
    }

    /* Lazy fallback: build end3, ts4, ts3 only when actually needed */
    pkt_index_ensure_fallback(ix);

    {
        size_t h3 = (size_t)(hash_end_key(cli_ip, cli_port, 0, srv_port, end_seq) & (ix->end3_cap - 1));
        uint32_t cur = ix->end3_head[h3];
        if (cur != 0 && (srv_ip == 0 || pkt_find_ts4(ix, cli_ip, cli_port, srv_ip, srv_port) == NULL)) {
            U32Vec c3 = {0};
            while (cur != 0) {
                uint32_t idx = cur - 1;
                const PktRec *p = &ix->pkts[idx];
                if (p->cli_ip == cli_ip && p->cli_port == cli_port &&
                    p->srv_port == srv_port && (uint32_t)(p->tcp_seq + p->payload_len) == end_seq) {
                    U32Vec_push(&c3, idx);
                }
                cur = ix->end3_next[idx];
            }
            if (c3.len > 0) {
                for (size_t a = 0, b = c3.len - 1; a < b; a++, b--) {
                    uint32_t t = c3.data[a]; c3.data[a] = c3.data[b]; c3.data[b] = t;
                }
                const PktRec *res = pkt_pick_closest(ix->pkts, c3.data, (uint32_t)c3.len, ref_ts, prefer_before);
                U32Vec_free(&c3);
                return res;
            }
            U32Vec_free(&c3);
        }
    }

    /* Fallback: covering segment search */
    const ConnTsSlot *cs = (srv_ip != 0) ? pkt_find_ts4(ix, cli_ip, cli_port, srv_ip, srv_port) : NULL;
    const int64_t *ts_arr = ix->ts4_ts;
    const uint32_t *id_arr = ix->ts4_ids;
    const SeqPos *seq_arr = ix->ts4_seq;
    if (cs == NULL) {
        cs = pkt_find_ts3(ix, cli_ip, cli_port, srv_port);
        ts_arr = ix->ts3_ts;
        id_arr = ix->ts3_ids;
        seq_arr = ix->ts3_seq;
    }
    if (cs == NULL || cs->count == 0) return NULL;

    uint32_t n = cs->count;
    const int64_t *ts_list = ts_arr + cs->start;
    const uint32_t *pkt_list = id_arr + cs->start;

    uint32_t lo = 0, hi = n;
    while (lo < hi) {
        uint32_t mid = lo + (hi - lo) / 2;
        if (ts_list[mid] <= ref_ts) lo = mid + 1;
        else hi = mid;
    }
    uint32_t pos = lo;

    uint32_t wlo = (pos > 64) ? (pos - 64) : 0;
    uint32_t whi = (pos + 64 < n) ? (pos + 64) : n;

    uint32_t stack_buf[128];
    uint32_t n_match = 0;
    for (uint32_t i = wlo; i < whi; i++) {
        const PktRec *p = &ix->pkts[pkt_list[i]];
        if (seq_in_packet(target_seq, p->tcp_seq, p->payload_len)) {
            stack_buf[n_match++] = pkt_list[i];
        }
    }
    if (n_match > 0) {
        return pkt_pick_closest(ix->pkts, stack_buf, n_match, ref_ts, prefer_before);
    }

    /* Every covering segment of the connection (none is in the window), in time-sorted list order: one
     * starts in (target_seq - longest payload, target_seq] (mod 2^32), a bisect of the segments sorted by
     * sequence number, the same segments as a scan of the list without its cost. */
    const SeqPos *by_seq = seq_arr + cs->start;
    uint32_t lo_seq = target_seq - cs->max_len + 1U;
    uint32_t spans[2][2] = {{lo_seq, target_seq}, {0, target_seq}};
    int n_spans = 1;
    if (lo_seq > target_seq) {
        spans[0][1] = UINT32_MAX;
        n_spans = 2;
    }
    U32Vec cover_pos = {0};
    for (int s = 0; s < n_spans; s++) {
        uint32_t k = seq_lower_bound(by_seq, n, spans[s][0]);
        for (; k < n && by_seq[k].seq <= spans[s][1]; k++) {
            const PktRec *p = &ix->pkts[pkt_list[by_seq[k].pos]];
            if (seq_in_packet(target_seq, p->tcp_seq, p->payload_len)) U32Vec_push(&cover_pos, by_seq[k].pos);
        }
    }
    if (cover_pos.len > 1) qsort(cover_pos.data, cover_pos.len, sizeof(uint32_t), cmp_u32);
    for (size_t k = 0; k < cover_pos.len; k++) cover_pos.data[k] = pkt_list[cover_pos.data[k]];
    const PktRec *res = pkt_pick_closest(ix->pkts, cover_pos.data, (uint32_t)cover_pos.len, ref_ts, prefer_before);
    U32Vec_free(&cover_pos);
    return res;
}

/* A request without its RX or TX packet: past the coverage end of the rings each missing packet would be
 * on (unmatched_beyond_ring_coverage), else unmatched */
static void classify_miss(PacketIndex *rx_index, PacketIndex *tx_index, const MuxReqRec *m, const PktRec *rx_pkt,
                          const PktRec *tx_pkt, int64_t *unmatched, int64_t *beyond, int64_t *beyond_rx,
                          int64_t *beyond_tx) {
    bool rxb = !rx_pkt && pkt_index_beyond_coverage(rx_index, m->cli_ip, m->cli_port, m->srv_ip, m->srv_port,
                                                    m->t4_exit_mono_ns);
    bool txb = !tx_pkt && pkt_index_beyond_coverage(tx_index, m->cli_ip, m->cli_port, m->srv_ip, m->srv_port,
                                                    m->t5_enter_mono_ns);
    if ((rx_pkt || rxb) && (tx_pkt || txb)) {
        (*beyond)++;
        *beyond_rx += rxb;
        *beyond_tx += txb;
    } else {
        (*unmatched)++;
    }
}

static void cover_ring(const RingHdrVec *headers, int64_t *cov_end, uint8_t *cov_has, uint32_t ring_idx, int64_t ts) {
    if (headers->data[ring_idx].dropped == 0) return;
    if (!cov_has[ring_idx] || ts > cov_end[ring_idx]) {
        cov_end[ring_idx] = ts;
        cov_has[ring_idx] = 1;
    }
}

/* ============================================================================
 * Half-Open Interval Algebra & Keyed Interval Maps
 * ============================================================================ */

static int cmp_interval(const void *a, const void *b) {
    const Interval *x = (const Interval *)a;
    const Interval *y = (const Interval *)b;
    if (x->lo < y->lo) return -1;
    if (x->lo > y->lo) return 1;
    if (x->hi < y->hi) return -1;
    if (x->hi > y->hi) return 1;
    return 0;
}

static void iv_merge_inplace(IvVec *v) {
    size_t n = v->len;
    if (n == 0) return;
    if (n == 1) {
        if (v->data[0].hi <= v->data[0].lo) v->len = 0;
        return;
    }
    size_t w = 0;
    bool sorted = true;
    for (size_t i = 0; i < n; i++) {
        if (v->data[i].hi > v->data[i].lo) {
            if (w > 0) {
                Interval prev = v->data[w - 1];
                if (v->data[i].lo < prev.lo || (v->data[i].lo == prev.lo && v->data[i].hi < prev.hi)) {
                    sorted = false;
                }
            }
            v->data[w++] = v->data[i];
        }
    }
    v->len = w;
    if (w <= 1) return;
    if (!sorted) {
        if (w <= 16) {
            for (size_t i = 1; i < w; i++) {
                Interval key = v->data[i];
                size_t j = i;
                while (j > 0 && (v->data[j - 1].lo > key.lo ||
                                 (v->data[j - 1].lo == key.lo && v->data[j - 1].hi > key.hi))) {
                    v->data[j] = v->data[j - 1];
                    j--;
                }
                v->data[j] = key;
            }
        } else {
            qsort(v->data, w, sizeof(Interval), cmp_interval);
        }
    }
    size_t out = 0;
    for (size_t i = 1; i < w; i++) {
        if (v->data[i].lo <= v->data[out].hi) {
            if (v->data[i].hi > v->data[out].hi) {
                v->data[out].hi = v->data[i].hi;
            }
        } else {
            v->data[++out] = v->data[i];
        }
    }
    v->len = out + 1;
}

/* First index j in sorted disjoint `b` where b[j].hi > x (or nb).
 * O(1) tail fast-path eliminates binary search on monotonic accumulators. */
static inline size_t iv_lower_bound_hi(const Interval *b, size_t nb, int64_t x) {
    if (nb == 0 || b[nb - 1].hi <= x) return nb;
    if (nb <= 8) {
        size_t i = 0;
        while (i < nb && b[i].hi <= x) i++;
        return i;
    }
    if (b[nb - 2].hi <= x) return nb - 1;
    if (b[nb - 4].hi <= x) {
        size_t i = nb - 3;
        while (b[i].hi <= x) i++;
        return i;
    }
    if (b[0].hi > x) return 0;
    size_t lo = 1, hi = nb - 4;
    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2;
        if (b[mid].hi <= x) lo = mid + 1;
        else hi = mid;
    }
    return lo;
}

/* Cursor-hinted lower bound for read-only interval arrays queried monotonically. */
static inline size_t iv_lower_bound_hi_hint(const Interval *b, size_t nb, int64_t x, size_t *hint) {
    if (nb == 0 || b[nb - 1].hi <= x) { *hint = nb; return nb; }
    size_t h = *hint;
    if (h >= nb) h = nb - 1;
    if (b[h].hi <= x) {
        /* Advance forward with exponential galloping */
        size_t step = 1;
        while (h + step < nb && b[h + step].hi <= x) {
            h += step;
            step <<= 1;
        }
        size_t lo = h + 1;
        size_t hi = (h + step < nb) ? (h + step + 1) : nb;
        while (lo < hi) {
            size_t mid = lo + (hi - lo) / 2;
            if (b[mid].hi <= x) lo = mid + 1;
            else hi = mid;
        }
        *hint = lo;
        return lo;
    }
    if (h == 0 || b[h - 1].hi <= x) return h;
    /* Backward galloping */
    size_t step = 1;
    while (step <= h && b[h - step].hi > x) {
        h -= step;
        step <<= 1;
    }
    size_t lo = (step <= h) ? (h - step + 1) : 0;
    size_t hi = h;
    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2;
        if (b[mid].hi <= x) lo = mid + 1;
        else hi = mid;
    }
    *hint = lo;
    return lo;
}

/* Subtract sorted disjoint `b` from sorted disjoint `a`, writing into `out` (cleared first). */
static void iv_subtract(const Interval *a, size_t na, const Interval *b, size_t nb, IvVec *out) {
    out->len = 0;
    if (na == 0) return;
    if (nb == 0) {
        IvVec_reserve(out, na);
        memcpy(out->data, a, na * sizeof(Interval));
        out->len = na;
        return;
    }
    size_t j = iv_lower_bound_hi(b, nb, a[0].lo);
    for (size_t i = 0; i < na; i++) {
        int64_t cur = a[i].lo;
        int64_t end = a[i].hi;
        while (j < nb && b[j].hi <= cur) j++;
        while (j < nb && b[j].lo < end) {
            if (b[j].lo > cur) {
                IvVec_push(out, (Interval){cur, b[j].lo});
            }
            if (b[j].hi >= end) {
                cur = end;
                break;
            }
            cur = b[j].hi;
            j++;
        }
        if (cur < end) {
            IvVec_push(out, (Interval){cur, end});
        }
    }
}

/* Intersect sorted disjoint `a` and `b`, writing into `out` (cleared first). */
static void iv_intersect(const Interval *a, size_t na, const Interval *b, size_t nb, IvVec *out) {
    out->len = 0;
    if (na == 0 || nb == 0) return;
    size_t i = 0;
    size_t j = iv_lower_bound_hi(b, nb, a[0].lo);
    while (i < na && j < nb) {
        int64_t lo = (a[i].lo > b[j].lo) ? a[i].lo : b[j].lo;
        int64_t hi = (a[i].hi < b[j].hi) ? a[i].hi : b[j].hi;
        if (hi > lo) {
            IvVec_push(out, (Interval){lo, hi});
        }
        if (a[i].hi < b[j].hi) i++;
        else j++;
    }
}

static inline int64_t iv_total_len(const Interval *ivs, size_t n) {
    int64_t total = 0;
    for (size_t i = 0; i < n; i++) total += ivs[i].hi - ivs[i].lo;
    return total;
}

static void iv_take_prefix(const Interval *ivs, size_t n, int64_t length, IvVec *out) {
    out->len = 0;
    if (length <= 0 || n == 0) return;
    int64_t rem = length;
    for (size_t i = 0; i < n; i++) {
        int64_t span = ivs[i].hi - ivs[i].lo;
        if (span <= rem) {
            IvVec_push(out, ivs[i]);
            rem -= span;
            if (rem == 0) break;
        } else {
            IvVec_push(out, (Interval){ivs[i].lo, ivs[i].lo + rem});
            break;
        }
    }
}

static void iv_slice(const Interval *ivs, size_t n, int64_t lo, int64_t hi, IvVec *out) {
    out->len = 0;
    if (n == 0 || hi <= lo) return;
    size_t idx = iv_lower_bound_hi(ivs, n, lo);
    while (idx < n) {
        int64_t a = ivs[idx].lo, b = ivs[idx].hi;
        if (a >= hi) break;
        if (b > lo) {
            IvVec_push(out, (Interval){a > lo ? a : lo, b < hi ? b : hi});
        }
        idx++;
    }
}

static void iv_slice_append(const Interval *ivs, size_t n, int64_t lo, int64_t hi, IvVec *out) {
    if (n == 0 || hi <= lo) return;
    size_t idx = iv_lower_bound_hi(ivs, n, lo);
    while (idx < n) {
        int64_t a = ivs[idx].lo, b = ivs[idx].hi;
        if (a >= hi) break;
        if (b > lo) {
            IvVec_push(out, (Interval){a > lo ? a : lo, b < hi ? b : hi});
        }
        idx++;
    }
}

static inline bool iv_overlaps(const Interval *ivs, size_t n, int64_t lo, int64_t hi) {
    if (n == 0 || hi <= lo) return false;
    size_t idx = iv_lower_bound_hi(ivs, n, lo);
    return (idx < n && ivs[idx].lo < hi);
}

static void iv_insert_merged(IvVec *acc, int64_t lo, int64_t hi) {
    if (hi <= lo) return;
    if (acc->len == 0) {
        IvVec_push(acc, (Interval){lo, hi});
        return;
    }
    Interval *last = &acc->data[acc->len - 1];
    if (lo > last->hi) {
        IvVec_push(acc, (Interval){lo, hi});
        return;
    }
    if (lo >= last->lo) {
        if (hi > last->hi) last->hi = hi;
        return;
    }
    /* Out-of-order insert: binary search on lo */
    size_t l = 0, r = acc->len;
    while (l < r) {
        size_t m = l + (r - l) / 2;
        if (acc->data[m].lo < lo || (acc->data[m].lo == lo && acc->data[m].hi < hi)) l = m + 1;
        else r = m;
    }
    size_t pos = l;
    size_t start = pos;
    if (pos > 0 && acc->data[pos - 1].hi >= lo) {
        start = pos - 1;
        lo = acc->data[start].lo;
        if (acc->data[start].hi > hi) hi = acc->data[start].hi;
    }
    size_t end = pos;
    while (end < acc->len && acc->data[end].lo <= hi) {
        if (acc->data[end].hi > hi) hi = acc->data[end].hi;
        end++;
    }
    if (start == end) {
        IvVec_reserve(acc, acc->len + 1);
        memmove(&acc->data[start + 1], &acc->data[start], (acc->len - start) * sizeof(Interval));
        acc->data[start] = (Interval){lo, hi};
        acc->len++;
    } else if (end == start + 1) {
        acc->data[start] = (Interval){lo, hi};
    } else {
        acc->data[start] = (Interval){lo, hi};
        size_t tail = acc->len - end;
        if (tail > 0) {
            memmove(&acc->data[start + 1], &acc->data[end], tail * sizeof(Interval));
        }
        acc->len -= (end - start - 1);
    }
}

static void iv_extend_merged(IvVec *acc, const Interval *ivs, size_t n) {
    for (size_t i = 0; i < n; i++) {
        iv_insert_merged(acc, ivs[i].lo, ivs[i].hi);
    }
}

/* ============================================================================
 * Generic u64 -> IvVec Map & u64 -> int64 Map & u32 Set
 * ============================================================================ */

typedef struct {
    uint64_t key;
    uint8_t used;
    IvVec ivs;
} IvMapSlot;

typedef struct {
    IvMapSlot *slots;
    size_t cap;
    size_t len;
} IvMap;

static void iv_map_init(IvMap *m, size_t init_cap) {
    size_t c = 32;
    while (c < init_cap * 2) c *= 2;
    m->slots = (IvMapSlot *)xcalloc(c, sizeof(IvMapSlot));
    m->cap = c;
    m->len = 0;
}

static void iv_map_free(IvMap *m) {
    for (size_t i = 0; i < m->cap; i++) {
        if (m->slots[i].used) IvVec_free(&m->slots[i].ivs);
    }
    free(m->slots);
    m->slots = NULL;
    m->cap = m->len = 0;
}

static IvVec *iv_map_get_or_create(IvMap *m, uint64_t key) {
    if (m->cap == 0) iv_map_init(m, 32);
    if (m->len * 2 >= m->cap) {
        size_t nc = m->cap * 2;
        IvMapSlot *ns = (IvMapSlot *)xcalloc(nc, sizeof(IvMapSlot));
        for (size_t i = 0; i < m->cap; i++) {
            if (m->slots[i].used) {
                size_t h = (size_t)(hash_u64(m->slots[i].key) & (nc - 1));
                while (ns[h].used) h = (h + 1) & (nc - 1);
                ns[h] = m->slots[i];
            }
        }
        free(m->slots);
        m->slots = ns;
        m->cap = nc;
    }
    size_t h = (size_t)(hash_u64(key) & (m->cap - 1));
    while (m->slots[h].used) {
        if (m->slots[h].key == key) return &m->slots[h].ivs;
        h = (h + 1) & (m->cap - 1);
    }
    m->slots[h].used = 1;
    m->slots[h].key = key;
    m->len++;
    return &m->slots[h].ivs;
}

static const IvVec *iv_map_get(const IvMap *m, uint64_t key) {
    if (m->len == 0 || m->cap == 0) return NULL;
    size_t h = (size_t)(hash_u64(key) & (m->cap - 1));
    while (m->slots[h].used) {
        if (m->slots[h].key == key) return &m->slots[h].ivs;
        h = (h + 1) & (m->cap - 1);
    }
    return NULL;
}

static void iv_map_merge_all(IvMap *m) {
    for (size_t i = 0; i < m->cap; i++) {
        if (m->slots[i].used) iv_merge_inplace(&m->slots[i].ivs);
    }
}

/* Open-addressing u64 -> int64 map with tombstone support for pop() */
typedef struct {
    uint64_t key;
    int64_t val;
    uint8_t state; /* 0=empty, 1=used, 2=tombstone */
} U64I64Slot;

typedef struct {
    U64I64Slot *slots;
    size_t cap;
    size_t len;
    size_t used_or_tomb;
} U64I64Map;

static void u64_i64_init(U64I64Map *m, size_t init_cap) {
    size_t c = 64;
    while (c < init_cap * 2) c *= 2;
    m->slots = (U64I64Slot *)xcalloc(c, sizeof(U64I64Slot));
    m->cap = c;
    m->len = 0;
    m->used_or_tomb = 0;
}

static void u64_i64_free(U64I64Map *m) {
    free(m->slots);
    memset(m, 0, sizeof(*m));
}

static void u64_i64_rehash(U64I64Map *m, size_t nc) {
    U64I64Slot *ns = (U64I64Slot *)xcalloc(nc, sizeof(U64I64Slot));
    size_t nlen = 0;
    for (size_t i = 0; i < m->cap; i++) {
        if (m->slots[i].state == 1) {
            size_t h = (size_t)(hash_u64(m->slots[i].key) & (nc - 1));
            while (ns[h].state == 1) h = (h + 1) & (nc - 1);
            ns[h] = m->slots[i];
            nlen++;
        }
    }
    free(m->slots);
    m->slots = ns;
    m->cap = nc;
    m->len = nlen;
    m->used_or_tomb = nlen;
}

static void u64_i64_set(U64I64Map *m, uint64_t key, int64_t val, bool overwrite) {
    if (m->used_or_tomb * 2 >= m->cap) {
        u64_i64_rehash(m, m->len * 4 >= m->cap ? m->cap * 2 : m->cap);
    }
    size_t h = (size_t)(hash_u64(key) & (m->cap - 1));
    size_t first_tomb = SIZE_MAX;
    while (m->slots[h].state != 0) {
        if (m->slots[h].state == 1 && m->slots[h].key == key) {
            if (overwrite) m->slots[h].val = val;
            return;
        }
        if (m->slots[h].state == 2 && first_tomb == SIZE_MAX) first_tomb = h;
        h = (h + 1) & (m->cap - 1);
    }
    size_t dst = (first_tomb != SIZE_MAX) ? first_tomb : h;
    if (m->slots[dst].state == 0) m->used_or_tomb++;
    m->slots[dst] = (U64I64Slot){key, val, 1};
    m->len++;
}

static bool u64_i64_pop(U64I64Map *m, uint64_t key, int64_t *out_val) {
    if (m->cap == 0) return false;
    size_t h = (size_t)(hash_u64(key) & (m->cap - 1));
    while (m->slots[h].state != 0) {
        if (m->slots[h].state == 1 && m->slots[h].key == key) {
            *out_val = m->slots[h].val;
            m->slots[h].state = 2;
            m->len--;
            return true;
        }
        h = (h + 1) & (m->cap - 1);
    }
    return false;
}

typedef struct {
    uint32_t *keys;
    uint8_t *used;
    size_t cap;
    size_t len;
} U32Set;

static void u32_set_init(U32Set *s, size_t init_cap) {
    size_t c = 64;
    while (c < init_cap * 2) c *= 2;
    s->keys = (uint32_t *)xcalloc(c, sizeof(uint32_t));
    s->used = (uint8_t *)xcalloc(c, sizeof(uint8_t));
    s->cap = c;
    s->len = 0;
}

static void u32_set_free(U32Set *s) {
    free(s->keys); free(s->used);
    memset(s, 0, sizeof(*s));
}

static void u32_set_add(U32Set *s, uint32_t k) {
    if (s->len * 2 >= s->cap) {
        size_t nc = s->cap * 2;
        uint32_t *nk = (uint32_t *)xcalloc(nc, sizeof(uint32_t));
        uint8_t *nu = (uint8_t *)xcalloc(nc, sizeof(uint8_t));
        for (size_t i = 0; i < s->cap; i++) {
            if (s->used[i]) {
                size_t h = (size_t)(hash_u64(s->keys[i]) & (nc - 1));
                while (nu[h]) h = (h + 1) & (nc - 1);
                nk[h] = s->keys[i];
                nu[h] = 1;
            }
        }
        free(s->keys); free(s->used);
        s->keys = nk; s->used = nu; s->cap = nc;
    }
    size_t h = (size_t)(hash_u64(k) & (s->cap - 1));
    while (s->used[h]) {
        if (s->keys[h] == k) return;
        h = (h + 1) & (s->cap - 1);
    }
    s->keys[h] = k;
    s->used[h] = 1;
    s->len++;
}

static inline bool u32_set_has(const U32Set *s, uint32_t k) {
    if (s->cap == 0) return false;
    size_t h = (size_t)(hash_u64(k) & (s->cap - 1));
    while (s->used[h]) {
        if (s->keys[h] == k) return true;
        h = (h + 1) & (s->cap - 1);
    }
    return false;
}

/* ============================================================================
 * Scheduler & Idle Interval Builders
 * ============================================================================ */

static int cmp_sched_rec(const void *a, const void *b) {
    const SchedRec *x = (const SchedRec *)a;
    const SchedRec *y = (const SchedRec *)b;
    if (x->mono_ns < y->mono_ns) return -1;
    if (x->mono_ns > y->mono_ns) return 1;
    return 0;
}

static void build_sched_intervals(
    SchedRec *sched_recs, size_t n_sched,
    const U32Set *internal_tids,
    IvMap *preempt_by_tid,
    IvMap *irq_by_cpu,
    IvMap *net_rx_softirq_by_cpu,
    IvMap *wakeup_by_tid
) {
    iv_map_init(preempt_by_tid, 64);
    iv_map_init(irq_by_cpu, 64);
    iv_map_init(net_rx_softirq_by_cpu, 64);
    iv_map_init(wakeup_by_tid, 64);
    if (n_sched == 0) return;

    bool sched_sorted = true;
    for (size_t i = 1; i < n_sched; i++) {
        if (sched_recs[i].mono_ns < sched_recs[i - 1].mono_ns) { sched_sorted = false; break; }
    }
    if (!sched_sorted) qsort(sched_recs, n_sched, sizeof(SchedRec), cmp_sched_rec);

    U64I64Map preempt_open, waking_open, irq_open, softirq_open;
    u64_i64_init(&preempt_open, 128);
    u64_i64_init(&waking_open, 128);
    u64_i64_init(&irq_open, 128);
    u64_i64_init(&softirq_open, 128);

    for (size_t i = 0; i < n_sched; i++) {
        const SchedRec *r = &sched_recs[i];
        uint8_t st = r->subtype;
        if (st == SB_SCHED_SWITCH) {
            if (r->prev_pid != 0 && r->next_pid != 0 && r->prev_state == 0) {
                bool is_internal =
                    (r->prev_tgid != 0 && r->prev_tgid == r->next_tgid) ||
                    (internal_tids != NULL &&
                     u32_set_has(internal_tids, r->prev_pid) &&
                     u32_set_has(internal_tids, r->next_pid));
                if (!is_internal) {
                    u64_i64_set(&preempt_open, (uint64_t)r->prev_pid, r->mono_ns, false);
                }
            }
            if (r->next_pid != 0) {
                int64_t t_pre = 0;
                if (u64_i64_pop(&preempt_open, (uint64_t)r->next_pid, &t_pre) && r->mono_ns > t_pre) {
                    IvVec_push(iv_map_get_or_create(preempt_by_tid, (uint64_t)r->next_pid), (Interval){t_pre, r->mono_ns});
                }
                int64_t t_wake = 0;
                if (u64_i64_pop(&waking_open, (uint64_t)r->next_pid, &t_wake) && r->mono_ns > t_wake) {
                    IvVec_push(iv_map_get_or_create(wakeup_by_tid, (uint64_t)r->next_pid), (Interval){t_wake, r->mono_ns});
                }
            }
        } else if (st == SB_SCHED_WAKING) {
            if (r->next_pid != 0) {
                u64_i64_set(&waking_open, (uint64_t)r->next_pid, r->mono_ns, true);
            }
        } else if (st == SB_SCHED_IRQ_ENTRY) {
            uint64_t k = ((uint64_t)r->cpu << 32) | (uint64_t)r->prev_pid;
            u64_i64_set(&irq_open, k, r->mono_ns, true);
        } else if (st == SB_SCHED_IRQ_EXIT) {
            uint64_t k = ((uint64_t)r->cpu << 32) | (uint64_t)r->prev_pid;
            int64_t t0 = 0;
            if (u64_i64_pop(&irq_open, k, &t0) && r->mono_ns > t0) {
                IvVec_push(iv_map_get_or_create(irq_by_cpu, (uint64_t)r->cpu), (Interval){t0, r->mono_ns});
            }
        } else if (st == SB_SCHED_SOFTIRQ_ENTRY) {
            uint64_t k = ((uint64_t)r->cpu << 32) | (uint64_t)r->prev_pid;
            u64_i64_set(&softirq_open, k, r->mono_ns, true);
        } else if (st == SB_SCHED_SOFTIRQ_EXIT) {
            uint64_t k = ((uint64_t)r->cpu << 32) | (uint64_t)r->prev_pid;
            int64_t t0 = 0;
            if (u64_i64_pop(&softirq_open, k, &t0) && r->mono_ns > t0) {
                if (r->prev_pid == LINUX_NET_RX_SOFTIRQ) {
                    IvVec_push(iv_map_get_or_create(net_rx_softirq_by_cpu, (uint64_t)r->cpu), (Interval){t0, r->mono_ns});
                } else {
                    IvVec_push(iv_map_get_or_create(irq_by_cpu, (uint64_t)r->cpu), (Interval){t0, r->mono_ns});
                }
            }
        } else if (st == SB_SCHED_IRQ_SPAN) {
            int64_t t0 = (int64_t)r->prev_state;
            if (r->mono_ns > t0) {
                IvVec_push(iv_map_get_or_create(irq_by_cpu, (uint64_t)r->cpu), (Interval){t0, r->mono_ns});
            }
        } else if (st == SB_SCHED_SOFTIRQ_SPAN) {
            int64_t t0 = (int64_t)r->prev_state;
            if (r->mono_ns > t0) {
                if (r->prev_pid == LINUX_NET_RX_SOFTIRQ) {
                    IvVec_push(iv_map_get_or_create(net_rx_softirq_by_cpu, (uint64_t)r->cpu), (Interval){t0, r->mono_ns});
                } else {
                    IvVec_push(iv_map_get_or_create(irq_by_cpu, (uint64_t)r->cpu), (Interval){t0, r->mono_ns});
                }
            }
        }
    }

    u64_i64_free(&preempt_open);
    u64_i64_free(&waking_open);
    u64_i64_free(&irq_open);
    u64_i64_free(&softirq_open);

    iv_map_merge_all(preempt_by_tid);
    iv_map_merge_all(irq_by_cpu);
    iv_map_merge_all(net_rx_softirq_by_cpu);
    iv_map_merge_all(wakeup_by_tid);
}

static int cmp_idle_edge(const void *a, const void *b) {
    const IdleEdgeRec *x = (const IdleEdgeRec *)a;
    const IdleEdgeRec *y = (const IdleEdgeRec *)b;
    if (x->mono_ns < y->mono_ns) return -1;
    if (x->mono_ns > y->mono_ns) return 1;
    return 0;
}

static void build_idle_intervals(
    IdleEdgeRec *edges, size_t n_edges,
    IvMap *dpdk_idle_by_pq,
    IvMap *mux_idle_by_pw,
    IvMap *mux_idle_by_tid
) {
    iv_map_init(dpdk_idle_by_pq, 32);
    iv_map_init(mux_idle_by_pw, 32);
    iv_map_init(mux_idle_by_tid, 32);
    if (n_edges == 0) return;

    qsort(edges, n_edges, sizeof(IdleEdgeRec), cmp_idle_edge);

    U64I64Map dpdk_open, mux_pw_open, mux_tid_open;
    u64_i64_init(&dpdk_open, 64);
    u64_i64_init(&mux_pw_open, 64);
    u64_i64_init(&mux_tid_open, 64);

    for (size_t i = 0; i < n_edges; i++) {
        const IdleEdgeRec *e = &edges[i];
        if (e->layer == SB_IDLE_LAYER_DPDK_RX) {
            uint64_t k = ((uint64_t)e->port_or_worker << 32) | (uint64_t)e->queue_id;
            if (e->state == SB_IDLE_STATE_ENTER) {
                u64_i64_set(&dpdk_open, k, e->mono_ns, false);
            } else if (e->state == SB_IDLE_STATE_EXIT) {
                int64_t t0 = 0;
                if (u64_i64_pop(&dpdk_open, k, &t0) && e->mono_ns > t0) {
                    IvVec_push(iv_map_get_or_create(dpdk_idle_by_pq, k), (Interval){t0, e->mono_ns});
                }
            } else if (e->state == SB_IDLE_STATE_SPAN) {
                if (e->mono_ns > e->enter_mono_ns) {
                    IvVec_push(iv_map_get_or_create(dpdk_idle_by_pq, k), (Interval){e->enter_mono_ns, e->mono_ns});
                }
            }
        } else if (e->layer == SB_IDLE_LAYER_MUX_EPOLL) {
            uint64_t k_pw = ((uint64_t)e->pid << 32) | (uint64_t)e->port_or_worker;
            if (e->state == SB_IDLE_STATE_ENTER) {
                u64_i64_set(&mux_pw_open, k_pw, e->mono_ns, false);
                if (e->tid != 0) {
                    u64_i64_set(&mux_tid_open, (uint64_t)e->tid, e->mono_ns, false);
                }
            } else if (e->state == SB_IDLE_STATE_EXIT) {
                int64_t t0 = 0;
                if (u64_i64_pop(&mux_pw_open, k_pw, &t0) && e->mono_ns > t0) {
                    IvVec_push(iv_map_get_or_create(mux_idle_by_pw, k_pw), (Interval){t0, e->mono_ns});
                }
                if (e->tid != 0) {
                    int64_t t0_t = 0;
                    if (u64_i64_pop(&mux_tid_open, (uint64_t)e->tid, &t0_t) && e->mono_ns > t0_t) {
                        IvVec_push(iv_map_get_or_create(mux_idle_by_tid, (uint64_t)e->tid), (Interval){t0_t, e->mono_ns});
                    }
                }
            } else if (e->state == SB_IDLE_STATE_SPAN) {
                if (e->mono_ns > e->enter_mono_ns) {
                    IvVec_push(iv_map_get_or_create(mux_idle_by_pw, k_pw), (Interval){e->enter_mono_ns, e->mono_ns});
                    if (e->tid != 0) {
                        IvVec_push(iv_map_get_or_create(mux_idle_by_tid, (uint64_t)e->tid), (Interval){e->enter_mono_ns, e->mono_ns});
                    }
                }
            }
        }
    }

    u64_i64_free(&dpdk_open);
    u64_i64_free(&mux_pw_open);
    u64_i64_free(&mux_tid_open);

    iv_map_merge_all(dpdk_idle_by_pq);
    iv_map_merge_all(mux_idle_by_pw);
    iv_map_merge_all(mux_idle_by_tid);
}

/* ============================================================================
 * Matched Requests & 5-Bucket Conservation Attribution
 * ============================================================================ */

enum {
    BKT_EXEC = 0,
    BKT_NOTIFY_SYNC = 1,
    BKT_QUEUE = 2,
    BKT_PREEMPT_DIRECT = 3,
    BKT_PREEMPT_INDIRECT = 4,
    NUM_BUCKETS = 5
};

enum {
    CLAMP_T1_LT_T0 = 0,
    CLAMP_T2_LT_T1,
    CLAMP_T4_ENTER_LT_T2,
    CLAMP_T4_ENTER_LT_T3,
    CLAMP_T4_EXIT_LT_T4_ENTER,
    CLAMP_T5_ENTER_LT_T4_EXIT,
    CLAMP_T5_EXIT_LT_T5_ENTER,
    CLAMP_T6_LT_T5_ENTER,
    NUM_CLAMPS
};

static const char *CLAMP_NAMES[NUM_CLAMPS] = {
    "t1_lt_t0",
    "t2_lt_t1",
    "t4_enter_lt_t2",
    "t4_enter_lt_t3",
    "t4_exit_lt_t4_enter",
    "t5_enter_lt_t4_exit",
    "t5_exit_lt_t5_enter",
    "t6_lt_t5_enter",
};

typedef struct {
    uint32_t request_id;
    uint8_t source;
    uint8_t has_t0;  /* the request starts at t0 */
    uint8_t nic_t0;  /* t0 converted: t1 - t0 enters t0_to_t1_ns whatever the start */
    uint8_t has_t3;
    uint8_t rx_t1_sw_valid;
    uint16_t cli_port;
    uint16_t srv_port;
    uint32_t cli_ip;
    uint32_t srv_ip;
    uint32_t mux_ring_idx;
    uint32_t mux_pid;
    uint32_t mux_tid;
    uint32_t mux_worker_id;
    uint16_t mux_cpu;
    uint16_t rx_cpu;
    uint16_t tx_cpu;
    uint16_t rx_port_id;
    uint16_t rx_queue_id;
    uint16_t rx_batch_len;
    uint32_t rx_pid;
    uint32_t rx_tid;
    uint32_t tx_tid;
    int64_t rx_t1_mono_ns;
    int64_t t0;
    int64_t t1;
    int64_t t2;
    int64_t t3;
    int64_t t4_enter;
    int64_t t4_exit;
    int64_t t5_enter;
    int64_t t5_exit;
    int64_t t6;
    int64_t t_start;
    int64_t total_ns;
    int64_t buckets[NUM_BUCKETS];
    /* Compact slice into worker's sorted request-id array for preceding_requests */
    uint32_t prec_off;
    uint32_t prec_len;
    uint32_t rx_pkt_idx;  /* the RX and TX packets' indices in all_rx / all_tx */
    uint32_t tx_pkt_idx;
} MatchedRequest;
VEC_DEFINE(MatchedVec, MatchedRequest)

typedef struct {
    uint16_t cpu;
    bool valid;
    const IvVec *irq_v;
    size_t irq_hint;
    const IvVec *rx_s_v;
    size_t rx_s_hint;
} CpuSchedCache;

static inline void iv_slice_append_hint(const Interval *ivs, size_t n, int64_t lo, int64_t hi, size_t *hint, IvVec *out) {
    if (n == 0 || hi <= lo) return;
    size_t idx = iv_lower_bound_hi_hint(ivs, n, lo, hint);
    while (idx < n) {
        int64_t a = ivs[idx].lo, b = ivs[idx].hi;
        if (a >= hi) break;
        if (b > lo) {
            IvVec_push(out, (Interval){a > lo ? a : lo, b < hi ? b : hi});
        }
        idx++;
    }
}

static inline void iv_slice_hint(const Interval *ivs, size_t n, int64_t lo, int64_t hi, size_t *hint, IvVec *out) {
    out->len = 0;
    iv_slice_append_hint(ivs, n, lo, hi, hint, out);
}

static void iv_subtract_hint(const Interval *a, size_t na, const Interval *b, size_t nb, size_t *hint, IvVec *out) {
    out->len = 0;
    if (na == 0) return;
    if (nb == 0) {
        IvVec_reserve(out, na);
        memcpy(out->data, a, na * sizeof(Interval));
        out->len = na;
        return;
    }
    size_t j = iv_lower_bound_hi_hint(b, nb, a[0].lo, hint);
    for (size_t i = 0; i < na; i++) {
        int64_t cur = a[i].lo;
        int64_t end = a[i].hi;
        while (j < nb && b[j].hi <= cur) j++;
        while (j < nb && b[j].lo < end) {
            if (b[j].lo > cur) IvVec_push(out, (Interval){cur, b[j].lo});
            if (b[j].hi >= end) { cur = end; break; }
            cur = b[j].hi;
            j++;
        }
        if (cur < end) IvVec_push(out, (Interval){cur, end});
    }
}

/* Preemption interval helpers */
static void req_preempt_ivs(
    const MatchedRequest *r, int64_t lo, int64_t hi,
    const IvMap *preempt_by_tid,
    const IvMap *irq_by_cpu,
    const IvMap *net_rx_softirq_by_cpu,
    bool is_afpacket,
    CpuSchedCache *ccache,
    IvVec *out, IvVec *tmp1, IvVec *tmp2, IvVec *tmp3
) {
    out->len = 0;
    const IvVec *t_ivs = iv_map_get(preempt_by_tid, (uint64_t)r->mux_tid);
    if (t_ivs) iv_slice_append(t_ivs->data, t_ivs->len, lo, hi, out);

    uint16_t uniq[3];
    int n_cpus = 1;
    uniq[0] = r->mux_cpu;
    if (r->rx_cpu != uniq[0]) uniq[n_cpus++] = r->rx_cpu;
    if (r->tx_cpu != uniq[0] && (n_cpus == 1 || r->tx_cpu != uniq[1])) uniq[n_cpus++] = r->tx_cpu;

    for (int i = 0; i < n_cpus; i++) {
        uint16_t c = uniq[i];
        const IvVec *c_ivs;
        const IvVec *rx_s;
        bool use_cache = (ccache != NULL && n_cpus == 1);
        if (use_cache) {
            if (!ccache->valid || ccache->cpu != c) {
                ccache->cpu = c;
                ccache->valid = true;
                ccache->irq_v = iv_map_get(irq_by_cpu, (uint64_t)c);
                ccache->irq_hint = 0;
                ccache->rx_s_v = iv_map_get(net_rx_softirq_by_cpu, (uint64_t)c);
                ccache->rx_s_hint = 0;
            }
            c_ivs = ccache->irq_v;
            rx_s = ccache->rx_s_v;
        } else {
            c_ivs = iv_map_get(irq_by_cpu, (uint64_t)c);
            rx_s = iv_map_get(net_rx_softirq_by_cpu, (uint64_t)c);
        }

        if (c_ivs) {
            if (use_cache) iv_slice_append_hint(c_ivs->data, c_ivs->len, lo, hi, &ccache->irq_hint, out);
            else iv_slice_append(c_ivs->data, c_ivs->len, lo, hi, out);
        }

        if (rx_s && rx_s->len > 0) {
            if (use_cache) iv_slice_hint(rx_s->data, rx_s->len, lo, hi, &ccache->rx_s_hint, tmp1);
            else iv_slice(rx_s->data, rx_s->len, lo, hi, tmp1);
            if (tmp1->len > 0 && r->source == PKT_SRC_EBPF && c == r->rx_cpu) {
                tmp2->len = 0;
                if (r->t2 > r->t1) {
                    IvVec_push(tmp2, (Interval){r->t1, r->t2});
                }
                if (is_afpacket) {
                    int64_t t3_eff = r->has_t3 ? r->t3 : r->t4_enter;
                    size_t l = 0, rr = rx_s->len;
                    while (l < rr) {
                        size_t m = l + (rr - l) / 2;
                        if (rx_s->data[m].lo <= r->t2) l = m + 1;
                        else rr = m;
                    }
                    if (l > 0) {
                        int64_t s_lo = rx_s->data[l - 1].lo;
                        int64_t s_hi = rx_s->data[l - 1].hi;
                        if (s_lo <= r->t2 && r->t2 <= s_hi) {
                            int64_t excl_hi = (s_hi < t3_eff) ? s_hi : t3_eff;
                            if (excl_hi > s_lo) {
                                IvVec_push(tmp2, (Interval){s_lo, excl_hi});
                            }
                        }
                    }
                }
                if (tmp2->len > 0) {
                    iv_merge_inplace(tmp2);
                    iv_subtract(tmp1->data, tmp1->len, tmp2->data, tmp2->len, tmp3);
                    for (size_t k = 0; k < tmp3->len; k++) IvVec_push(out, tmp3->data[k]);
                } else {
                    for (size_t k = 0; k < tmp1->len; k++) IvVec_push(out, tmp1->data[k]);
                }
            } else {
                for (size_t k = 0; k < tmp1->len; k++) IvVec_push(out, tmp1->data[k]);
            }
        }
    }
    iv_merge_inplace(out);
}

static void prev_exec_preempt_ivs(
    const MatchedRequest *p, int64_t lo, int64_t hi,
    const IvMap *preempt_by_tid,
    const IvMap *irq_by_cpu,
    const IvMap *net_rx_softirq_by_cpu,
    CpuSchedCache *ccache,
    IvVec *out
) {
    out->len = 0;
    const IvVec *t_ivs = iv_map_get(preempt_by_tid, (uint64_t)p->mux_tid);
    if (t_ivs) iv_slice_append(t_ivs->data, t_ivs->len, lo, hi, out);

    uint16_t uniq[2];
    int n_cpus = 1;
    uniq[0] = p->mux_cpu;
    if (p->tx_cpu != p->mux_cpu) uniq[n_cpus++] = p->tx_cpu;

    for (int i = 0; i < n_cpus; i++) {
        uint16_t c = uniq[i];
        bool use_cache = (ccache != NULL && n_cpus == 1);
        const IvVec *c_ivs, *rx_s;
        if (use_cache) {
            if (!ccache->valid || ccache->cpu != c) {
                ccache->cpu = c;
                ccache->valid = true;
                ccache->irq_v = iv_map_get(irq_by_cpu, (uint64_t)c);
                ccache->irq_hint = 0;
                ccache->rx_s_v = iv_map_get(net_rx_softirq_by_cpu, (uint64_t)c);
                ccache->rx_s_hint = 0;
            }
            c_ivs = ccache->irq_v;
            rx_s = ccache->rx_s_v;
        } else {
            c_ivs = iv_map_get(irq_by_cpu, (uint64_t)c);
            rx_s = iv_map_get(net_rx_softirq_by_cpu, (uint64_t)c);
        }
        if (c_ivs) {
            if (use_cache) iv_slice_append_hint(c_ivs->data, c_ivs->len, lo, hi, &ccache->irq_hint, out);
            else iv_slice_append(c_ivs->data, c_ivs->len, lo, hi, out);
        }
        if (rx_s) {
            if (use_cache) iv_slice_append_hint(rx_s->data, rx_s->len, lo, hi, &ccache->rx_s_hint, out);
            else iv_slice_append(rx_s->data, rx_s->len, lo, hi, out);
        }
    }
    iv_merge_inplace(out);
}

/* Worker grouping & burst-ts helpers */
typedef struct {
    uint64_t key;
    uint8_t used;
    U32Vec req_ids;
} WorkerGroupSlot;

typedef struct {
    WorkerGroupSlot *slots;
    size_t cap;
    size_t len;
} WorkerGroupMap;

static void wgroup_init(WorkerGroupMap *m, size_t init_cap) {
    size_t c = 32;
    while (c < init_cap * 2) c *= 2;
    m->slots = (WorkerGroupSlot *)xcalloc(c, sizeof(WorkerGroupSlot));
    m->cap = c;
    m->len = 0;
}

static void wgroup_free(WorkerGroupMap *m) {
    for (size_t i = 0; i < m->cap; i++) {
        if (m->slots[i].used) U32Vec_free(&m->slots[i].req_ids);
    }
    free(m->slots);
    memset(m, 0, sizeof(*m));
}

static U32Vec *wgroup_get_or_create(WorkerGroupMap *m, uint64_t key) {
    if (m->len * 2 >= m->cap) {
        size_t nc = m->cap * 2;
        WorkerGroupSlot *ns = (WorkerGroupSlot *)xcalloc(nc, sizeof(WorkerGroupSlot));
        for (size_t i = 0; i < m->cap; i++) {
            if (m->slots[i].used) {
                size_t h = (size_t)(hash_u64(m->slots[i].key) & (nc - 1));
                while (ns[h].used) h = (h + 1) & (nc - 1);
                ns[h] = m->slots[i];
            }
        }
        free(m->slots);
        m->slots = ns;
        m->cap = nc;
    }
    size_t h = (size_t)(hash_u64(key) & (m->cap - 1));
    while (m->slots[h].used) {
        if (m->slots[h].key == key) return &m->slots[h].req_ids;
        h = (h + 1) & (m->cap - 1);
    }
    m->slots[h].used = 1;
    m->slots[h].key = key;
    m->len++;
    return &m->slots[h].req_ids;
}

typedef struct {
    uint64_t key;
    uint8_t used;
    I64Vec ts;
} BurstTsSlot;

typedef struct {
    BurstTsSlot *slots;
    size_t cap;
    size_t len;
} BurstTsMap;

static void bts_init(BurstTsMap *m, size_t init_cap) {
    size_t c = 32;
    while (c < init_cap * 2) c *= 2;
    m->slots = (BurstTsSlot *)xcalloc(c, sizeof(BurstTsSlot));
    m->cap = c;
    m->len = 0;
}

static void bts_free(BurstTsMap *m) {
    for (size_t i = 0; i < m->cap; i++) {
        if (m->slots[i].used) I64Vec_free(&m->slots[i].ts);
    }
    free(m->slots);
    memset(m, 0, sizeof(*m));
}

static I64Vec *bts_get_or_create(BurstTsMap *m, uint64_t key) {
    if (m->len * 2 >= m->cap) {
        size_t nc = m->cap * 2;
        BurstTsSlot *ns = (BurstTsSlot *)xcalloc(nc, sizeof(BurstTsSlot));
        for (size_t i = 0; i < m->cap; i++) {
            if (m->slots[i].used) {
                size_t h = (size_t)(hash_u64(m->slots[i].key) & (nc - 1));
                while (ns[h].used) h = (h + 1) & (nc - 1);
                ns[h] = m->slots[i];
            }
        }
        free(m->slots);
        m->slots = ns;
        m->cap = nc;
    }
    size_t h = (size_t)(hash_u64(key) & (m->cap - 1));
    while (m->slots[h].used) {
        if (m->slots[h].key == key) return &m->slots[h].ts;
        h = (h + 1) & (m->cap - 1);
    }
    m->slots[h].used = 1;
    m->slots[h].key = key;
    m->len++;
    return &m->slots[h].ts;
}

static const I64Vec *bts_get(const BurstTsMap *m, uint64_t key) {
    if (m->cap == 0) return NULL;
    size_t h = (size_t)(hash_u64(key) & (m->cap - 1));
    while (m->slots[h].used) {
        if (m->slots[h].key == key) return &m->slots[h].ts;
        h = (h + 1) & (m->cap - 1);
    }
    return NULL;
}

static int cmp_i64(const void *a, const void *b) {
    int64_t x = *(const int64_t *)a;
    int64_t y = *(const int64_t *)b;
    return (x > y) - (x < y);
}

/* Chunk count hash map: (port, queue, burst_t1) -> count */
typedef struct {
    uint64_t pq;
    int64_t t1;
    uint32_t count;
} ChunkCntSlot;

typedef struct {
    ChunkCntSlot *slots;
    size_t cap;
    size_t len;
} ChunkCntMap;

static void chunk_cnt_init(ChunkCntMap *m, size_t init_cap) {
    size_t c = 64;
    while (c < init_cap * 2) c *= 2;
    m->slots = (ChunkCntSlot *)xcalloc(c, sizeof(ChunkCntSlot));
    m->cap = c;
    m->len = 0;
}

static void chunk_cnt_free(ChunkCntMap *m) {
    free(m->slots);
    memset(m, 0, sizeof(*m));
}

static void chunk_cnt_inc(ChunkCntMap *m, uint64_t pq, int64_t t1) {
    if (m->len * 2 >= m->cap) {
        size_t nc = m->cap * 2;
        ChunkCntSlot *ns = (ChunkCntSlot *)xcalloc(nc, sizeof(ChunkCntSlot));
        for (size_t i = 0; i < m->cap; i++) {
            if (m->slots[i].count) {
                size_t h = (size_t)(hash_2u64(m->slots[i].pq, (uint64_t)m->slots[i].t1) & (nc - 1));
                while (ns[h].count) h = (h + 1) & (nc - 1);
                ns[h] = m->slots[i];
            }
        }
        free(m->slots);
        m->slots = ns;
        m->cap = nc;
    }
    size_t h = (size_t)(hash_2u64(pq, (uint64_t)t1) & (m->cap - 1));
    while (m->slots[h].count) {
        if (m->slots[h].pq == pq && m->slots[h].t1 == t1) {
            m->slots[h].count++;
            return;
        }
        h = (h + 1) & (m->cap - 1);
    }
    m->slots[h] = (ChunkCntSlot){pq, t1, 1};
    m->len++;
}

static uint32_t chunk_cnt_get(const ChunkCntMap *m, uint64_t pq, int64_t t1) {
    if (m->cap == 0) return 1;
    size_t h = (size_t)(hash_2u64(pq, (uint64_t)t1) & (m->cap - 1));
    while (m->slots[h].count) {
        if (m->slots[h].pq == pq && m->slots[h].t1 == t1) return m->slots[h].count;
        h = (h + 1) & (m->cap - 1);
    }
    return 1;
}

static const MatchedRequest *g_sort_matched_base = NULL;
static int cmp_wreq_idx(const void *a, const void *b) {
    uint32_t ia = *(const uint32_t *)a;
    uint32_t ib = *(const uint32_t *)b;
    const MatchedRequest *x = &g_sort_matched_base[ia];
    const MatchedRequest *y = &g_sort_matched_base[ib];
    if (x->t5_exit != y->t5_exit) return (x->t5_exit > y->t5_exit) ? 1 : -1;
    if (x->t4_enter != y->t4_enter) return (x->t4_enter > y->t4_enter) ? 1 : -1;
    if (x->t6 != y->t6) return (x->t6 > y->t6) ? 1 : -1;
    return (x->request_id > y->request_id) ? 1 : (x->request_id < y->request_id ? -1 : 0);
}

typedef struct {
    MatchedRequest *matched;
    const uint32_t *w_ids;
    size_t lo, hi;
    uint32_t w_flat_base;
    const int64_t *t5_exits;
    const IvVec *all_worker_user_exec;
    bool is_afpacket;
    bool stack_is_uring;
    const bool *ring_is_uring;
    bool has_any_dpdk;
    const ChunkCntMap *chunk_cnts;
    const BurstTsMap *dpdk_burst_ts;
    const IvMap *preempt_by_tid;
    const IvMap *irq_by_cpu;
    const IvMap *net_rx_softirq_by_cpu;
    const IvMap *wakeup_by_tid;
    const IvMap *dpdk_idle_by_pq;
    const IvVec *mux_idle_pw;
    const IvMap *mux_idle_by_tid;
    const IvVec *tx_sub_pw;
    const IvMap *tx_submit_by_tid;
    IvMap *shared_claimed_kexec; /* NULL -> thread-local IvMap for disjoint parallel slice */
    const int64_t *cov_end;      /* coverage end of each ring that dropped records (cov_has) */
    const uint8_t *cov_has;
    int64_t max_err_ns;
    int64_t sync_tx_clipped;
} FiveBucketSliceCtx;

static void *run_5bucket_slice_fn(void *arg) {
    FiveBucketSliceCtx *c = (FiveBucketSliceCtx *)arg;
    MatchedRequest *matched_data = c->matched;
    const uint32_t *w_ids = c->w_ids;
    size_t lo = c->lo, hi = c->hi;
    uint32_t w_flat_base = c->w_flat_base;
    const int64_t *t5_exits = c->t5_exits;
    const IvVec *all_worker_user_exec = c->all_worker_user_exec;
    bool is_afpacket = c->is_afpacket;
    bool stack_is_uring = c->stack_is_uring;
    const bool *ring_is_uring = c->ring_is_uring;
    bool has_any_dpdk = c->has_any_dpdk;
    const ChunkCntMap *chunk_cnts = c->chunk_cnts;
    const BurstTsMap *dpdk_burst_ts = c->dpdk_burst_ts;
    const IvMap *preempt_by_tid = c->preempt_by_tid;
    const IvMap *irq_by_cpu = c->irq_by_cpu;
    const IvMap *net_rx_softirq_by_cpu = c->net_rx_softirq_by_cpu;
    const IvMap *wakeup_by_tid = c->wakeup_by_tid;
    const IvMap *dpdk_idle_by_pq = c->dpdk_idle_by_pq;
    const IvVec *mux_idle_pw = c->mux_idle_pw;
    const IvMap *mux_idle_by_tid = c->mux_idle_by_tid;
    const IvVec *tx_sub_pw = c->tx_sub_pw;
    const IvMap *tx_submit_by_tid = c->tx_submit_by_tid;
    int64_t sync_tx_clipped = 0;

    IvMap local_kexec;
    IvMap *claimed_kexec = c->shared_claimed_kexec;
    if (!claimed_kexec) {
        iv_map_init(&local_kexec, 16);
        claimed_kexec = &local_kexec;
    }

    IvVec full = {0}, pre_ind = {0}, pre_dir = {0}, rem = {0}, rem_wait = {0};
    IvVec r_pre = {0}, exec_tail = {0}, rx_exec = {0}, sync_tx = {0}, exec_ivs = {0};
    IvVec notify_parts = {0}, notify_ivs = {0}, queue_ivs = {0};
    IvVec tmp1 = {0}, tmp2 = {0}, tmp3 = {0}, tmp4 = {0};

    IvVec worker_busy_acc = {0};
    IvVec worker_preempt_acc = {0};
    IvVec worker_rtc_drive_acc = {0};
    IvVec worker_rtc_drive_preempt_acc = {0};
    IvVec claimed_sync_tx_acc = {0};
    I64Vec seen_t3s = {0};
    IvMap preempt_queried_by_key;
    IvMap rtc_preempt_queried_by_key;
    iv_map_init(&preempt_queried_by_key, 16);
    iv_map_init(&rtc_preempt_queried_by_key, 16);

    CpuSchedCache req_ccache = {0}, prev_ccache = {0};
    size_t user_exec_hint = 0;
    size_t t5_hint = lo;
    uint16_t cached_rx_cpu = UINT16_MAX;
    IvVec *cached_rx_cl = NULL;
    uint64_t cached_pkey = UINT64_MAX;
    IvVec *cached_queried = NULL;
    int64_t max_err_ns = 0;

    for (size_t idx = lo; idx < hi; idx++) {
        MatchedRequest *r = &matched_data[w_ids[idx]];
        int64_t t_start = r->t_start;
        int64_t t6 = r->t6;
        int64_t L = r->total_ns;
        full.len = 0;
        if (t6 > t_start) IvVec_push(&full, (Interval){t_start, t6});
        int64_t exec_end = (t6 < r->t5_exit) ? t6 : r->t5_exit;
        int64_t t3_eff = r->has_t3 ? r->t3 : r->t4_enter;

        int64_t rtc_burst_end = t3_eff;
        if (seen_t3s.len > 0 && rtc_burst_end > r->t2) {
            if (seen_t3s.data[seen_t3s.len - 1] >= r->t2) {
                size_t l = 0, rr = seen_t3s.len;
                while (l < rr) {
                    size_t m = l + (rr - l) / 2;
                    if (seen_t3s.data[m] < r->t2) l = m + 1;
                    else rr = m;
                }
                if (l < seen_t3s.len && seen_t3s.data[l] < rtc_burst_end) {
                    rtc_burst_end = seen_t3s.data[l];
                }
            }
        }

        size_t lo_ov;
        if (t5_hint < hi && t5_exits[t5_hint] <= t_start) {
            while (t5_hint < hi && t5_exits[t5_hint] <= t_start) t5_hint++;
            lo_ov = t5_hint;
        } else if (t5_hint > lo && t5_exits[t5_hint - 1] <= t_start) {
            lo_ov = t5_hint;
        } else {
            size_t l = lo, rr = hi;
            while (l < rr) {
                size_t m = l + (rr - l) / 2;
                if (t5_exits[m] <= t_start) l = m + 1;
                else rr = m;
            }
            lo_ov = l;
            t5_hint = l;
        }
        if (lo_ov < idx) {
            size_t start_ov = (idx > 32 && idx - 32 > lo_ov) ? (idx - 32) : lo_ov;
            r->prec_off = w_flat_base + (uint32_t)start_ov;
            r->prec_len = (uint32_t)(idx - start_ov);
        } else {
            r->prec_off = 0;
            r->prec_len = 0;
        }

        /* Bucket 1: preempt_indirect */
        pre_ind.len = 0;
        if (exec_end > t_start && (worker_preempt_acc.len > 0 || (t_start < r->t1 && worker_rtc_drive_preempt_acc.len > 0))) {
            if (worker_preempt_acc.len > 0) {
                iv_slice(worker_preempt_acc.data, worker_preempt_acc.len, t_start, exec_end, &pre_ind);
            }
            if (t_start < r->t1 && worker_rtc_drive_preempt_acc.len > 0) {
                iv_slice_append(worker_rtc_drive_preempt_acc.data, worker_rtc_drive_preempt_acc.len, t_start, r->t1, &pre_ind);
                iv_merge_inplace(&pre_ind);
            }
        }
        if (pre_ind.len == 0) {
            rem.len = 0;
            if (full.len > 0) IvVec_push(&rem, full.data[0]);
        } else {
            iv_subtract(full.data, full.len, pre_ind.data, pre_ind.len, &rem);
        }

        /* Bucket 2: preempt_direct */
        req_preempt_ivs(r, t_start, t6, preempt_by_tid, irq_by_cpu, net_rx_softirq_by_cpu, is_afpacket, &req_ccache, &r_pre, &tmp1, &tmp2, &tmp3);
        if (r_pre.len == 0) {
            pre_dir.len = 0;
        } else {
            iv_intersect(rem.data, rem.len, r_pre.data, r_pre.len, &pre_dir);
            if (pre_dir.len > 0) {
                iv_subtract(rem.data, rem.len, pre_dir.data, pre_dir.len, &tmp1);
                IvVec sw = rem; rem = tmp1; tmp1 = sw;
            }
        }

        const IvVec *mux_idle_full = (mux_idle_pw && mux_idle_pw->len > 0)
            ? mux_idle_pw
            : iv_map_get(mux_idle_by_tid, (uint64_t)r->mux_tid);
        bool has_mux_idle = (mux_idle_full != NULL && mux_idle_full->len > 0);

        bool is_linux = (r->source == PKT_SRC_EBPF);
        bool fast_linux = false;
        if (is_linux &&
            pre_ind.len == 0 &&
            r_pre.len <= 1 &&
            !has_mux_idle &&
            !stack_is_uring &&
            !ring_is_uring[r->mux_ring_idx] &&
            (tx_sub_pw == NULL || tx_sub_pw->len == 0) &&
            tx_submit_by_tid->len == 0 &&
            (worker_busy_acc.len == 0 || worker_busy_acc.data[worker_busy_acc.len - 1].hi <= t_start)) {
            if (r->rx_cpu != cached_rx_cpu || cached_rx_cl == NULL) {
                cached_rx_cpu = r->rx_cpu;
                cached_rx_cl = iv_map_get_or_create(claimed_kexec, (uint64_t)r->rx_cpu);
            }
            if (cached_rx_cl->len == 0 || cached_rx_cl->data[cached_rx_cl->len - 1].hi <= r->t1) {
                bool user_exec_disjoint = true;
                if (r->t2 > r->t1 && all_worker_user_exec->len > 0) {
                    size_t u_idx = iv_lower_bound_hi_hint(all_worker_user_exec->data, all_worker_user_exec->len, r->t1, &user_exec_hint);
                    if (u_idx < all_worker_user_exec->len && all_worker_user_exec->data[u_idx].lo < r->t2) {
                        user_exec_disjoint = false;
                    }
                }
                if (user_exec_disjoint) fast_linux = true;
            }
        }

        int64_t b_exec, b_notify, b_queue, b_pre_dir, b_pre_ind;
        bool is_same_thread_rtc = false;
        if (fast_linux) {
            b_pre_ind = 0;
            if (r_pre.len == 0) {
                b_pre_dir = 0;
                int64_t rx_len = (r->t2 > r->t1) ? (r->t2 - r->t1) : 0;
                if (rx_len > 0) iv_insert_merged(cached_rx_cl, r->t1, r->t2);
                b_exec = ((exec_end > r->t4_enter) ? (exec_end - r->t4_enter) : 0) + rx_len;
                b_notify = ((r->t1 > t_start) ? (r->t1 - t_start) : 0) +
                           ((t3_eff > r->t2) ? (t3_eff - r->t2) : 0) +
                           ((r->has_t3 && r->t4_enter > r->t3) ? (r->t4_enter - r->t3) : 0);
                b_queue = L - b_exec - b_notify;
            } else {
                int64_t p = r_pre.data[0].lo, q = r_pre.data[0].hi;
                b_pre_dir = q - p;
                int64_t exec_tail_len = 0;
                if (exec_end > r->t4_enter) {
                    int64_t olo = (r->t4_enter > p) ? r->t4_enter : p;
                    int64_t ohi = (exec_end < q) ? exec_end : q;
                    exec_tail_len = (exec_end - r->t4_enter) - ((ohi > olo) ? (ohi - olo) : 0);
                }
                int64_t rx_len = 0;
                if (r->t2 > r->t1) {
                    if (q <= r->t1 || p >= r->t2) {
                        rx_len = r->t2 - r->t1;
                        iv_insert_merged(cached_rx_cl, r->t1, r->t2);
                    } else {
                        if (p > r->t1) { rx_len += p - r->t1; iv_insert_merged(cached_rx_cl, r->t1, p); }
                        if (r->t2 > q) { rx_len += r->t2 - q; iv_insert_merged(cached_rx_cl, q, r->t2); }
                    }
                }
                b_exec = exec_tail_len + rx_len;
                b_notify = 0;
                if (r->t1 > t_start) {
                    int64_t olo = (t_start > p) ? t_start : p;
                    int64_t ohi = (r->t1 < q) ? r->t1 : q;
                    b_notify += (r->t1 - t_start) - ((ohi > olo) ? (ohi - olo) : 0);
                }
                if (t3_eff > r->t2) {
                    int64_t olo = (r->t2 > p) ? r->t2 : p;
                    int64_t ohi = (t3_eff < q) ? t3_eff : q;
                    b_notify += (t3_eff - r->t2) - ((ohi > olo) ? (ohi - olo) : 0);
                }
                if (r->has_t3 && r->t4_enter > r->t3) {
                    int64_t olo = (r->t3 > p) ? r->t3 : p;
                    int64_t ohi = (r->t4_enter < q) ? r->t4_enter : q;
                    b_notify += (r->t4_enter - r->t3) - ((ohi > olo) ? (ohi - olo) : 0);
                }
                b_queue = L - b_pre_dir - b_exec - b_notify;
            }
        } else {
            exec_tail.len = 0;
            if (exec_end > r->t4_enter) {
                iv_slice(rem.data, rem.len, r->t4_enter, exec_end, &tmp1);
                iv_subtract(tmp1.data, tmp1.len, worker_busy_acc.data, worker_busy_acc.len, &exec_tail);
            }
            rx_exec.len = 0;
            is_same_thread_rtc = (
                r->source == PKT_SRC_DPDK &&
                r->rx_pid == r->mux_pid &&
                r->rx_tid == r->mux_tid &&
                r->mux_tid != 0
            );
            if (is_linux && r->t2 > r->t1) {
                iv_slice(rem.data, rem.len, r->t1, r->t2, &tmp1);
                iv_subtract_hint(tmp1.data, tmp1.len, all_worker_user_exec->data, all_worker_user_exec->len, &user_exec_hint, &tmp2);
                if (r->rx_cpu != cached_rx_cpu || cached_rx_cl == NULL) {
                    cached_rx_cpu = r->rx_cpu;
                    cached_rx_cl = iv_map_get_or_create(claimed_kexec, (uint64_t)r->rx_cpu);
                }
                if (tmp2.len > 0 && cached_rx_cl->len > 0) {
                    iv_subtract(tmp2.data, tmp2.len, cached_rx_cl->data, cached_rx_cl->len, &rx_exec);
                } else {
                    IvVec sw = rx_exec; rx_exec = tmp2; tmp2 = sw;
                }
                if (rx_exec.len > 0) iv_extend_merged(cached_rx_cl, rx_exec.data, rx_exec.len);
            } else if (is_same_thread_rtc) {
                tmp4.len = 0;
                uint64_t pq = ((uint64_t)r->rx_port_id << 32) | (uint64_t)r->rx_queue_id;
                const I64Vec *pq_ts = bts_get(dpdk_burst_ts, pq);
                int64_t rtc_chunk_end = rtc_burst_end;
                if (pq_ts && pq_ts->len > 0) {
                    size_t l = 0, rr = pq_ts->len;
                    while (l < rr) {
                        size_t m = l + (rr - l) / 2;
                        if (pq_ts->data[m] <= r->t2) l = m + 1;
                        else rr = m;
                    }
                    if (l < pq_ts->len && pq_ts->data[l] < rtc_chunk_end) rtc_chunk_end = pq_ts->data[l];
                }
                if (rtc_chunk_end > r->t2) {
                    iv_slice(rem.data, rem.len, r->t2, rtc_chunk_end, &tmp1);
                    iv_subtract(tmp1.data, tmp1.len, worker_busy_acc.data, worker_busy_acc.len, &tmp2);
                    uint32_t n_chunk = has_any_dpdk ? chunk_cnt_get(chunk_cnts, pq, r->rx_t1_mono_ns) : 1;
                    uint32_t bl = 1;
                    if (r->rx_batch_len > bl) bl = r->rx_batch_len;
                    if (n_chunk > bl) bl = n_chunk;
                    int64_t free_len = iv_total_len(tmp2.data, tmp2.len);
                    if (free_len > 0) {
                        iv_take_prefix(tmp2.data, tmp2.len, free_len / (int64_t)bl, &tmp3);
                        for (size_t k = 0; k < tmp3.len; k++) IvVec_push(&tmp4, tmp3.data[k]);
                    }
                }
                if (r->has_t3 && r->t4_enter > r->t3) {
                    bool has_prev_busy = iv_overlaps(worker_busy_acc.data, worker_busy_acc.len, t_start, exec_end) ||
                        (t_start < r->t1 && iv_overlaps(worker_rtc_drive_acc.data, worker_rtc_drive_acc.len, t_start, r->t1));
                    if (!has_prev_busy) iv_slice_append(rem.data, rem.len, r->t3, r->t4_enter, &tmp4);
                }
                if (tmp4.len > 0) {
                    iv_merge_inplace(&tmp4);
                    IvVec sw = rx_exec; rx_exec = tmp4; tmp4 = sw;
                }
            }

            const IvVec *tx_sub_full = (tx_sub_pw && tx_sub_pw->len > 0)
                ? tx_sub_pw
                : iv_map_get(tx_submit_by_tid, (uint64_t)r->mux_tid);
            bool has_tx_submit = (tx_sub_full != NULL && tx_sub_full->len > 0);
            sync_tx.len = 0;
            if (is_linux &&
                (has_tx_submit || stack_is_uring || ring_is_uring[r->mux_ring_idx]) &&
                t6 > r->t5_exit &&
                r->tx_tid == r->mux_tid &&
                r->mux_tid != 0) {
                /* A filled socket-mux ring holds no idle or TX-submit record after its last one: past it the
                 * worker may have been idle, so the claim stops there (and the request is counted) */
                int64_t tx_hi = t6;
                if (c->cov_has[r->mux_ring_idx] && c->cov_end[r->mux_ring_idx] < t6) {
                    tx_hi = c->cov_end[r->mux_ring_idx];
                    sync_tx_clipped++;
                }
                iv_slice(rem.data, rem.len, r->t5_exit, tx_hi, &tmp1);
                if (tmp1.len > 0 && has_tx_submit) {
                    iv_slice(tx_sub_full->data, tx_sub_full->len, r->t5_exit, t6, &tmp2);
                    iv_intersect(tmp1.data, tmp1.len, tmp2.data, tmp2.len, &tmp3);
                    IvVec sw = tmp1; tmp1 = tmp3; tmp3 = sw;
                }
                if (tmp1.len > 0 && all_worker_user_exec->len > 0) {
                    iv_subtract(tmp1.data, tmp1.len, all_worker_user_exec->data, all_worker_user_exec->len, &tmp2);
                    IvVec sw = tmp1; tmp1 = tmp2; tmp2 = sw;
                }
                if (tmp1.len > 0 && claimed_sync_tx_acc.len > 0) {
                    iv_subtract(tmp1.data, tmp1.len, claimed_sync_tx_acc.data, claimed_sync_tx_acc.len, &tmp2);
                    IvVec sw = tmp1; tmp1 = tmp2; tmp2 = sw;
                }
                const IvVec *tx_kcl = iv_map_get(claimed_kexec, (uint64_t)r->tx_cpu);
                if (tmp1.len > 0 && tx_kcl && tx_kcl->len > 0) {
                    iv_subtract(tmp1.data, tmp1.len, tx_kcl->data, tx_kcl->len, &tmp2);
                    IvVec sw = tmp1; tmp1 = tmp2; tmp2 = sw;
                }
                if (tmp1.len > 0 && has_mux_idle) {
                    iv_subtract(tmp1.data, tmp1.len, mux_idle_full->data, mux_idle_full->len, &tmp2);
                    IvVec sw = tmp1; tmp1 = tmp2; tmp2 = sw;
                }
                if (tmp1.len > 0) {
                    IvVec sw = sync_tx; sync_tx = tmp1; tmp1 = sw;
                    iv_extend_merged(&claimed_sync_tx_acc, sync_tx.data, sync_tx.len);
                    iv_extend_merged(iv_map_get_or_create(claimed_kexec, (uint64_t)r->tx_cpu), sync_tx.data, sync_tx.len);
                }
            }

            exec_ivs.len = 0;
            for (size_t k = 0; k < exec_tail.len; k++) IvVec_push(&exec_ivs, exec_tail.data[k]);
            for (size_t k = 0; k < rx_exec.len; k++) IvVec_push(&exec_ivs, rx_exec.data[k]);
            for (size_t k = 0; k < sync_tx.len; k++) IvVec_push(&exec_ivs, sync_tx.data[k]);
            iv_merge_inplace(&exec_ivs);
            iv_subtract(rem.data, rem.len, exec_ivs.data, exec_ivs.len, &rem_wait);

            notify_parts.len = 0;
            if (r->t1 > t_start) {
                tmp1.len = 0;
                if (is_linux) {
                    Interval one = {t_start, r->t1};
                    iv_subtract(&one, 1, worker_busy_acc.data, worker_busy_acc.len, &tmp1);
                } else {
                    uint64_t pq = ((uint64_t)r->rx_port_id << 32) | (uint64_t)r->rx_queue_id;
                    const IvVec *di = iv_map_get(dpdk_idle_by_pq, pq);
                    if (di && di->len > 0) {
                        iv_slice(di->data, di->len, t_start, r->t1, &tmp2);
                        if (tmp2.len > 0) iv_subtract(tmp2.data, tmp2.len, worker_busy_acc.data, worker_busy_acc.len, &tmp1);
                    }
                }
                if (tmp1.len > 0 && worker_rtc_drive_acc.len > 0) {
                    iv_subtract(tmp1.data, tmp1.len, worker_rtc_drive_acc.data, worker_rtc_drive_acc.len, &tmp2);
                    IvVec sw = tmp1; tmp1 = tmp2; tmp2 = sw;
                }
                for (size_t k = 0; k < tmp1.len; k++) IvVec_push(&notify_parts, tmp1.data[k]);
            }

            if (!is_same_thread_rtc) {
                if (t3_eff > r->t2) {
                    if (has_mux_idle) {
                        iv_slice(mux_idle_full->data, mux_idle_full->len, r->t2, t3_eff, &tmp1);
                        const IvVec *wk = iv_map_get(wakeup_by_tid, (uint64_t)r->mux_tid);
                        if (wk && wk->len > 0) iv_slice_append(wk->data, wk->len, r->t2, t3_eff, &tmp1);
                        if (tmp1.len > 0) {
                            iv_merge_inplace(&tmp1);
                            iv_subtract(tmp1.data, tmp1.len, worker_busy_acc.data, worker_busy_acc.len, &tmp2);
                            for (size_t k = 0; k < tmp2.len; k++) IvVec_push(&notify_parts, tmp2.data[k]);
                        }
                    } else {
                        Interval one = {r->t2, t3_eff};
                        iv_subtract(&one, 1, worker_busy_acc.data, worker_busy_acc.len, &tmp1);
                        for (size_t k = 0; k < tmp1.len; k++) IvVec_push(&notify_parts, tmp1.data[k]);
                    }
                }
                if (r->has_t3 && r->t4_enter > r->t3) {
                    Interval one = {r->t3, r->t4_enter};
                    iv_subtract(&one, 1, worker_busy_acc.data, worker_busy_acc.len, &tmp1);
                    for (size_t k = 0; k < tmp1.len; k++) IvVec_push(&notify_parts, tmp1.data[k]);
                }
            }

            notify_ivs.len = 0;
            if (notify_parts.len > 0) {
                iv_merge_inplace(&notify_parts);
                iv_intersect(rem_wait.data, rem_wait.len, notify_parts.data, notify_parts.len, &notify_ivs);
            }
            iv_subtract(rem_wait.data, rem_wait.len, notify_ivs.data, notify_ivs.len, &queue_ivs);

            b_exec = iv_total_len(exec_ivs.data, exec_ivs.len);
            b_notify = iv_total_len(notify_ivs.data, notify_ivs.len);
            b_queue = iv_total_len(queue_ivs.data, queue_ivs.len);
            b_pre_dir = iv_total_len(pre_dir.data, pre_dir.len);
            b_pre_ind = iv_total_len(pre_ind.data, pre_ind.len);
        }

        int64_t b_sum = b_exec + b_notify + b_queue + b_pre_dir + b_pre_ind;
        int64_t err = (b_sum >= L) ? (b_sum - L) : (L - b_sum);
        if (err > max_err_ns) max_err_ns = err;
        if (b_exec < 0 || b_notify < 0 || b_queue < 0 || b_pre_dir < 0 || b_pre_ind < 0 || b_sum != L) {
            fprintf(stderr, "FATAL: 5-bucket conservation violated for req %u: sum=%" PRId64 " != L=%" PRId64 "\n",
                    r->request_id, b_sum, L);
            exit(1);
        }
        r->buckets[BKT_EXEC] = b_exec;
        r->buckets[BKT_NOTIFY_SYNC] = b_notify;
        r->buckets[BKT_QUEUE] = b_queue;
        r->buckets[BKT_PREEMPT_DIRECT] = b_pre_dir;
        r->buckets[BKT_PREEMPT_INDIRECT] = b_pre_ind;

        uint64_t pkey = ((uint64_t)r->mux_tid << 32) | ((uint64_t)r->mux_cpu << 16) | (uint64_t)r->tx_cpu;
        if (r->t5_exit > r->t4_enter) {
            iv_insert_merged(&worker_busy_acc, r->t4_enter, r->t5_exit);
            if (pkey != cached_pkey || cached_queried == NULL) {
                cached_pkey = pkey;
                cached_queried = iv_map_get_or_create(&preempt_queried_by_key, pkey);
            }
            IvVec *queried = cached_queried;
            if (queried->len == 0 || queried->data[queried->len - 1].hi <= r->t4_enter) {
                bool reuse_r_pre = (r->rx_cpu == r->mux_cpu && r->tx_cpu == r->mux_cpu &&
                                    r->t4_enter >= t_start && r->t5_exit <= t6);
                if (reuse_r_pre) {
                    if (r_pre.len > 0) {
                        iv_slice(r_pre.data, r_pre.len, r->t4_enter, r->t5_exit, &tmp2);
                        if (tmp2.len > 0) iv_extend_merged(&worker_preempt_acc, tmp2.data, tmp2.len);
                    }
                } else {
                    prev_exec_preempt_ivs(r, r->t4_enter, r->t5_exit,
                                          preempt_by_tid, irq_by_cpu, net_rx_softirq_by_cpu, &prev_ccache, &tmp2);
                    if (tmp2.len > 0) iv_extend_merged(&worker_preempt_acc, tmp2.data, tmp2.len);
                }
                iv_insert_merged(queried, r->t4_enter, r->t5_exit);
            } else {
                Interval span = {r->t4_enter, r->t5_exit};
                iv_subtract(&span, 1, queried->data, queried->len, &tmp1);
                if (tmp1.len > 0) {
                    bool reuse_r_pre = (r->rx_cpu == r->mux_cpu && r->tx_cpu == r->mux_cpu &&
                                        r->t4_enter >= t_start && r->t5_exit <= t6);
                    if (reuse_r_pre) {
                        if (r_pre.len > 0) {
                            for (size_t k = 0; k < tmp1.len; k++) {
                                iv_slice(r_pre.data, r_pre.len, tmp1.data[k].lo, tmp1.data[k].hi, &tmp2);
                                if (tmp2.len > 0) iv_extend_merged(&worker_preempt_acc, tmp2.data, tmp2.len);
                            }
                        }
                    } else {
                        for (size_t k = 0; k < tmp1.len; k++) {
                            prev_exec_preempt_ivs(r, tmp1.data[k].lo, tmp1.data[k].hi,
                                                  preempt_by_tid, irq_by_cpu, net_rx_softirq_by_cpu, &prev_ccache, &tmp2);
                            if (tmp2.len > 0) iv_extend_merged(&worker_preempt_acc, tmp2.data, tmp2.len);
                        }
                    }
                    iv_insert_merged(queried, r->t4_enter, r->t5_exit);
                }
            }
        }
        if (is_same_thread_rtc && r->has_t3 && r->t3 > r->t1) {
            iv_insert_merged(&worker_rtc_drive_acc, r->t1, r->t3);
            IvVec *rtc_q = iv_map_get_or_create(&rtc_preempt_queried_by_key, pkey);
            Interval span = {r->t1, r->t3};
            iv_subtract(&span, 1, rtc_q->data, rtc_q->len, &tmp1);
            if (tmp1.len > 0) {
                for (size_t k = 0; k < tmp1.len; k++) {
                    prev_exec_preempt_ivs(r, tmp1.data[k].lo, tmp1.data[k].hi,
                                          preempt_by_tid, irq_by_cpu, net_rx_softirq_by_cpu, &prev_ccache, &tmp2);
                    if (tmp2.len > 0) iv_extend_merged(&worker_rtc_drive_preempt_acc, tmp2.data, tmp2.len);
                }
                iv_insert_merged(rtc_q, r->t1, r->t3);
            }
        }
        if (r->has_t3) {
            if (seen_t3s.len == 0 || r->t3 > seen_t3s.data[seen_t3s.len - 1]) {
                I64Vec_push(&seen_t3s, r->t3);
            } else if (r->t3 < seen_t3s.data[seen_t3s.len - 1]) {
                size_t l = 0, rr = seen_t3s.len;
                while (l < rr) {
                    size_t m = l + (rr - l) / 2;
                    if (seen_t3s.data[m] < r->t3) l = m + 1;
                    else rr = m;
                }
                if (l == seen_t3s.len || seen_t3s.data[l] != r->t3) {
                    I64Vec_reserve(&seen_t3s, seen_t3s.len + 1);
                    memmove(&seen_t3s.data[l + 1], &seen_t3s.data[l], (seen_t3s.len - l) * sizeof(int64_t));
                    seen_t3s.data[l] = r->t3;
                    seen_t3s.len++;
                }
            }
        }
    }

    IvVec_free(&worker_busy_acc);
    IvVec_free(&worker_preempt_acc);
    IvVec_free(&worker_rtc_drive_acc);
    IvVec_free(&worker_rtc_drive_preempt_acc);
    IvVec_free(&claimed_sync_tx_acc);
    I64Vec_free(&seen_t3s);
    iv_map_free(&preempt_queried_by_key);
    iv_map_free(&rtc_preempt_queried_by_key);
    if (!c->shared_claimed_kexec) iv_map_free(&local_kexec);
    IvVec_free(&full); IvVec_free(&pre_ind); IvVec_free(&pre_dir); IvVec_free(&rem); IvVec_free(&rem_wait);
    IvVec_free(&r_pre); IvVec_free(&exec_tail); IvVec_free(&rx_exec); IvVec_free(&sync_tx); IvVec_free(&exec_ivs);
    IvVec_free(&notify_parts); IvVec_free(&notify_ivs); IvVec_free(&queue_ivs);
    IvVec_free(&tmp1); IvVec_free(&tmp2); IvVec_free(&tmp3); IvVec_free(&tmp4);
    c->max_err_ns = max_err_ns;
    c->sync_tx_clipped = sync_tx_clipped;
    return NULL;
}

static int64_t run_5bucket_attribution(
    MatchedVec *matched,
    const RingHdrVec *headers,
    const char *stack_name,
    bool is_afpacket,
    const PktVec *all_rx_pkts,
    const IvMap *preempt_by_tid,
    const IvMap *irq_by_cpu,
    const IvMap *net_rx_softirq_by_cpu,
    const IvMap *wakeup_by_tid,
    const IvMap *dpdk_idle_by_pq,
    const IvMap *mux_idle_by_pw,
    const IvMap *mux_idle_by_tid,
    const IvMap *tx_submit_by_pw,
    const IvMap *tx_submit_by_tid,
    const int64_t *cov_end,
    const uint8_t *cov_has,
    int64_t *sync_tx_clipped,
    U32Vec *flat_prec_ids
) {
    WorkerGroupMap wgroups;
    wgroup_init(&wgroups, 64);
    bool any_dpdk_matched = false;
    {
        uint64_t last_wk = UINT64_MAX;
        U32Vec *last_wv = NULL;
        for (size_t i = 0; i < matched->len; i++) {
            const MatchedRequest *mr = &matched->data[i];
            if (mr->source == PKT_SRC_DPDK) any_dpdk_matched = true;
            uint64_t wk = ((uint64_t)mr->mux_pid << 32) | (uint64_t)mr->mux_worker_id;
            if (wk != last_wk || last_wv == NULL) {
                last_wk = wk;
                last_wv = wgroup_get_or_create(&wgroups, wk);
                if (wgroups.len == 1) U32Vec_reserve(last_wv, matched->len);
            }
            U32Vec_push(last_wv, (uint32_t)i);
        }
    }

    BurstTsMap dpdk_burst_ts;
    bts_init(&dpdk_burst_ts, 32);
    if (any_dpdk_matched) {
        for (size_t i = 0; i < all_rx_pkts->len; i++) {
            const PktRec *p = &all_rx_pkts->data[i];
            if (p->source == PKT_SRC_DPDK) {
                uint64_t pq = ((uint64_t)p->port_id << 32) | (uint64_t)p->queue_id;
                I64Vec_push(bts_get_or_create(&dpdk_burst_ts, pq), p->t1_mono_ns);
            }
        }
        for (size_t i = 0; i < dpdk_burst_ts.cap; i++) {
            if (dpdk_burst_ts.slots[i].used && dpdk_burst_ts.slots[i].ts.len > 1) {
                I64Vec *v = &dpdk_burst_ts.slots[i].ts;
                qsort(v->data, v->len, sizeof(int64_t), cmp_i64);
                size_t u = 1;
                for (size_t k = 1; k < v->len; k++) {
                    if (v->data[k] != v->data[u - 1]) v->data[u++] = v->data[k];
                }
                v->len = u;
            }
        }
    }

    int64_t conservation_max_err_ns = 0;
    IvMap claimed_kernel_exec_by_cpu;
    iv_map_init(&claimed_kernel_exec_by_cpu, 64);

    bool stack_is_uring = (strcmp(stack_name, "epoll_uring") == 0);
    bool *ring_is_uring = (bool *)xcalloc(headers->len ? headers->len : 1, sizeof(bool));
    for (size_t i = 0; i < headers->len; i++) {
        ring_is_uring[i] = (strcmp(headers->data[i].driver_name, "epoll_uring") == 0);
    }

    int nt = get_num_threads();

    for (size_t wi = 0; wi < wgroups.cap; wi++) {
        if (!wgroups.slots[wi].used) continue;
        uint64_t w_key = wgroups.slots[wi].key;
        U32Vec *w_ids = &wgroups.slots[wi].req_ids;
        size_t wn = w_ids->len;
        if (wn == 0) continue;

        g_sort_matched_base = matched->data;
        bool w_sorted = true;
        for (size_t k = 1; k < wn; k++) {
            if (cmp_wreq_idx(&w_ids->data[k - 1], &w_ids->data[k]) > 0) { w_sorted = false; break; }
        }
        if (!w_sorted) qsort(w_ids->data, wn, sizeof(uint32_t), cmp_wreq_idx);

        /* Single pass: build flat_prec_ids, chunk_cnts (if DPDK), t5_exits,
         * all_worker_user_exec, and pref_max (if parallel candidate). */
        uint32_t w_flat_base = (uint32_t)flat_prec_ids->len;
        U32Vec_reserve(flat_prec_ids, flat_prec_ids->len + wn);
        ChunkCntMap chunk_cnts = {0};
        bool has_any_dpdk = false;
        IvVec all_worker_user_exec = {0};
        IvVec_reserve(&all_worker_user_exec, wn);
        int64_t *t5_exits = (int64_t *)xmalloc(wn * sizeof(int64_t));
        bool try_par = (nt > 1 && wgroups.len == 1 && wn >= 100000);
        int64_t *pref_max = try_par ? (int64_t *)xmalloc(wn * sizeof(int64_t)) : NULL;
        int64_t pm = INT64_MIN;

        uint32_t *fp_dst = flat_prec_ids->data + w_flat_base;
        for (size_t k = 0; k < wn; k++) {
            const MatchedRequest *p = &matched->data[w_ids->data[k]];
            fp_dst[k] = p->request_id;
            t5_exits[k] = p->t5_exit;
            int64_t ee = (p->t6 < p->t5_exit) ? p->t6 : p->t5_exit;
            if (ee > p->t4_enter) {
                all_worker_user_exec.data[all_worker_user_exec.len++] = (Interval){p->t4_enter, ee};
            }
            if (any_dpdk_matched && p->source == PKT_SRC_DPDK) {
                if (!has_any_dpdk) { chunk_cnt_init(&chunk_cnts, 64); has_any_dpdk = true; }
                uint64_t pq = ((uint64_t)p->rx_port_id << 32) | (uint64_t)p->rx_queue_id;
                chunk_cnt_inc(&chunk_cnts, pq, p->rx_t1_mono_ns);
            }
            if (pref_max) {
                int64_t hi_ts = (p->t6 > p->t5_exit) ? p->t6 : p->t5_exit;
                if (hi_ts > pm) pm = hi_ts;
                pref_max[k] = pm;
            }
        }
        flat_prec_ids->len += wn;
        iv_merge_inplace(&all_worker_user_exec);

        const IvVec *mux_idle_pw = iv_map_get(mux_idle_by_pw, w_key);
        const IvVec *tx_sub_pw = iv_map_get(tx_submit_by_pw, w_key);

        /* Try disjoint-cut parallelization when single worker & large trace */
        bool ran_parallel = false;
        if (try_par) {
            int64_t *suff_min = (int64_t *)xmalloc(wn * sizeof(int64_t));
            int64_t sm = INT64_MAX;
            for (size_t k = wn; k > 0; k--) {
                const MatchedRequest *p = &matched->data[w_ids->data[k - 1]];
                if (p->t_start < sm) sm = p->t_start;
                suff_min[k - 1] = sm;
            }
            size_t cuts[9];
            cuts[0] = 0;
            cuts[nt] = wn;
            bool ok = true;
            for (int t = 1; t < nt; t++) {
                size_t target = (wn * (size_t)t) / (size_t)nt;
                size_t found = 0;
                size_t max_rad = wn / (size_t)(nt * 2);
                for (size_t d = 0; d < max_rad; d++) {
                    if (target + d < wn && target + d > cuts[t - 1] && pref_max[target + d - 1] <= suff_min[target + d]) {
                        found = target + d;
                        break;
                    }
                    if (d > 0 && target > d && target - d > cuts[t - 1] && pref_max[target - d - 1] <= suff_min[target - d]) {
                        found = target - d;
                        break;
                    }
                }
                if (found == 0) { ok = false; break; }
                cuts[t] = found;
            }
            free(pref_max);
            free(suff_min);
            if (ok) {
                FiveBucketSliceCtx sctx[8];
                pthread_t sth[8];
                for (int t = 0; t < nt; t++) {
                    sctx[t] = (FiveBucketSliceCtx){
                        .matched = matched->data, .w_ids = w_ids->data,
                        .lo = cuts[t], .hi = cuts[t + 1], .w_flat_base = w_flat_base,
                        .t5_exits = t5_exits, .all_worker_user_exec = &all_worker_user_exec,
                        .is_afpacket = is_afpacket, .stack_is_uring = stack_is_uring,
                        .ring_is_uring = ring_is_uring, .has_any_dpdk = has_any_dpdk,
                        .chunk_cnts = &chunk_cnts, .dpdk_burst_ts = &dpdk_burst_ts,
                        .preempt_by_tid = preempt_by_tid, .irq_by_cpu = irq_by_cpu,
                        .net_rx_softirq_by_cpu = net_rx_softirq_by_cpu,
                        .wakeup_by_tid = wakeup_by_tid, .dpdk_idle_by_pq = dpdk_idle_by_pq,
                        .mux_idle_pw = mux_idle_pw, .mux_idle_by_tid = mux_idle_by_tid,
                        .tx_sub_pw = tx_sub_pw, .tx_submit_by_tid = tx_submit_by_tid,
                        .shared_claimed_kexec = NULL, .cov_end = cov_end, .cov_has = cov_has,
                        .max_err_ns = 0, .sync_tx_clipped = 0
                    };
                }
                for (int t = 1; t < nt; t++) pthread_create(&sth[t], NULL, run_5bucket_slice_fn, &sctx[t]);
                run_5bucket_slice_fn(&sctx[0]);
                for (int t = 1; t < nt; t++) pthread_join(sth[t], NULL);
                for (int t = 0; t < nt; t++) {
                    if (sctx[t].max_err_ns > conservation_max_err_ns) conservation_max_err_ns = sctx[t].max_err_ns;
                    *sync_tx_clipped += sctx[t].sync_tx_clipped;
                }
                ran_parallel = true;
            }
        }

        if (!ran_parallel) {
            FiveBucketSliceCtx sctx = {
                .matched = matched->data, .w_ids = w_ids->data,
                .lo = 0, .hi = wn, .w_flat_base = w_flat_base,
                .t5_exits = t5_exits, .all_worker_user_exec = &all_worker_user_exec,
                .is_afpacket = is_afpacket, .stack_is_uring = stack_is_uring,
                .ring_is_uring = ring_is_uring, .has_any_dpdk = has_any_dpdk,
                .chunk_cnts = &chunk_cnts, .dpdk_burst_ts = &dpdk_burst_ts,
                .preempt_by_tid = preempt_by_tid, .irq_by_cpu = irq_by_cpu,
                .net_rx_softirq_by_cpu = net_rx_softirq_by_cpu,
                .wakeup_by_tid = wakeup_by_tid, .dpdk_idle_by_pq = dpdk_idle_by_pq,
                .mux_idle_pw = mux_idle_pw, .mux_idle_by_tid = mux_idle_by_tid,
                .tx_sub_pw = tx_sub_pw, .tx_submit_by_tid = tx_submit_by_tid,
                .shared_claimed_kexec = &claimed_kernel_exec_by_cpu, .cov_end = cov_end, .cov_has = cov_has,
                .max_err_ns = 0, .sync_tx_clipped = 0
            };
            run_5bucket_slice_fn(&sctx);
            if (sctx.max_err_ns > conservation_max_err_ns) conservation_max_err_ns = sctx.max_err_ns;
            *sync_tx_clipped += sctx.sync_tx_clipped;
        }

        if (has_any_dpdk) chunk_cnt_free(&chunk_cnts);
        free(t5_exits);
        IvVec_free(&all_worker_user_exec);
    }

    free(ring_is_uring);
    iv_map_free(&claimed_kernel_exec_by_cpu);
    bts_free(&dpdk_burst_ts);
    wgroup_free(&wgroups);

    return conservation_max_err_ns;
}

/* ============================================================================
 * Statistics, JSON Output & Main Pipeline
 * ============================================================================ */

/* Python's round(val, decimals): glibc's %.*f rounds the double's exact binary value (ties to even), as
 * round() does. rint(val * 10^decimals) does not: the product itself rounds, e.g. 4680.2565 (just above
 * the tie) x 1000 = 4680256.5 exactly, which rint takes to 4680.256 where round() gives 4680.257. */
static void fprint_round(FILE *f, double val, int decimals) {
    char buf[64];
    snprintf(buf, sizeof(buf), "%.*f", decimals, val);
    if (buf[0] == '-' && strspn(buf + 1, "0.") == strlen(buf + 1))
        memmove(buf, buf + 1, strlen(buf)); /* avoid -0.0 */
    char *dot = strchr(buf, '.');
    if (dot) {
        char *end = buf + strlen(buf) - 1;
        while (end > dot + 1 && *end == '0') {
            *end-- = '\0';
        }
    }
    fputs(buf, f);
}

static void fprint_json_str(FILE *f, const char *s) {
    fputc('"', f);
    for (const unsigned char *p = (const unsigned char *)s; *p; p++) {
        switch (*p) {
            case '"': fputs("\\\"", f); break;
            case '\\': fputs("\\\\", f); break;
            case '\b': fputs("\\b", f); break;
            case '\f': fputs("\\f", f); break;
            case '\n': fputs("\\n", f); break;
            case '\r': fputs("\\r", f); break;
            case '\t': fputs("\\t", f); break;
            default:
                if (*p < 0x20) fprintf(f, "\\u%04x", *p);
                else fputc(*p, f);
                break;
        }
    }
    fputc('"', f);
}

static void format_ipv4_host(uint32_t ip, char *buf, size_t cap) {
    snprintf(buf, cap, "%u.%u.%u.%u",
             (ip >> 24) & 0xFFU, (ip >> 16) & 0xFFU,
             (ip >> 8) & 0xFFU, ip & 0xFFU);
}

static void mkdir_p_parent(const char *file_path) {
    char tmp[PATH_MAX];
    snprintf(tmp, sizeof(tmp), "%s", file_path);
    char *slash = strrchr(tmp, '/');
    if (!slash || slash == tmp) return;
    *slash = '\0';
    for (char *p = tmp + 1; *p; p++) {
        if (*p == '/') {
            *p = '\0';
            mkdir(tmp, 0755);
            *p = '/';
        }
    }
    mkdir(tmp, 0755);
}

static int cmp_str_ptr(const void *a, const void *b) {
    const char *sa = *(const char *const *)a;
    const char *sb = *(const char *const *)b;
    return strcmp(sa, sb);
}

typedef struct {
    int64_t t4_enter;
    int64_t t5_exit;
    uint32_t orig_idx;
} MuxSortKey;

static int cmp_mux_sort(const void *a, const void *b) {
    const MuxSortKey *x = (const MuxSortKey *)a;
    const MuxSortKey *y = (const MuxSortKey *)b;
    if (x->t4_enter != y->t4_enter) return (x->t4_enter > y->t4_enter) ? 1 : -1;
    if (x->t5_exit != y->t5_exit) return (x->t5_exit > y->t5_exit) ? 1 : -1;
    return (x->orig_idx > y->orig_idx) ? 1 : (x->orig_idx < y->orig_idx ? -1 : 0);
}

static int cmp_waterfall_idx(const void *a, const void *b) {
    uint32_t ia = *(const uint32_t *)a;
    uint32_t ib = *(const uint32_t *)b;
    const MatchedRequest *x = &g_sort_matched_base[ia];
    const MatchedRequest *y = &g_sort_matched_base[ib];
    if (x->total_ns != y->total_ns) return (x->total_ns < y->total_ns) ? 1 : -1;
    return (x->request_id > y->request_id) ? 1 : (x->request_id < y->request_id ? -1 : 0);
}

/* Per-PID TscCalibrator map */
typedef struct {
    uint32_t key;
    uint8_t used;
    uint64_t hz_hint;
    TscAnchorVec anchors;
    TscCalibrator cal;
} PidCalSlot;

typedef struct {
    PidCalSlot *slots;
    size_t cap;
    size_t len;
} PidCalMap;

static void pid_cal_init(PidCalMap *m, size_t c) {
    m->slots = (PidCalSlot *)xcalloc(c, sizeof(PidCalSlot));
    m->cap = c;
    m->len = 0;
}

static void pid_cal_free(PidCalMap *m) {
    for (size_t i = 0; i < m->cap; i++) {
        if (m->slots[i].used) {
            TscAnchorVec_free(&m->slots[i].anchors);
            tsc_cal_free(&m->slots[i].cal);
        }
    }
    free(m->slots);
    memset(m, 0, sizeof(*m));
}

static PidCalSlot *pid_cal_get_or_create(PidCalMap *m, uint32_t key) {
    if (m->len * 2 >= m->cap) {
        size_t nc = m->cap * 2;
        PidCalSlot *ns = (PidCalSlot *)xcalloc(nc, sizeof(PidCalSlot));
        for (size_t i = 0; i < m->cap; i++) {
            if (m->slots[i].used) {
                size_t h = (size_t)(hash_u64(m->slots[i].key) & (nc - 1));
                while (ns[h].used) h = (h + 1) & (nc - 1);
                ns[h] = m->slots[i];
            }
        }
        free(m->slots);
        m->slots = ns;
        m->cap = nc;
    }
    size_t h = (size_t)(hash_u64(key) & (m->cap - 1));
    while (m->slots[h].used) {
        if (m->slots[h].key == key) return &m->slots[h];
        h = (h + 1) & (m->cap - 1);
    }
    m->slots[h].used = 1;
    m->slots[h].key = key;
    m->len++;
    return &m->slots[h];
}

static const PidCalSlot *pid_cal_get(const PidCalMap *m, uint32_t key) {
    size_t h = (size_t)(hash_u64(key) & (m->cap - 1));
    while (m->slots[h].used) {
        if (m->slots[h].key == key) return &m->slots[h];
        h = (h + 1) & (m->cap - 1);
    }
    return NULL;
}

static const TscCalibrator *select_tsc_cal(
    uint32_t ring_idx, uint32_t pid,
    const TscCalibrator *global_cal,
    const TscCalibrator *ring_cals, size_t n_rings,
    const PidCalMap *pid_cals,
    TscCalibrator *fallback_cal,
    const RingHdrVec *headers,
    uint64_t global_tsc_hint
) {
    if (global_cal->len >= 2) return global_cal;
    if (ring_idx < n_rings && ring_cals[ring_idx].len >= 2) return &ring_cals[ring_idx];
    const PidCalSlot *pc = pid_cal_get(pid_cals, pid);
    if (pc && pc->cal.len >= 2) return &pc->cal;
    if (global_cal->len > 0) return global_cal;
    if (ring_idx < n_rings && ring_cals[ring_idx].len > 0) return &ring_cals[ring_idx];
    if (pc && pc->cal.len > 0) return &pc->cal;
    fallback_cal->len = 0;
    fallback_cal->tsc_hz_hint = (ring_idx < headers->len) ? headers->data[ring_idx].tsc_hz_hint : global_tsc_hint;
    return fallback_cal;
}

/* Per-port NicClockCalibrator map */
typedef struct {
    uint32_t port_id;
    uint8_t used;
    NicAnchorVec anchors;
    U64Vec t0_raws;
    NicClockCalibrator cal;
} PortNicSlot;

typedef struct {
    PortNicSlot *slots;
    size_t cap;
    size_t len;
} PortNicMap;

static void port_nic_init(PortNicMap *m, size_t c) {
    m->slots = (PortNicSlot *)xcalloc(c, sizeof(PortNicSlot));
    m->cap = c;
    m->len = 0;
}

static void port_nic_free(PortNicMap *m) {
    for (size_t i = 0; i < m->cap; i++) {
        if (m->slots[i].used) {
            NicAnchorVec_free(&m->slots[i].anchors);
            U64Vec_free(&m->slots[i].t0_raws);
            nic_cal_free(&m->slots[i].cal);
        }
    }
    free(m->slots);
    memset(m, 0, sizeof(*m));
}

static PortNicSlot *port_nic_get_or_create(PortNicMap *m, uint32_t port_id) {
    if (m->len * 2 >= m->cap) {
        size_t nc = m->cap * 2;
        PortNicSlot *ns = (PortNicSlot *)xcalloc(nc, sizeof(PortNicSlot));
        for (size_t i = 0; i < m->cap; i++) {
            if (m->slots[i].used) {
                size_t h = (size_t)(hash_u64(m->slots[i].port_id) & (nc - 1));
                while (ns[h].used) h = (h + 1) & (nc - 1);
                ns[h] = m->slots[i];
            }
        }
        free(m->slots);
        m->slots = ns;
        m->cap = nc;
    }
    size_t h = (size_t)(hash_u64(port_id) & (m->cap - 1));
    while (m->slots[h].used) {
        if (m->slots[h].port_id == port_id) return &m->slots[h];
        h = (h + 1) & (m->cap - 1);
    }
    m->slots[h].used = 1;
    m->slots[h].port_id = port_id;
    m->len++;
    return &m->slots[h];
}

static const NicClockCalibrator *port_nic_get(const PortNicMap *m, uint32_t port_id) {
    size_t h = (size_t)(hash_u64(port_id) & (m->cap - 1));
    while (m->slots[h].used) {
        if (m->slots[h].port_id == port_id) return &m->slots[h].cal;
        h = (h + 1) & (m->cap - 1);
    }
    return NULL;
}

/* Fast O(N) 3-way quickselect on a[lo..hi] (inclusive) so a[k] is in its sorted position
 * and all elements < k are <= a[k], all > k are >= a[k]. Handles duplicates in O(N)! */
static void quickselect_i64(int64_t *a, size_t lo, size_t hi, size_t k) {
    while (lo < hi) {
        size_t mid = lo + ((hi - lo) >> 1);
        /* Median-of-3 pivot */
        if (a[mid] < a[lo]) { int64_t t = a[lo]; a[lo] = a[mid]; a[mid] = t; }
        if (a[hi] < a[lo])  { int64_t t = a[lo]; a[lo] = a[hi];  a[hi] = t; }
        if (a[hi] < a[mid]) { int64_t t = a[mid]; a[mid] = a[hi]; a[hi] = t; }
        int64_t pivot = a[mid];

        /* Dutch National Flag 3-way partition */
        size_t lt = lo, i = lo, gt = hi;
        while (i <= gt) {
            int64_t v = a[i];
            if (v < pivot) {
                a[i] = a[lt]; a[lt] = v;
                lt++; i++;
            } else if (v > pivot) {
                a[i] = a[gt]; a[gt] = v;
                if (gt == 0) break;
                gt--;
            } else {
                i++;
            }
        }
        if (k < lt) {
            if (lt == 0) return;
            hi = lt - 1;
        } else if (k > gt) {
            lo = gt + 1;
        } else {
            return;
        }
    }
}

/* Compute exact percentile on unsorted a[0..n-1] using quickselect (mutates a).
 * If called in ascending order of p (e.g. 0.50, 0.90, 0.95, 0.99, 0.999) with
 * *lo_bound updated, each subsequent quantile only scans the remaining right tail! */
static double percentile_select_i64(int64_t *a, size_t n, double p, size_t *lo_bound) {
    if (n == 0) return 0.0;
    if (n == 1) return (double)a[0];
    double idx = p * (double)(n - 1);
    size_t lo = (size_t)floor(idx);
    size_t hi = (size_t)ceil(idx);
    if (hi >= n) hi = n - 1;
    size_t start = *lo_bound;
    if (lo < start) start = 0;
    quickselect_i64(a, start, n - 1, lo);
    int64_t vlo = a[lo];
    *lo_bound = lo;
    if (lo == hi) return (double)vlo;
    /* Minimum of a[lo+1..n-1] is a[hi] in sorted order */
    int64_t vhi = a[lo + 1];
    for (size_t i = lo + 2; i < n; i++) {
        if (a[i] < vhi) vhi = a[i];
    }
    double frac = idx - (double)lo;
    return (double)vlo + frac * ((double)vhi - (double)vlo);
}

static void write_stage_summary(FILE *f, const char *name, I64Vec *vals, bool trailing_comma, double *out_p99) {
    fprintf(f, "    \"%s\": {\n", name);
    size_t n = vals->len;
    if (n == 0) {
        if (out_p99) *out_p99 = 0.0;
        fputs("      \"count\": 0,\n"
              "      \"mean\": 0.0,\n"
              "      \"min\": 0,\n"
              "      \"p50\": 0.0,\n"
              "      \"p90\": 0.0,\n"
              "      \"p95\": 0.0,\n"
              "      \"p99\": 0.0,\n"
              "      \"p999\": 0.0,\n"
              "      \"max\": 0\n", f);
    } else {
        int64_t vmin = vals->data[0], vmax = vals->data[0];
        __int128 sum = 0;
        for (size_t i = 0; i < n; i++) {
            int64_t v = vals->data[i];
            sum += v;
            if (v < vmin) vmin = v;
            if (v > vmax) vmax = v;
        }
        double mean = (double)sum / (double)n;
        double p50, p90, p95, p99, p999;
        if (vmin == vmax) {
            p50 = p90 = p95 = p99 = p999 = (double)vmin;
        } else {
            size_t lb = 0;
            p50  = percentile_select_i64(vals->data, n, 0.50,  &lb);
            p90  = percentile_select_i64(vals->data, n, 0.90,  &lb);
            p95  = percentile_select_i64(vals->data, n, 0.95,  &lb);
            p99  = percentile_select_i64(vals->data, n, 0.99,  &lb);
            p999 = percentile_select_i64(vals->data, n, 0.999, &lb);
        }
        if (out_p99) *out_p99 = p99;
        fprintf(f, "      \"count\": %zu,\n", n);
        fputs("      \"mean\": ", f); fprint_round(f, mean, 3); fputs(",\n", f);
        fprintf(f, "      \"min\": %" PRId64 ",\n", vmin);
        fputs("      \"p50\": ", f); fprint_round(f, p50, 3); fputs(",\n", f);
        fputs("      \"p90\": ", f); fprint_round(f, p90, 3); fputs(",\n", f);
        fputs("      \"p95\": ", f); fprint_round(f, p95, 3); fputs(",\n", f);
        fputs("      \"p99\": ", f); fprint_round(f, p99, 3); fputs(",\n", f);
        fputs("      \"p999\": ", f); fprint_round(f, p999, 3); fputs(",\n", f);
        fprintf(f, "      \"max\": %" PRId64 "\n", vmax);
    }
    fprintf(f, "    }%s\n", trailing_comma ? "," : "");
}

/* conditional_bands_ns: requests ranked ascending by their bucket total (the sum of the 5 buckets),
 * ties by request_id; a band [lo, hi) per mille holds ranks floor(lo*n/1000) <= r < floor(hi*n/1000). */
typedef struct {
    int64_t total;
    uint32_t request_id;
    uint32_t idx;
} BandKey;

static inline bool band_key_lt(const BandKey *x, const BandKey *y) {
    return x->total < y->total || (x->total == y->total && x->request_id < y->request_id);
}

static int cmp_band_key(const void *a, const void *b) {
    const BandKey *x = (const BandKey *)a, *y = (const BandKey *)b;
    return band_key_lt(x, y) ? -1 : (band_key_lt(y, x) ? 1 : 0);
}

/* Puts a[k] in its sorted position within a[lo..hi), smaller keys before it, larger after (keys are
 * distinct: request_ids are). Quickselect with a median-of-3 pivot; qsort past a depth bound. */
static void band_key_select(BandKey *a, size_t lo, size_t hi, size_t k) {
    BandKey t;
    int depth = 0;
    while (hi - lo > 16) {
        if (++depth > 128) {
            qsort(a + lo, hi - lo, sizeof(*a), cmp_band_key);
            return;
        }
        size_t mid = lo + (hi - lo) / 2, last = hi - 1;
        if (band_key_lt(&a[mid], &a[lo])) { t = a[lo]; a[lo] = a[mid]; a[mid] = t; }
        if (band_key_lt(&a[last], &a[lo])) { t = a[lo]; a[lo] = a[last]; a[last] = t; }
        if (band_key_lt(&a[last], &a[mid])) { t = a[mid]; a[mid] = a[last]; a[last] = t; }
        BandKey pivot = a[mid];
        a[mid] = a[last]; a[last] = pivot;
        size_t store = lo;
        for (size_t i = lo; i < last; i++) {
            if (band_key_lt(&a[i], &pivot)) { t = a[i]; a[i] = a[store]; a[store] = t; store++; }
        }
        a[last] = a[store]; a[store] = pivot;
        if (k == store) return;
        if (k < store) hi = store;
        else lo = store + 1;
    }
    for (size_t i = lo + 1; i < hi; i++) {
        t = a[i];
        size_t j = i;
        while (j > lo && band_key_lt(&t, &a[j - 1])) { a[j] = a[j - 1]; j--; }
        a[j] = t;
    }
}

/* Writes the "conditional_bands_ns" member (no trailing comma or newline): per band its rank bounds'
 * percents, size, min/max bucket total and the mean of each bucket and of the total over its requests. */
static void write_conditional_bands(FILE *out, const MatchedRequest *m, size_t n) {
    static const char *BUCKET_NAMES[NUM_BUCKETS] = {
        "exec", "notify_sync", "queue", "preempt_direct", "preempt_indirect"
    };
    static const struct { const char *name, *pct_lo, *pct_hi; uint64_t lo_pm, hi_pm; } BANDS[] = {
        {"p50", "49.5", "50.5", 495, 505},
        {"p99", "98.5", "99.5", 985, 995},
    };
    const size_t n_bands = sizeof(BANDS) / sizeof(BANDS[0]);
    BandKey *keys = (BandKey *)xmalloc((n ? n : 1) * sizeof(BandKey));
    for (size_t i = 0; i < n; i++) {
        int64_t tot = 0;
        for (int b = 0; b < NUM_BUCKETS; b++) tot += m[i].buckets[b];
        keys[i] = (BandKey){tot, m[i].request_id, (uint32_t)i};
    }
    fputs("  \"conditional_bands_ns\": {\n", out);
    /* Bands are disjoint and ascending, so each selection only partitions what lies right of the last. */
    size_t done = 0;
    for (size_t bi = 0; bi < n_bands; bi++) {
        size_t lo = (size_t)((BANDS[bi].lo_pm * (uint64_t)n) / 1000);
        size_t hi = (size_t)((BANDS[bi].hi_pm * (uint64_t)n) / 1000);
        if (lo < hi) {
            band_key_select(keys, done, n, lo);
            if (hi < n) band_key_select(keys, lo, n, hi);
            done = hi;
        }
        fprintf(out, "    \"%s\": {\n", BANDS[bi].name);
        fprintf(out, "      \"pct_lo\": %s,\n      \"pct_hi\": %s,\n", BANDS[bi].pct_lo, BANDS[bi].pct_hi);
        fprintf(out, "      \"n\": %zu,\n", hi - lo);
        if (lo < hi) {
            int64_t t_lo = keys[lo].total, t_hi = keys[lo].total;
            __int128 t_sum = 0, b_sum[NUM_BUCKETS] = {0};
            for (size_t r = lo; r < hi; r++) {
                const BandKey *k = &keys[r];
                if (k->total < t_lo) t_lo = k->total;
                if (k->total > t_hi) t_hi = k->total;
                t_sum += k->total;
                for (int b = 0; b < NUM_BUCKETS; b++) b_sum[b] += m[k->idx].buckets[b];
            }
            double bn = (double)(hi - lo);
            fprintf(out, "      \"total_lo_ns\": %" PRId64 ",\n      \"total_hi_ns\": %" PRId64 ",\n", t_lo, t_hi);
            fputs("      \"total_mean_ns\": ", out); fprint_round(out, (double)t_sum / bn, 3); fputs(",\n", out);
            fputs("      \"mean_ns\": {", out);
            for (int b = 0; b < NUM_BUCKETS; b++) {
                fprintf(out, "%s\"%s\": ", b ? ", " : "", BUCKET_NAMES[b]);
                fprint_round(out, (double)b_sum[b] / bn, 3);
            }
        } else {
            fputs("      \"total_lo_ns\": null,\n      \"total_hi_ns\": null,\n      \"total_mean_ns\": null,\n", out);
            fputs("      \"mean_ns\": {", out);
            for (int b = 0; b < NUM_BUCKETS; b++) fprintf(out, "%s\"%s\": null", b ? ", " : "", BUCKET_NAMES[b]);
        }
        fprintf(out, "}\n    }%s\n", bi + 1 < n_bands ? "," : "");
    }
    fputs("  }", out);
    free(keys);
}

/* Parallel worker contexts for calibrate, pkt_index, join_mux, and buckets */
typedef struct {
    PktRec *pkts;
    size_t lo, hi;
    bool dpdk_hw_rx_ts, ebpf_hw_rx_ts;
    const EbpfMeta *ebpf_meta;
    const TscCalibrator *global_cal;
    const TscCalibrator *ring_cals;
    size_t n_rings;
    const PidCalMap *pid_cals;
    const RingHdrVec *headers;
    uint64_t global_tsc_hint;
    const PortNicMap *port_nics;
    const NicClockCalibrator *nic_cal_global;
    const PhcCalibrator *phc_cal;
    int64_t t0_invalid_count;
    bool has_dpdk_pkts;
} CalRxCtx;

static void *cal_rx_fn(void *arg) {
    CalRxCtx *c = (CalRxCtx *)arg;
    TscCalibrator fallback_cal = {0};
    int64_t t0_inv = 0;
    bool has_dpdk = false;
    for (size_t i = c->lo; i < c->hi; i++) {
        PktRec *p = &c->pkts[i];
        if (p->source == PKT_SRC_DPDK) {
            has_dpdk = true;
            const TscCalibrator *cal = select_tsc_cal(p->ring_idx, p->pid, c->global_cal, c->ring_cals, c->n_rings, c->pid_cals, &fallback_cal, c->headers, c->global_tsc_hint);
            int64_t t1 = tsc_cal_to_mono(cal, p->raw_ts);
            p->t1_mono_ns = t1;
            p->t2_or_t6_mono_ns = t1;
            if (c->dpdk_hw_rx_ts && (p->flags & SB_DPDK_FLAG_HAS_T0_HW) && p->t0_raw != 0) {
                const NicClockCalibrator *ncal = port_nic_get(c->port_nics, p->port_id);
                if (!ncal || ncal->len == 0) ncal = c->nic_cal_global;
                if (ncal != NULL) {
                    int64_t t0 = 0;
                    if (nic_cal_convert(ncal, p->t0_raw, t1, &t0)) {
                        p->has_t0 = 1;
                        p->t0_mono_ns = t0;
                    } else {
                        t0_inv++;
                    }
                }
            }
        } else {
            int64_t t2 = (int64_t)p->raw_ts;
            p->t2_or_t6_mono_ns = t2;
            int64_t t1 = t2;
            if ((p->flags & SB_EBPF_FLAG_HAS_T1_SW) && p->t1_sw_raw != 0) {
                int64_t raw_sw = (int64_t)p->t1_sw_raw;
                int64_t d = (t2 >= raw_sw) ? (t2 - raw_sw) : (raw_sw - t2);
                if (d <= MAX_SKB_TS_DIFF_NS) {
                    t1 = raw_sw;
                    p->t1_sw_valid = 1;
                } else if (c->ebpf_meta->has_mono_minus_rt) {
                    int64_t cand = raw_sw + c->ebpf_meta->mono_minus_rt_ns;
                    int64_t dc = (t2 >= cand) ? (t2 - cand) : (cand - t2);
                    if (dc <= MAX_SKB_TS_DIFF_NS) {
                        t1 = cand;
                        p->t1_sw_valid = 1;
                    }
                }
            }
            /* The in-kernel tracer's TSC T1 shares its T2's clock: T2 < T1 is not moved here,
             * the join counts it as a monotonic clamp. */
            if (t1 > t2 && !(p->flags & SB_EBPF_FLAG_T1_TSC)) t1 = t2;
            p->t1_mono_ns = t1;
            if (c->ebpf_hw_rx_ts && (p->flags & SB_EBPF_FLAG_HAS_T0_HW) && p->t0_raw != 0) {
                int64_t t0 = 0;
                bool ok;
                if (c->headers->data[p->ring_idx].clock_domain == SB_RING_CLOCK_TSC) {
                    t0 = p->t0_tsc_mono_ns;
                    ok = p->has_t0_tsc && t1 - t0 >= 0 && t1 - t0 <= MAX_T0_SANITY_NS;
                } else {
                    ok = phc_cal_convert(c->phc_cal, (int64_t)p->t0_raw, t1, &t0);
                }
                if (ok) {
                    p->has_t0 = 1;
                    p->t0_mono_ns = t0;
                } else {
                    t0_inv++;
                }
            }
        }
    }
    c->t0_invalid_count = t0_inv;
    c->has_dpdk_pkts = has_dpdk;
    return NULL;
}

typedef struct {
    MuxReqRec *mux;
    size_t lo, hi;
    const TscCalibrator *global_cal;
    const TscCalibrator *ring_cals;
    size_t n_rings;
    const PidCalMap *pid_cals;
    const RingHdrVec *headers;
    uint64_t global_tsc_hint;
} CalMuxCtx;

static void *cal_mux_fn(void *arg) {
    CalMuxCtx *c = (CalMuxCtx *)arg;
    TscCalibrator fallback_cal = {0};
    uint32_t last_ridx = UINT32_MAX;
    const TscCalibrator *last_cal = NULL;
    for (size_t i = c->lo; i < c->hi; i++) {
        MuxReqRec *m = &c->mux[i];
        const TscCalibrator *cal;
        if (m->ring_idx == last_ridx) {
            cal = last_cal;
        } else {
            cal = select_tsc_cal(m->ring_idx, m->pid, c->global_cal, c->ring_cals, c->n_rings, c->pid_cals, &fallback_cal, c->headers, c->global_tsc_hint);
            last_ridx = m->ring_idx;
            last_cal = cal;
        }
        uint64_t t5_raw = m->t5_send_exit_raw;
        m->t5_exit_mono_ns = tsc_cal_to_mono(cal, t5_raw);
        m->t5_enter_mono_ns = (m->dt5_send_enter != SB_DELTA_NONE)
            ? tsc_cal_to_mono(cal, t5_raw - m->dt5_send_enter)
            : m->t5_exit_mono_ns;
        m->t4_exit_mono_ns = (m->dt4_recv_exit != SB_DELTA_NONE)
            ? tsc_cal_to_mono(cal, t5_raw - m->dt4_recv_exit)
            : m->t5_enter_mono_ns;
        m->t4_enter_mono_ns = (m->dt4_recv_enter != SB_DELTA_NONE)
            ? tsc_cal_to_mono(cal, t5_raw - m->dt4_recv_enter)
            : m->t4_exit_mono_ns;
        if ((m->flags & SB_MUX_FLAG_HAS_T3) && m->dt3_epoll_ret != SB_DELTA_NONE) {
            m->has_t3 = 1;
            m->t3_mono_ns = tsc_cal_to_mono(cal, t5_raw - m->dt3_epoll_ret);
        } else {
            m->has_t3 = 0;
        }
    }
    return NULL;
}

typedef struct {
    PacketIndex *ix;
    const PktRec *pkts;
    size_t n_pkts;
} BuildIdxCtx;

static void *build_idx_fn(void *arg) {
    BuildIdxCtx *c = (BuildIdxCtx *)arg;
    pkt_index_build(c->ix, c->pkts, c->n_pkts);
    return NULL;
}

typedef struct {
    const MuxReqRec *all_mux;
    const MuxSortKey *msort;
    size_t lo, hi;
    const IsnMap *rx_isn_4t;
    const IsnMap *tx_isn_4t;
    const PacketIndex *rx_index;
    const PacketIndex *tx_index;
    bool dpdk_hw_rx_ts, ebpf_hw_rx_ts;
    bool t_start_sw;
    MatchedRequest *out_buf;
    uint8_t *status; /* 0 = needs fallback, 1 = fast-matched */
    int64_t stale_t3;
    int64_t clamps[NUM_CLAMPS];
} JoinChunkCtx;

static void *join_chunk_fn(void *arg) {
    JoinChunkCtx *c = (JoinChunkCtx *)arg;
    const MuxReqRec *all_mux = c->all_mux;
    const MuxSortKey *msort = c->msort;
    const PacketIndex *rx_index = c->rx_index;
    const PacketIndex *tx_index = c->tx_index;
    size_t rx_mask = rx_index->end4_cap - 1;
    size_t tx_mask = tx_index->end4_cap - 1;

    typedef struct {
        size_t h4_rx; size_t h4_tx;
        uint32_t rx_end_seq; uint32_t tx_end_seq;
        uint8_t valid;
    } PfSlot;
    PfSlot pf_ring[32];
    memset(pf_ring, 0, sizeof(pf_ring));
    const size_t PF1 = 16, PF2 = 8;

    size_t init_n = (c->hi - c->lo < PF1) ? (c->hi - c->lo) : PF1;
    for (size_t d = 0; d < init_n; d++) {
        size_t j = c->lo + d;
        const MuxReqRec *mj = &all_mux[msort ? msort[j].orig_idx : j];
        uint32_t rb = 0, tb = 0;
        if (mj->srv_ip != 0 &&
            isn_map_get(c->rx_isn_4t, mj->cli_ip, mj->cli_port, mj->srv_ip, mj->srv_port, mj->t4_enter_mono_ns, &rb) &&
            isn_map_get(c->tx_isn_4t, mj->cli_ip, mj->cli_port, mj->srv_ip, mj->srv_port, mj->t4_enter_mono_ns, &tb)) {
            uint32_t rseq = rb + mj->rx_bytes_end;
            uint32_t tseq = tb + mj->tx_bytes_end;
            size_t hr = (size_t)(hash_end_key(mj->cli_ip, mj->cli_port, mj->srv_ip, mj->srv_port, rseq) & rx_mask);
            size_t ht = (size_t)(hash_end_key(mj->cli_ip, mj->cli_port, mj->srv_ip, mj->srv_port, tseq) & tx_mask);
            __builtin_prefetch(&rx_index->end4_head[hr], 0, 1);
            __builtin_prefetch(&tx_index->end4_head[ht], 0, 1);
            pf_ring[j & 31] = (PfSlot){hr, ht, rseq, tseq, 1};
        } else {
            pf_ring[j & 31].valid = 0;
        }
    }
    size_t init_k = (c->hi - c->lo < PF2) ? (c->hi - c->lo) : PF2;
    for (size_t d = 0; d < init_k; d++) {
        size_t k = c->lo + d;
        if (pf_ring[k & 31].valid) {
            uint32_t rc = rx_index->end4_head[pf_ring[k & 31].h4_rx];
            uint32_t tc = tx_index->end4_head[pf_ring[k & 31].h4_tx];
            if (rc != 0) __builtin_prefetch(&rx_index->pkts[rc - 1], 0, 1);
            if (tc != 0) __builtin_prefetch(&tx_index->pkts[tc - 1], 0, 1);
        }
    }

    int64_t stale_t3 = 0;
    int64_t clamps[NUM_CLAMPS] = {0};

    for (size_t i = c->lo; i < c->hi; i++) {
        size_t j = i + PF1;
        if (j < c->hi) {
            const MuxReqRec *mj = &all_mux[msort ? msort[j].orig_idx : j];
            uint32_t rb = 0, tb = 0;
            if (mj->srv_ip != 0 &&
                isn_map_get(c->rx_isn_4t, mj->cli_ip, mj->cli_port, mj->srv_ip, mj->srv_port, mj->t4_enter_mono_ns, &rb) &&
                isn_map_get(c->tx_isn_4t, mj->cli_ip, mj->cli_port, mj->srv_ip, mj->srv_port, mj->t4_enter_mono_ns, &tb)) {
                uint32_t rseq = rb + mj->rx_bytes_end;
                uint32_t tseq = tb + mj->tx_bytes_end;
                size_t hr = (size_t)(hash_end_key(mj->cli_ip, mj->cli_port, mj->srv_ip, mj->srv_port, rseq) & rx_mask);
                size_t ht = (size_t)(hash_end_key(mj->cli_ip, mj->cli_port, mj->srv_ip, mj->srv_port, tseq) & tx_mask);
                __builtin_prefetch(&rx_index->end4_head[hr], 0, 1);
                __builtin_prefetch(&tx_index->end4_head[ht], 0, 1);
                pf_ring[j & 31] = (PfSlot){hr, ht, rseq, tseq, 1};
            } else {
                pf_ring[j & 31].valid = 0;
            }
        }
        size_t k = i + PF2;
        if (k < c->hi && pf_ring[k & 31].valid) {
            uint32_t rc = rx_index->end4_head[pf_ring[k & 31].h4_rx];
            uint32_t tc = tx_index->end4_head[pf_ring[k & 31].h4_tx];
            if (rc != 0) __builtin_prefetch(&rx_index->pkts[rc - 1], 0, 1);
            if (tc != 0) __builtin_prefetch(&tx_index->pkts[tc - 1], 0, 1);
        }

        const PfSlot *ps = &pf_ring[i & 31];
        if (!ps->valid) {
            c->status[i] = 0;
            continue;
        }
        const MuxReqRec *m = &all_mux[msort ? msort[i].orig_idx : i];
        const PktRec *rx_pkt = pkt_index_find_end4_fast(rx_index, ps->h4_rx, m->cli_ip, m->cli_port, m->srv_ip, m->srv_port, ps->rx_end_seq, m->t4_exit_mono_ns, true);
        const PktRec *tx_pkt = pkt_index_find_end4_fast(tx_index, ps->h4_tx, m->cli_ip, m->cli_port, m->srv_ip, m->srv_port, ps->tx_end_seq, m->t5_enter_mono_ns, false);
        if (!rx_pkt || !tx_pkt) {
            c->status[i] = 0;
            continue;
        }

        bool has_t0 = (rx_pkt->has_t0 != 0);
        int64_t t0 = rx_pkt->t0_mono_ns;
        int64_t t1 = rx_pkt->t1_mono_ns;
        int64_t t2 = rx_pkt->t2_or_t6_mono_ns;
        bool has_t3 = (m->has_t3 != 0);
        int64_t t3 = m->t3_mono_ns;
        int64_t t4_enter = m->t4_enter_mono_ns;
        int64_t t4_exit = m->t4_exit_mono_ns;
        int64_t t5_enter = m->t5_enter_mono_ns;
        int64_t t5_exit = m->t5_exit_mono_ns;
        int64_t t6 = tx_pkt->t2_or_t6_mono_ns;

        if (has_t0 && t1 < t0) { t1 = t0; clamps[CLAMP_T1_LT_T0]++; }
        if (t2 < t1) { t2 = t1; clamps[CLAMP_T2_LT_T1]++; }
        if (has_t3 && t3 < t2) { has_t3 = false; stale_t3++; }
        if (has_t3) {
            if (t4_enter < t3) { t4_enter = t3; clamps[CLAMP_T4_ENTER_LT_T3]++; }
        } else {
            if (t4_enter < t2) { t4_enter = t2; clamps[CLAMP_T4_ENTER_LT_T2]++; }
        }
        if (t4_exit < t4_enter) { t4_exit = t4_enter; clamps[CLAMP_T4_EXIT_LT_T4_ENTER]++; }
        if (t5_enter < t4_exit) { t5_enter = t4_exit; clamps[CLAMP_T5_ENTER_LT_T4_EXIT]++; }
        if (t5_exit < t5_enter) { t5_exit = t5_enter; clamps[CLAMP_T5_EXIT_LT_T5_ENTER]++; }
        if (t6 < t5_enter) { t6 = t5_enter; clamps[CLAMP_T6_LT_T5_ENTER]++; }

        bool nic_t0 = ((rx_pkt->source == PKT_SRC_DPDK) ? c->dpdk_hw_rx_ts : c->ebpf_hw_rx_ts) && has_t0;
        bool use_t0 = nic_t0 && !c->t_start_sw;
        int64_t t_start = use_t0 ? t0 : t1;
        int64_t total_ns = t6 - t_start;

        MatchedRequest *mr = &c->out_buf[i];
        mr->request_id = 0;
        mr->source = rx_pkt->source;
        mr->has_t0 = use_t0 ? 1 : 0;
        mr->nic_t0 = nic_t0 ? 1 : 0;
        mr->has_t3 = has_t3 ? 1 : 0;
        mr->rx_t1_sw_valid = rx_pkt->t1_sw_valid;
        mr->cli_ip = m->cli_ip;
        mr->cli_port = m->cli_port;
        mr->srv_ip = m->srv_ip;
        mr->srv_port = m->srv_port;
        mr->mux_ring_idx = m->ring_idx;
        mr->mux_pid = m->pid;
        mr->mux_tid = m->tid;
        mr->mux_worker_id = m->worker_id;
        mr->mux_cpu = m->cpu;
        mr->rx_cpu = rx_pkt->cpu;
        mr->tx_cpu = tx_pkt->cpu;
        mr->rx_port_id = rx_pkt->port_id;
        mr->rx_queue_id = rx_pkt->queue_id;
        mr->rx_batch_len = rx_pkt->batch_len;
        mr->rx_pid = rx_pkt->pid;
        mr->rx_tid = rx_pkt->tid;
        mr->tx_tid = tx_pkt->tid;
        mr->rx_t1_mono_ns = rx_pkt->t1_mono_ns;
        mr->t0 = t0; mr->t1 = t1; mr->t2 = t2; mr->t3 = t3;
        mr->t4_enter = t4_enter; mr->t4_exit = t4_exit;
        mr->t5_enter = t5_enter; mr->t5_exit = t5_exit;
        mr->t6 = t6; mr->t_start = t_start; mr->total_ns = total_ns;
        mr->prec_off = 0; mr->prec_len = 0;
        mr->rx_pkt_idx = (uint32_t)(rx_pkt - rx_index->pkts);
        mr->tx_pkt_idx = (uint32_t)(tx_pkt - tx_index->pkts);
        c->status[i] = 1;
    }
    c->stale_t3 = stale_t3;
    memcpy(c->clamps, clamps, sizeof(clamps));
    return NULL;
}

typedef struct {
    SchedRec *sched;
    size_t n_sched;
    const U32Set *stack_tids;
    IvMap *preempt_by_tid;
    IvMap *irq_by_cpu;
    IvMap *net_rx_softirq_by_cpu;
    IvMap *wakeup_by_tid;
} BuildSchedCtx;

static void *build_sched_fn(void *arg) {
    BuildSchedCtx *c = (BuildSchedCtx *)arg;
    build_sched_intervals(c->sched, c->n_sched, c->stack_tids,
                          c->preempt_by_tid, c->irq_by_cpu,
                          c->net_rx_softirq_by_cpu, c->wakeup_by_tid);
    return NULL;
}

typedef struct {
    const MatchedRequest *matched;
    size_t lo, hi;
    size_t st_cnt[10];
    __int128 st_sum[10];
    int64_t st_min[10], st_max[10];
    __int128 b_sums[NUM_BUCKETS];
    int64_t b_mins[NUM_BUCKETS], b_maxs[NUM_BUCKETS];
    bool any_matched_t0;
    int64_t t1_sw_matched_count;
} StatsChunkCtx;

static void *stats_chunk_fn(void *arg) {
    StatsChunkCtx *c = (StatsChunkCtx *)arg;
    for (int s = 0; s < 10; s++) { c->st_cnt[s] = 0; c->st_sum[s] = 0; c->st_min[s] = INT64_MAX; c->st_max[s] = INT64_MIN; }
    for (int b = 0; b < NUM_BUCKETS; b++) { c->b_sums[b] = 0; c->b_mins[b] = INT64_MAX; c->b_maxs[b] = INT64_MIN; }
    bool any_t0 = false;
    int64_t t1_sw = 0;
    const MatchedRequest *m = c->matched;
    for (size_t i = c->lo; i < c->hi; i++) {
        const MatchedRequest *r = &m[i];
        if (r->has_t0) any_t0 = true;
        if (r->source == PKT_SRC_EBPF && r->rx_t1_sw_valid) t1_sw++;
        int64_t v0 = r->total_ns;
        c->st_cnt[0]++; c->st_sum[0] += v0; if (v0 < c->st_min[0]) c->st_min[0] = v0; if (v0 > c->st_max[0]) c->st_max[0] = v0;
        if (r->has_t0) {
            int64_t v1 = r->t1 - r->t0;
            c->st_cnt[1]++; c->st_sum[1] += v1; if (v1 < c->st_min[1]) c->st_min[1] = v1; if (v1 > c->st_max[1]) c->st_max[1] = v1;
        }
        int64_t v2 = r->t2 - r->t1;
        c->st_cnt[2]++; c->st_sum[2] += v2; if (v2 < c->st_min[2]) c->st_min[2] = v2; if (v2 > c->st_max[2]) c->st_max[2] = v2;
        if (r->has_t3) {
            int64_t v3 = r->t3 - r->t2;
            c->st_cnt[3]++; c->st_sum[3] += v3; if (v3 < c->st_min[3]) c->st_min[3] = v3; if (v3 > c->st_max[3]) c->st_max[3] = v3;
            int64_t v4 = r->t4_enter - r->t3;
            c->st_cnt[4]++; c->st_sum[4] += v4; if (v4 < c->st_min[4]) c->st_min[4] = v4; if (v4 > c->st_max[4]) c->st_max[4] = v4;
        }
        int64_t v5 = r->t4_exit - r->t4_enter;
        c->st_cnt[5]++; c->st_sum[5] += v5; if (v5 < c->st_min[5]) c->st_min[5] = v5; if (v5 > c->st_max[5]) c->st_max[5] = v5;
        int64_t v6 = r->t5_enter - r->t4_exit;
        c->st_cnt[6]++; c->st_sum[6] += v6; if (v6 < c->st_min[6]) c->st_min[6] = v6; if (v6 > c->st_max[6]) c->st_max[6] = v6;
        int64_t v7 = r->t5_exit - r->t5_enter;
        c->st_cnt[7]++; c->st_sum[7] += v7; if (v7 < c->st_min[7]) c->st_min[7] = v7; if (v7 > c->st_max[7]) c->st_max[7] = v7;
        int64_t v8 = r->t6 - r->t5_enter;
        c->st_cnt[8]++; c->st_sum[8] += v8; if (v8 < c->st_min[8]) c->st_min[8] = v8; if (v8 > c->st_max[8]) c->st_max[8] = v8;
        int64_t v9 = (r->t6 > r->t5_exit) ? (r->t6 - r->t5_exit) : 0;
        c->st_cnt[9]++; c->st_sum[9] += v9; if (v9 < c->st_min[9]) c->st_min[9] = v9; if (v9 > c->st_max[9]) c->st_max[9] = v9;
        for (int b = 0; b < NUM_BUCKETS; b++) {
            int64_t bv = r->buckets[b];
            c->b_sums[b] += bv;
            if (bv < c->b_mins[b]) c->b_mins[b] = bv;
            if (bv > c->b_maxs[b]) c->b_maxs[b] = bv;
        }
    }
    c->any_matched_t0 = any_t0;
    c->t1_sw_matched_count = t1_sw;
    return NULL;
}

typedef struct {
    const MatchedRequest *matched;
    size_t lo, hi;
    double overall_p99;
    __int128 b_tail_sums[NUM_BUCKETS];
    size_t tail_cnt;
} TailChunkCtx;

static void *tail_chunk_fn(void *arg) {
    TailChunkCtx *c = (TailChunkCtx *)arg;
    for (int b = 0; b < NUM_BUCKETS; b++) c->b_tail_sums[b] = 0;
    size_t tc = 0;
    double p99 = c->overall_p99;
    const MatchedRequest *m = c->matched;
    for (size_t i = c->lo; i < c->hi; i++) {
        if ((double)m[i].total_ns >= p99) {
            tc++;
            for (int b = 0; b < NUM_BUCKETS; b++) c->b_tail_sums[b] += m[i].buckets[b];
        }
    }
    c->tail_cnt = tc;
    return NULL;
}

typedef struct {
    const MatchedRequest *matched;
    size_t n;
    int b;
    double p50, p95, p99;
} BucketPctCtx;

static void *bucket_pct_fn(void *arg) {
    BucketPctCtx *c = (BucketPctCtx *)arg;
    int64_t *buf = (int64_t *)xmalloc(c->n * sizeof(int64_t));
    int b = c->b;
    const MatchedRequest *m = c->matched;
    for (size_t i = 0; i < c->n; i++) buf[i] = m[i].buckets[b];
    size_t lb = 0;
    c->p50 = percentile_select_i64(buf, c->n, 0.50, &lb);
    c->p95 = percentile_select_i64(buf, c->n, 0.95, &lb);
    c->p99 = percentile_select_i64(buf, c->n, 0.99, &lb);
    free(buf);
    return NULL;
}

typedef struct {
    uint32_t cli_ip, srv_ip, seq, len;
    uint16_t cli_port, srv_port;
    uint32_t hits;
    int64_t t; /* the record's stamp */
} ClaimSeg;

/* A request record's end byte as a stream offset, under its (client IP, client port, server port). */
typedef struct {
    uint32_t cli_ip;
    uint16_t cli_port, srv_port;
    uint32_t off;
} ClaimEnd;

static int cmp_claim_seg(const void *a, const void *b) {
    const ClaimSeg *x = (const ClaimSeg *)a, *y = (const ClaimSeg *)b;
    if (x->cli_ip != y->cli_ip) return x->cli_ip < y->cli_ip ? -1 : 1;
    if (x->cli_port != y->cli_port) return x->cli_port < y->cli_port ? -1 : 1;
    if (x->srv_ip != y->srv_ip) return x->srv_ip < y->srv_ip ? -1 : 1;
    if (x->srv_port != y->srv_port) return x->srv_port < y->srv_port ? -1 : 1;
    if (x->seq != y->seq) return x->seq < y->seq ? -1 : 1;
    if (x->len != y->len) return x->len < y->len ? -1 : 1;
    return 0;
}

static int cmp_claim_end(const void *a, const void *b) {
    const ClaimEnd *x = (const ClaimEnd *)a, *y = (const ClaimEnd *)b;
    if (x->cli_ip != y->cli_ip) return x->cli_ip < y->cli_ip ? -1 : 1;
    if (x->cli_port != y->cli_port) return x->cli_port < y->cli_port ? -1 : 1;
    if (x->srv_port != y->srv_port) return x->srv_port < y->srv_port ? -1 : 1;
    if (x->off != y->off) return x->off < y->off ? -1 : 1;
    return 0;
}

/* join.py's end_byte_offsets(): each request record's last request byte (or, tx, its response's last byte),
 * sorted by connection and offset (duplicates kept: they change no count). */
static ClaimEnd *end_byte_offsets(const MuxReqVec *mux, bool tx) {
    ClaimEnd *e = (ClaimEnd *)xmalloc((mux->len ? mux->len : 1) * sizeof(*e));
    for (size_t i = 0; i < mux->len; i++) {
        const MuxReqRec *m = &mux->data[i];
        e[i] = (ClaimEnd){m->cli_ip, m->cli_port, m->srv_port, (tx ? m->tx_bytes_end : m->rx_bytes_end) - 1U};
    }
    qsort(e, mux->len, sizeof(*e), cmp_claim_end);
    return e;
}

/*
 * join.py's count_packet_claims(): the data segments (4-tuple, sequence number and length: a retransmission,
 * or a second kernel record of one segment, counts once) that matched requests took as their RX or TX packet
 * (hits[i] matched requests took pkts[i]), the segments none took that hold a request record's end byte (ends,
 * n_ends sorted by end_byte_offsets()), which a segment's sequence number meets through the ISN of its
 * connection at its first record (isn_4t, else isn_3t), and the matched requests whose segment another matched request took too. A segment of
 * several requests' bytes, or one of the segments a request spans, holds no unclaimed end when every request
 * matched; an unclaimed end is a request whose record matched another segment, or none.
 */
static void count_packet_claims(const PktRec *pkts, size_t n, const uint32_t *hits, const ClaimEnd *ends,
                                size_t n_ends, const IsnMap *isn_4t, const IsnMap *isn_3t,
                                int64_t *n_claimed, int64_t *n_unclaimed, int64_t *n_shared) {
    ClaimSeg *v = (ClaimSeg *)xmalloc((n ? n : 1) * sizeof(*v));
    size_t m = 0;
    for (size_t i = 0; i < n; i++) {
        const PktRec *p = &pkts[i];
        if (p->payload_len == 0) continue;
        v[m++] = (ClaimSeg){p->cli_ip, p->srv_ip, p->tcp_seq, p->payload_len, p->cli_port, p->srv_port, hits[i],
                            p->t2_or_t6_mono_ns};
    }
    qsort(v, m, sizeof(*v), cmp_claim_seg);
    int64_t claimed = 0, unclaimed = 0, shared = 0;
    for (size_t i = 0; i < m;) {
        size_t j = i;
        int64_t h = 0, first = v[i].t;
        while (j < m && cmp_claim_seg(&v[i], &v[j]) == 0) {
            h += v[j].hits;
            if (v[j].t < first) first = v[j].t;
            j++;
        }
        const ClaimSeg *g = &v[i];
        i = j;
        if (h) {
            claimed++;
            if (h >= 2) shared += h;
            continue;
        }
        uint32_t base = 0;
        if (!isn_map_get(isn_4t, g->cli_ip, g->cli_port, g->srv_ip, g->srv_port, first, &base) &&
            !isn_map_get(isn_3t, g->cli_ip, g->cli_port, 0, g->srv_port, first, &base))
            continue;
        ClaimEnd key = {g->cli_ip, g->cli_port, g->srv_port, g->seq - base};
        size_t lo = 0, hi = n_ends; /* the first end at or after key */
        while (lo < hi) {
            size_t mid = lo + (hi - lo) / 2;
            if (cmp_claim_end(&ends[mid], &key) < 0) lo = mid + 1;
            else hi = mid;
        }
        if (lo < n_ends && ends[lo].cli_ip == key.cli_ip && ends[lo].cli_port == key.cli_port &&
            ends[lo].srv_port == key.srv_port && (uint64_t)ends[lo].off < (uint64_t)key.off + g->len)
            unclaimed++;
    }
    free(v);
    *n_claimed = claimed;
    *n_unclaimed = unclaimed;
    *n_shared = shared;
}

static int run_join(const char *trace_dir, const char *stack_name, const char *out_path, int waterfalls_k,
                    bool t_start_sw) {
    CtrlState ctrl = read_ctrl(trace_dir);
    EbpfMeta ebpf_meta;
    read_ebpf_meta(trace_dir, &ebpf_meta);

    /* List and lexicographically sort *.ring files */
    DIR *dp = opendir(trace_dir);
    if (!dp) {
        fprintf(stderr, "stackbench-trace-join: trace directory not found: %s\n", trace_dir);
        return 1;
    }
    char **ring_names = NULL;
    size_t n_rings = 0, ring_cap = 0;
    struct dirent *de;
    while ((de = readdir(dp)) != NULL) {
        size_t len = strlen(de->d_name);
        if (len > 5 && strcmp(de->d_name + len - 5, ".ring") == 0) {
            if (n_rings == ring_cap) {
                ring_cap = ring_cap ? ring_cap * 2 : 16;
                ring_names = (char **)xrealloc(ring_names, ring_cap * sizeof(char *));
            }
            ring_names[n_rings++] = strdup(de->d_name);
        }
    }
    closedir(dp);
    if (n_rings > 1) qsort(ring_names, n_rings, sizeof(char *), cmp_str_ptr);

    RingHdrVec headers = {0};
    ClockSyncVec all_cs = {0};
    ConnIsnVec all_isn = {0};
    PktVec all_rx = {0};
    PktVec all_tx = {0};
    IdleEdgeVec all_idle = {0};
    MuxReqVec all_mux = {0};
    SchedVec all_sched = {0};
    TxSubmitVec all_tx_sub = {0};
    EbpfCounters ec;
    memset(&ec, 0, sizeof(ec));

    phase_log("load", "rings=%zu", n_rings);
    for (size_t i = 0; i < n_rings; i++) {
        char fullpath[PATH_MAX];
        snprintf(fullpath, sizeof(fullpath), "%s/%s", trace_dir, ring_names[i]);
        read_ring_file(fullpath, (uint32_t)i, &headers, &all_cs, &all_isn, &all_rx, &all_tx,
                       &all_idle, &all_mux, &all_sched, &all_tx_sub, &ec);
        phase_log("ring", "file=%s kind=%u records=%" PRIu64, ring_names[i],
                  (unsigned)headers.data[headers.len - 1].kind, (uint64_t)headers.data[headers.len - 1].records);
    }

    /* The in-kernel tracer replaces eBPF programs, never runs beside them: one record kind
     * from both sources would count every packet or interrupt twice. */
    {
        int64_t ebpf_irq = ec.irq_entry + ec.irq_exit + ec.softirq_entry + ec.softirq_exit + ec.irq_span + ec.softirq_span;
        const struct { const char *kind; int64_t n_ebpf, n_kt; } dup[] = {
            {"RX", ec.ebpf_rx, ec.kt_rx},
            {"TX", ec.ebpf_tx, ec.kt_tx},
            {"irq/softirq", ebpf_irq, ec.kt_irq_span + ec.kt_softirq_span},
        };
        for (size_t i = 0; i < sizeof(dup) / sizeof(dup[0]); i++) {
            if (dup[i].n_ebpf && dup[i].n_kt) {
                fprintf(stderr, "ERROR: %s records from both the eBPF collector (%" PRId64 ") and the in-kernel tracer (%" PRId64 ")\n",
                        dup[i].kind, dup[i].n_ebpf, dup[i].n_kt);
                exit(1);
            }
        }
    }
    /* The in-kernel tracer writes the RX records of AF_PACKET traffic only with SB_KTRACE_F_NETIF_RX,
     * and with it in linux mode two per packet (netif_receive_skb and tcp_queue_rcv). A collector
     * without ktrace_flags configured SB_KTRACE_F_RX_TSC alone. */
    bool has_ktrace_ring = false;
    for (size_t i = 0; i < headers.len; i++)
        has_ktrace_ring |= headers.data[i].kind == SB_RING_KTRACE;
    if (has_ktrace_ring) {
        int64_t kt_flags = ebpf_meta.has_ktrace_flags ? ebpf_meta.ktrace_flags : SB_KTRACE_F_RX_TSC;
        bool afpacket = strcmp(ebpf_meta.mode, "afpacket") == 0;
        if (afpacket && !(kt_flags & SB_KTRACE_F_NETIF_RX)) {
            fprintf(stderr, "ERROR: afpacket mode with the in-kernel tracer but without SB_KTRACE_F_NETIF_RX "
                    "(ktrace_flags %#" PRIx64 "): no RX record of AF_PACKET traffic\n", (uint64_t)kt_flags);
            exit(1);
        }
        if (!afpacket && (kt_flags & SB_KTRACE_F_NETIF_RX)) {
            fprintf(stderr, "ERROR: SB_KTRACE_F_NETIF_RX outside afpacket mode (ktrace_flags %#" PRIx64 "): "
                    "two kernel RX records per packet\n", (uint64_t)kt_flags);
            exit(1);
        }
    }

    phase_log("calibrate", "clock_sync=%zu rx=%zu tx=%zu mux=%zu idle=%zu sched=%zu tx_submit=%zu",
              all_cs.len, all_rx.len, all_tx.len, all_mux.len, all_idle.len, all_sched.len, all_tx_sub.len);
    /* 1. Build RDTSC -> CLOCK_MONOTONIC calibrators */
    TscAnchorVec *ring_anchors = (TscAnchorVec *)xcalloc(n_rings ? n_rings : 1, sizeof(TscAnchorVec));
    PidCalMap pid_cals;
    pid_cal_init(&pid_cals, 32);
    TscAnchorVec global_anchors = {0};
    uint64_t global_tsc_hint = 0;

    for (size_t i = 0; i < headers.len; i++) {
        if (headers.data[i].tsc_hz_hint > 0) {
            PidCalSlot *ps = pid_cal_get_or_create(&pid_cals, headers.data[i].pid);
            ps->hz_hint = headers.data[i].tsc_hz_hint;
            if (global_tsc_hint == 0) global_tsc_hint = headers.data[i].tsc_hz_hint;
        }
    }

    for (size_t i = 0; i < all_cs.len; i++) {
        const ClockSyncRec *cs = &all_cs.data[i];
        __int128 tsc_mid_x2 = (__int128)cs->rdtsc_lo + (__int128)cs->rdtsc_mid;
        int64_t bracket = (cs->rdtsc_mid >= cs->rdtsc_lo) ? (int64_t)(cs->rdtsc_mid - cs->rdtsc_lo) : 0;
        TscAnchor item = {tsc_mid_x2, (int64_t)cs->mono_ns, bracket};
        TscAnchorVec_push(&ring_anchors[cs->ring_idx], item);
        PidCalSlot *ps = pid_cal_get_or_create(&pid_cals, cs->pid);
        TscAnchorVec_push(&ps->anchors, item);
        TscAnchorVec_push(&global_anchors, item);
    }

    TscCalibrator *ring_cals = (TscCalibrator *)xcalloc(n_rings ? n_rings : 1, sizeof(TscCalibrator));
    for (size_t i = 0; i < n_rings; i++) {
        tsc_cal_init(&ring_cals[i], ring_anchors[i].data, ring_anchors[i].len, headers.data[i].tsc_hz_hint);
        TscAnchorVec_free(&ring_anchors[i]);
    }
    free(ring_anchors);

    for (size_t i = 0; i < pid_cals.cap; i++) {
        if (pid_cals.slots[i].used) {
            uint64_t hz = pid_cals.slots[i].hz_hint ? pid_cals.slots[i].hz_hint : global_tsc_hint;
            tsc_cal_init(&pid_cals.slots[i].cal, pid_cals.slots[i].anchors.data, pid_cals.slots[i].anchors.len, hz);
        }
    }
    TscCalibrator global_cal;
    tsc_cal_init(&global_cal, global_anchors.data, global_anchors.len, global_tsc_hint);
    size_t clock_sync_dropped_wide = global_cal.dropped_wide;
    TscAnchorVec_free(&global_anchors);

    /* 2. Build DPDK NIC clock calibrators */
    bool dpdk_hw_rx_ts = false;
    bool ebpf_hw_rx_ts = (ebpf_meta.has_hw_rx_ts && ebpf_meta.hw_rx_ts);
    for (size_t i = 0; i < headers.len; i++) {
        if (headers.data[i].kind == SB_RING_DPDK_RX && headers.data[i].hw_rx_ts) dpdk_hw_rx_ts = true;
        if (headers.data[i].kind == SB_RING_EBPF && headers.data[i].hw_rx_ts) ebpf_hw_rx_ts = true;
        if (headers.data[i].kind == SB_RING_KTRACE && headers.data[i].hw_rx_ts) ebpf_hw_rx_ts = true;
    }

    PortNicMap port_nics;
    port_nic_init(&port_nics, 16);
    NicAnchorVec nic_anc_all = {0};
    U64Vec dpdk_t0_all = {0};
    TscCalibrator fallback_cal = {0};
    /* [rdtsc_mid, rdtsc_hi] brackets rte_eth_read_clock: its width bounds the anchor's error */
    bool has_nic_cal_width = false;
    int64_t nic_cal_width_min_ns = 0;

    for (size_t i = 0; i < all_cs.len; i++) {
        const ClockSyncRec *cs = &all_cs.data[i];
        if (cs->flags & SB_CLOCK_SYNC_HAS_NIC_CLK) {
            const TscCalibrator *cal = select_tsc_cal(cs->ring_idx, cs->pid, &global_cal, ring_cals, n_rings, &pid_cals, &fallback_cal, &headers, global_tsc_hint);
            int64_t nic_mono = (cs->rdtsc_hi > cs->rdtsc_mid && cal->len >= 2)
                ? tsc_cal_to_mono_x2(cal, (__int128)cs->rdtsc_mid + (__int128)cs->rdtsc_hi)
                : (int64_t)cs->mono_ns;
            if (cs->rdtsc_hi > cs->rdtsc_mid && cal->len >= 2) {
                int64_t width = tsc_cal_to_mono_x2(cal, 2 * (__int128)cs->rdtsc_hi)
                              - tsc_cal_to_mono_x2(cal, 2 * (__int128)cs->rdtsc_mid);
                if (!has_nic_cal_width || width < nic_cal_width_min_ns) nic_cal_width_min_ns = width;
                has_nic_cal_width = true;
            }
            NicAnchor pair = {nic_mono, cs->nic_clk_ticks};
            NicAnchorVec_push(&port_nic_get_or_create(&port_nics, cs->port_id)->anchors, pair);
            NicAnchorVec_push(&nic_anc_all, pair);
        }
    }
    if (dpdk_hw_rx_ts) {
        for (size_t i = 0; i < all_rx.len; i++) {
            const PktRec *p = &all_rx.data[i];
            if (p->source == PKT_SRC_DPDK && (p->flags & SB_DPDK_FLAG_HAS_T0_HW) && p->t0_raw != 0) {
                U64Vec_push(&port_nic_get_or_create(&port_nics, p->port_id)->t0_raws, p->t0_raw);
                U64Vec_push(&dpdk_t0_all, p->t0_raw);
            }
        }
    }

    int detected_bit_width = 64;
    NicClockCalibrator nic_cal_global = {0};
    bool has_nic_cal_global = false;
    if (nic_anc_all.len > 0) {
        detected_bit_width = detect_nic_clock_bit_width(nic_anc_all.data, nic_anc_all.len, dpdk_t0_all.data, dpdk_t0_all.len);
        for (size_t i = 0; i < port_nics.cap; i++) {
            if (port_nics.slots[i].used && port_nics.slots[i].anchors.len > 0) {
                int w = detect_nic_clock_bit_width(
                    port_nics.slots[i].anchors.data, port_nics.slots[i].anchors.len,
                    port_nics.slots[i].t0_raws.data, port_nics.slots[i].t0_raws.len);
                nic_cal_init(&port_nics.slots[i].cal, port_nics.slots[i].anchors.data, port_nics.slots[i].anchors.len, w);
                if (w < detected_bit_width) detected_bit_width = w;
            }
        }
        nic_cal_init(&nic_cal_global, nic_anc_all.data, nic_anc_all.len, detected_bit_width);
        has_nic_cal_global = true;
    }
    size_t nic_cal_anchor_count = nic_anc_all.len;
    NicAnchorVec_free(&nic_anc_all);
    U64Vec_free(&dpdk_t0_all);
    bool has_nic_cal_residual = false;
    int64_t nic_cal_fit_residual = 0;
    for (size_t i = 0; i < port_nics.cap; i++) {
        int64_t res;
        if (port_nics.slots[i].used && nic_cal_fit_residual_ns(&port_nics.slots[i].cal, &res)) {
            if (!has_nic_cal_residual || res > nic_cal_fit_residual) nic_cal_fit_residual = res;
            has_nic_cal_residual = true;
        }
    }

    /* 2b. Linux PHC -> TSC calibrators of the TSC-domain rings (the in-kernel tracer's PHC anchors) */
    PhcTscCalibrator *phc_tsc_cals = (PhcTscCalibrator *)xcalloc(n_rings ? n_rings : 1, sizeof(PhcTscCalibrator));
    size_t phc_anchor_count = 0;
    bool has_phc_width = false, has_phc_residual = false;
    int64_t phc_width_min_ns = 0, phc_fit_residual = 0;
    {
        PhcTscAnchorVec *phc_anchors = (PhcTscAnchorVec *)xcalloc(n_rings ? n_rings : 1, sizeof(PhcTscAnchorVec));
        for (size_t i = 0; i < all_cs.len; i++) {
            const ClockSyncRec *cs = &all_cs.data[i];
            if (!(cs->flags & SB_CLOCK_SYNC_HAS_PHC_NS) || headers.data[cs->ring_idx].clock_domain != SB_RING_CLOCK_TSC) continue;
            PhcTscAnchor a = {cs->nic_clk_ticks, cs->rdtsc_hi};
            PhcTscAnchorVec_push(&phc_anchors[cs->ring_idx], a);
            phc_anchor_count++;
            if (!has_phc_width || (int64_t)cs->aux < phc_width_min_ns) phc_width_min_ns = (int64_t)cs->aux;
            has_phc_width = true;
        }
        for (size_t i = 0; i < n_rings; i++) {
            phc_tsc_cal_init(&phc_tsc_cals[i], phc_anchors[i].data, phc_anchors[i].len);
            PhcTscAnchorVec_free(&phc_anchors[i]);
            if (phc_tsc_cals[i].has_residual) {
                if (!has_phc_residual || phc_tsc_cals[i].residual_ns > phc_fit_residual) phc_fit_residual = phc_tsc_cals[i].residual_ns;
                has_phc_residual = true;
            }
        }
        free(phc_anchors);
    }

    /* 3. Build Linux PHC calibrator */
    PhcCalibrator phc_cal;
    phc_cal_init(&phc_cal, ebpf_meta.phc_sync.data, ebpf_meta.phc_sync.len);

    /* 4. Calibrate all packet, mux, idle-edge, and tx_submit timestamps */
    int64_t t0_invalid_count = 0;

    /* Records of TSC-domain rings (the in-kernel tracer) to CLOCK_MONOTONIC first: from
     * here on they are eBPF records like any other (T1 of a netstamp skb stays realtime ns). */
    for (int dir = 0; dir < 2; dir++) {
        PktVec *v = dir == 0 ? &all_rx : &all_tx;
        for (size_t i = 0; i < v->len; i++) {
            PktRec *p = &v->data[i];
            if (p->source != PKT_SRC_EBPF || headers.data[p->ring_idx].clock_domain != SB_RING_CLOCK_TSC) continue;
            const TscCalibrator *cal = select_tsc_cal(p->ring_idx, p->pid, &global_cal, ring_cals, n_rings, &pid_cals, &fallback_cal, &headers, global_tsc_hint);
            int64_t ts = tsc_cal_to_mono(cal, p->raw_ts);
            p->raw_ts = (uint64_t)ts;
            p->t1_mono_ns = ts;
            p->t2_or_t6_mono_ns = ts;
            if ((p->flags & SB_EBPF_FLAG_T1_TSC) && p->t1_sw_raw != 0)
                p->t1_sw_raw = (uint64_t)tsc_cal_to_mono(cal, p->t1_sw_raw);
            /* The NIC stamp (PHC ns) to TSC with the ring's PHC anchors, then with the TSC calibrator of
             * T1 and T2: the TSC -> CLOCK_MONOTONIC error cancels in T1 - T0. The sanity check follows T1. */
            if (p->is_rx && ebpf_hw_rx_ts && (p->flags & SB_KTRACE_PKT_HAS_T0_HW) && p->t0_raw != 0) {
                __int128 tsc_x2;
                if (phc_tsc_cal_to_tsc_x2(&phc_tsc_cals[p->ring_idx], p->t0_raw, &tsc_x2)) {
                    p->t0_tsc_mono_ns = tsc_cal_to_mono_x2(cal, tsc_x2);
                    p->has_t0_tsc = 1;
                }
            }
        }
    }
    for (size_t i = 0; i < all_sched.len; i++) {
        SchedRec *sr = &all_sched.data[i];
        if (headers.data[sr->ring_idx].clock_domain != SB_RING_CLOCK_TSC) continue;
        const TscCalibrator *cal = select_tsc_cal(sr->ring_idx, sr->pid, &global_cal, ring_cals, n_rings, &pid_cals, &fallback_cal, &headers, global_tsc_hint);
        sr->mono_ns = tsc_cal_to_mono(cal, (uint64_t)sr->mono_ns);
        if (sr->subtype == SB_SCHED_IRQ_SPAN || sr->subtype == SB_SCHED_SOFTIRQ_SPAN)
            sr->prev_state = (uint64_t)tsc_cal_to_mono(cal, sr->prev_state);
    }
    bool has_dpdk_pkts = false;
    int nt = get_num_threads();

    if (nt > 1 && all_rx.len >= 100000) {
        CalRxCtx rctx[8];
        pthread_t rth[8];
        for (int t = 0; t < nt; t++) {
            rctx[t] = (CalRxCtx){
                .pkts = all_rx.data,
                .lo = (all_rx.len * (size_t)t) / (size_t)nt,
                .hi = (all_rx.len * (size_t)(t + 1)) / (size_t)nt,
                .dpdk_hw_rx_ts = dpdk_hw_rx_ts, .ebpf_hw_rx_ts = ebpf_hw_rx_ts,
                .ebpf_meta = &ebpf_meta, .global_cal = &global_cal,
                .ring_cals = ring_cals, .n_rings = n_rings, .pid_cals = &pid_cals,
                .headers = &headers, .global_tsc_hint = global_tsc_hint,
                .port_nics = &port_nics,
                .nic_cal_global = has_nic_cal_global ? &nic_cal_global : NULL,
                .phc_cal = &phc_cal, .t0_invalid_count = 0, .has_dpdk_pkts = false
            };
        }
        for (int t = 1; t < nt; t++) pthread_create(&rth[t], NULL, cal_rx_fn, &rctx[t]);
        cal_rx_fn(&rctx[0]);
        for (int t = 1; t < nt; t++) pthread_join(rth[t], NULL);
        for (int t = 0; t < nt; t++) {
            t0_invalid_count += rctx[t].t0_invalid_count;
            if (rctx[t].has_dpdk_pkts) has_dpdk_pkts = true;
        }
    } else {
        CalRxCtx rctx = {
            .pkts = all_rx.data, .lo = 0, .hi = all_rx.len,
            .dpdk_hw_rx_ts = dpdk_hw_rx_ts, .ebpf_hw_rx_ts = ebpf_hw_rx_ts,
            .ebpf_meta = &ebpf_meta, .global_cal = &global_cal,
            .ring_cals = ring_cals, .n_rings = n_rings, .pid_cals = &pid_cals,
            .headers = &headers, .global_tsc_hint = global_tsc_hint,
            .port_nics = &port_nics,
            .nic_cal_global = has_nic_cal_global ? &nic_cal_global : NULL,
            .phc_cal = &phc_cal, .t0_invalid_count = 0, .has_dpdk_pkts = false
        };
        cal_rx_fn(&rctx);
        t0_invalid_count += rctx.t0_invalid_count;
        if (rctx.has_dpdk_pkts) has_dpdk_pkts = true;
    }

    bool has_dpdk_tx = false;
    for (size_t i = 0; i < headers.len; i++) {
        if (headers.data[i].kind == SB_RING_DPDK_TX) { has_dpdk_tx = true; break; }
    }
    if (has_dpdk_tx) {
        for (size_t i = 0; i < all_tx.len; i++) {
            PktRec *p = &all_tx.data[i];
            if (p->source == PKT_SRC_DPDK) {
                const TscCalibrator *cal = select_tsc_cal(p->ring_idx, p->pid, &global_cal, ring_cals, n_rings, &pid_cals, &fallback_cal, &headers, global_tsc_hint);
                int64_t t6 = tsc_cal_to_mono(cal, p->raw_ts);
                p->t1_mono_ns = t6;
                p->t2_or_t6_mono_ns = t6;
            }
        }
    }

    if (nt > 1 && all_mux.len >= 100000) {
        CalMuxCtx mctx[8];
        pthread_t mth[8];
        for (int t = 0; t < nt; t++) {
            mctx[t] = (CalMuxCtx){
                .mux = all_mux.data,
                .lo = (all_mux.len * (size_t)t) / (size_t)nt,
                .hi = (all_mux.len * (size_t)(t + 1)) / (size_t)nt,
                .global_cal = &global_cal, .ring_cals = ring_cals,
                .n_rings = n_rings, .pid_cals = &pid_cals,
                .headers = &headers, .global_tsc_hint = global_tsc_hint
            };
        }
        for (int t = 1; t < nt; t++) pthread_create(&mth[t], NULL, cal_mux_fn, &mctx[t]);
        cal_mux_fn(&mctx[0]);
        for (int t = 1; t < nt; t++) pthread_join(mth[t], NULL);
    } else {
        CalMuxCtx mctx = {
            .mux = all_mux.data, .lo = 0, .hi = all_mux.len,
            .global_cal = &global_cal, .ring_cals = ring_cals,
            .n_rings = n_rings, .pid_cals = &pid_cals,
            .headers = &headers, .global_tsc_hint = global_tsc_hint
        };
        cal_mux_fn(&mctx);
    }

    for (size_t i = 0; i < all_idle.len; i++) {
        IdleEdgeRec *e = &all_idle.data[i];
        const TscCalibrator *cal = select_tsc_cal(e->ring_idx, e->pid, &global_cal, ring_cals, n_rings, &pid_cals, &fallback_cal, &headers, global_tsc_hint);
        e->mono_ns = tsc_cal_to_mono(cal, e->raw_ts);
        if (e->state == SB_IDLE_STATE_SPAN) {
            e->enter_mono_ns = tsc_cal_to_mono(cal, e->enter_raw_ts);
        }
    }

    /* CONN_ISN stamps: an eBPF ring's are CLOCK_MONOTONIC, every other ring's TSC */
    for (size_t i = 0; i < all_isn.len; i++) {
        ConnIsnRec *c = &all_isn.data[i];
        const RingHeader *h = &headers.data[c->ring_idx];
        if ((h->kind == SB_RING_EBPF || h->kind == SB_RING_KTRACE) && h->clock_domain != SB_RING_CLOCK_TSC) {
            c->mono_ns = (int64_t)c->ts;
        } else {
            const TscCalibrator *cal = select_tsc_cal(c->ring_idx, c->pid, &global_cal, ring_cals, n_rings, &pid_cals, &fallback_cal, &headers, global_tsc_hint);
            c->mono_ns = tsc_cal_to_mono(cal, c->ts);
        }
    }

    /* A ring that dropped records holds none after its last one, of any type (a full ring overwrites
     * nothing): its coverage end. CONN_ISN records do not count: a connection's comes before its data. */
    int64_t *cov_end = (int64_t *)xcalloc(n_rings ? n_rings : 1, sizeof(int64_t));
    uint8_t *cov_has = (uint8_t *)xcalloc(n_rings ? n_rings : 1, sizeof(uint8_t));
    for (size_t i = 0; i < all_cs.len; i++) cover_ring(&headers, cov_end, cov_has, all_cs.data[i].ring_idx, (int64_t)all_cs.data[i].mono_ns);
    for (size_t i = 0; i < all_rx.len; i++) cover_ring(&headers, cov_end, cov_has, all_rx.data[i].ring_idx, all_rx.data[i].t2_or_t6_mono_ns);
    for (size_t i = 0; i < all_tx.len; i++) cover_ring(&headers, cov_end, cov_has, all_tx.data[i].ring_idx, all_tx.data[i].t2_or_t6_mono_ns);
    for (size_t i = 0; i < all_idle.len; i++) cover_ring(&headers, cov_end, cov_has, all_idle.data[i].ring_idx, all_idle.data[i].mono_ns);
    for (size_t i = 0; i < all_mux.len; i++) cover_ring(&headers, cov_end, cov_has, all_mux.data[i].ring_idx, all_mux.data[i].t5_exit_mono_ns);
    for (size_t i = 0; i < all_sched.len; i++) cover_ring(&headers, cov_end, cov_has, all_sched.data[i].ring_idx, all_sched.data[i].mono_ns);

    IvMap tx_submit_by_pw, tx_submit_by_tid;
    iv_map_init(&tx_submit_by_pw, 16);
    iv_map_init(&tx_submit_by_tid, 16);
    for (size_t i = 0; i < all_tx_sub.len; i++) {
        const TxSubmitRec *rec = &all_tx_sub.data[i];
        const TscCalibrator *cal = select_tsc_cal(rec->ring_idx, rec->pid, &global_cal, ring_cals, n_rings, &pid_cals, &fallback_cal, &headers, global_tsc_hint);
        int64_t lo = tsc_cal_to_mono(cal, rec->enter_ts);
        int64_t hi = tsc_cal_to_mono(cal, rec->exit_ts);
        cover_ring(&headers, cov_end, cov_has, rec->ring_idx, hi);
        if (hi > lo) {
            uint64_t k_pw = ((uint64_t)rec->pid << 32) | (uint64_t)rec->worker_id;
            IvVec_push(iv_map_get_or_create(&tx_submit_by_pw, k_pw), (Interval){lo, hi});
            if (rec->tid != 0) {
                IvVec_push(iv_map_get_or_create(&tx_submit_by_tid, (uint64_t)rec->tid), (Interval){lo, hi});
            }
        }
    }
    iv_map_merge_all(&tx_submit_by_pw);
    iv_map_merge_all(&tx_submit_by_tid);

    /* Free calibrators no longer needed */
    for (size_t i = 0; i < n_rings; i++) tsc_cal_free(&ring_cals[i]);
    free(ring_cals);
    pid_cal_free(&pid_cals);
    tsc_cal_free(&global_cal);
    port_nic_free(&port_nics);
    if (has_nic_cal_global) nic_cal_free(&nic_cal_global);
    phc_cal_free(&phc_cal);
    for (size_t i = 0; i < n_rings; i++) phc_tsc_cal_free(&phc_tsc_cals[i]);
    free(phc_tsc_cals);

    /* 5. Build CONN_ISN maps and PacketIndex */
    IsnMap rx_isn_4t, rx_isn_3t, tx_isn_4t, tx_isn_3t;
    int64_t conn_tuples_multi_isn = 0;
    {
        IsnEntryVec rx4 = {0}, rx3 = {0}, tx4 = {0}, tx3 = {0};
        for (size_t i = 0; i < all_isn.len; i++) {
            const ConnIsnRec *rec = &all_isn.data[i];
            uint32_t base_seq = (uint32_t)(rec->first_data_seq - (uint32_t)rec->byte_offset);
            if (rec->dir == SB_CONN_ISN_CLI_SYN || rec->dir == SB_CONN_ISN_LINUX_RX_BASE) {
                uint8_t prio = (rec->dir == SB_CONN_ISN_CLI_SYN) ? 2 : 1;
                IsnEntryVec_push(&rx4, (IsnEntry){rec->cli_ip, rec->srv_ip, rec->cli_port, rec->srv_port, prio, rec->mono_ns, base_seq});
                IsnEntryVec_push(&rx3, (IsnEntry){rec->cli_ip, 0, rec->cli_port, rec->srv_port, prio, rec->mono_ns, base_seq});
            } else if (rec->dir == SB_CONN_ISN_SRV_SYNACK || rec->dir == SB_CONN_ISN_LINUX_TX_BASE) {
                uint8_t prio = (rec->dir == SB_CONN_ISN_SRV_SYNACK) ? 2 : 1;
                IsnEntryVec_push(&tx4, (IsnEntry){rec->cli_ip, rec->srv_ip, rec->cli_port, rec->srv_port, prio, rec->mono_ns, base_seq});
                IsnEntryVec_push(&tx3, (IsnEntry){rec->cli_ip, 0, rec->cli_port, rec->srv_port, prio, rec->mono_ns, base_seq});
            }
        }
        isn_map_build(&rx_isn_4t, &rx4);
        isn_map_build(&rx_isn_3t, &rx3);
        isn_map_build(&tx_isn_4t, &tx4);
        isn_map_build(&tx_isn_3t, &tx3);
        free(rx4.data); free(rx3.data); free(tx4.data); free(tx3.data);
        /* 4-tuples whose client SYNs, or server SYN-ACKs, carry more than one ISN */
        for (size_t i = 0; i < rx_isn_4t.cap; i++)
            if (rx_isn_4t.slots[i].prio != 0 && rx_isn_4t.slots[i].n > 1) conn_tuples_multi_isn++;
        for (size_t i = 0; i < tx_isn_4t.cap; i++) {
            const IsnSlot *s = &tx_isn_4t.slots[i];
            if (s->prio == 0 || s->n <= 1) continue;
            const IsnSlot *r = isn_map_slot(&rx_isn_4t, s->cli_ip, s->cli_port, s->srv_ip, s->srv_port);
            if (!r || r->n <= 1) conn_tuples_multi_isn++;
        }
    }

    /* Start build_sched_intervals concurrently with pkt_index + join_mux! */
    U32Set stack_tids;
    u32_set_init(&stack_tids, 128);
    for (size_t i = 0; i < headers.len; i++) {
        uint32_t k = headers.data[i].kind;
        if (k == SB_RING_DPDK_RX || k == SB_RING_DPDK_TX || k == SB_RING_MUX) {
            if (headers.data[i].pid != 0) u32_set_add(&stack_tids, headers.data[i].pid);
            if (headers.data[i].tid != 0) u32_set_add(&stack_tids, headers.data[i].tid);
        }
    }
    {
        uint32_t last_tid = 0;
        for (size_t i = 0; i < all_mux.len; i++) {
            uint32_t tid = all_mux.data[i].tid;
            if (tid != 0 && tid != last_tid) { u32_set_add(&stack_tids, tid); last_tid = tid; }
        }
    }
    if (has_dpdk_pkts) {
        for (size_t i = 0; i < all_rx.len; i++) {
            if (all_rx.data[i].source == PKT_SRC_DPDK && all_rx.data[i].tid != 0) u32_set_add(&stack_tids, all_rx.data[i].tid);
        }
    }
    if (has_dpdk_tx) {
        for (size_t i = 0; i < all_tx.len; i++) {
            if (all_tx.data[i].source == PKT_SRC_DPDK && all_tx.data[i].tid != 0) u32_set_add(&stack_tids, all_tx.data[i].tid);
        }
    }

    IvMap preempt_by_tid, irq_by_cpu, net_rx_softirq_by_cpu, wakeup_by_tid;
    BuildSchedCtx sched_ctx = {
        all_sched.data, all_sched.len, &stack_tids,
        &preempt_by_tid, &irq_by_cpu, &net_rx_softirq_by_cpu, &wakeup_by_tid
    };
    pthread_t sched_th;
    bool sched_async = (nt > 1 && all_sched.len >= 50000);
    if (sched_async) {
        pthread_create(&sched_th, NULL, build_sched_fn, &sched_ctx);
    }

    PacketIndex rx_index, tx_index;
    if (nt > 1 && (all_rx.len >= 50000 || all_tx.len >= 50000)) {
        BuildIdxCtx tx_ctx = {&tx_index, all_tx.data, all_tx.len};
        pthread_t tx_th;
        pthread_create(&tx_th, NULL, build_idx_fn, &tx_ctx);
        pkt_index_build(&rx_index, all_rx.data, all_rx.len);
        pthread_join(tx_th, NULL);
    } else {
        pkt_index_build(&rx_index, all_rx.data, all_rx.len);
        pkt_index_build(&tx_index, all_tx.data, all_tx.len);
    }
    rx_index.cov_end = tx_index.cov_end = cov_end;
    rx_index.cov_has = tx_index.cov_has = cov_has;

    /* 6. Sort mux requests chronologically and join */
    phase_log("sort", "mux=%zu", all_mux.len);
    bool mux_sorted = true;
    for (size_t i = 1; i < all_mux.len; i++) {
        int64_t a4 = all_mux.data[i - 1].t4_enter_mono_ns, b4 = all_mux.data[i].t4_enter_mono_ns;
        if (b4 < a4 || (b4 == a4 && all_mux.data[i].t5_exit_mono_ns < all_mux.data[i - 1].t5_exit_mono_ns)) {
            mux_sorted = false;
            break;
        }
    }
    MuxSortKey *msort = NULL;
    if (!mux_sorted && all_mux.len > 1) {
        msort = (MuxSortKey *)xmalloc(all_mux.len * sizeof(MuxSortKey));
        for (size_t i = 0; i < all_mux.len; i++) {
            msort[i] = (MuxSortKey){all_mux.data[i].t4_enter_mono_ns, all_mux.data[i].t5_exit_mono_ns, (uint32_t)i};
        }
        qsort(msort, all_mux.len, sizeof(MuxSortKey), cmp_mux_sort);
    }

    phase_log("match", "requests=%zu", all_mux.len);
    MatchedVec matched = {0};
    MatchedVec_reserve(&matched, all_mux.len);
    int64_t unmatched_count = 0;
    /* Requests whose every missing packet is past the coverage end of the rings it would be on, and of
     * those, the ones missing their RX and their TX packet */
    int64_t beyond_count = 0, beyond_rx = 0, beyond_tx = 0;
    int64_t stale_t3_dropped_count = 0;
    int64_t clamp_counts[NUM_CLAMPS] = {0};

    bool can_pf = (rx_index.end4_cap > 0 && tx_index.end4_cap > 0);
    if (nt > 1 && can_pf && all_mux.len >= 100000) {
        uint8_t *status = (uint8_t *)xmalloc(all_mux.len);
        JoinChunkCtx jctx[8];
        pthread_t jth[8];
        for (int t = 0; t < nt; t++) {
            memset(&jctx[t], 0, sizeof(jctx[t]));
            jctx[t].all_mux = all_mux.data;
            jctx[t].msort = msort;
            jctx[t].lo = (all_mux.len * (size_t)t) / (size_t)nt;
            jctx[t].hi = (all_mux.len * (size_t)(t + 1)) / (size_t)nt;
            jctx[t].rx_isn_4t = &rx_isn_4t;
            jctx[t].tx_isn_4t = &tx_isn_4t;
            jctx[t].rx_index = &rx_index;
            jctx[t].tx_index = &tx_index;
            jctx[t].dpdk_hw_rx_ts = dpdk_hw_rx_ts;
            jctx[t].ebpf_hw_rx_ts = ebpf_hw_rx_ts;
            jctx[t].t_start_sw = t_start_sw;
            jctx[t].out_buf = matched.data;
            jctx[t].status = status;
        }
        for (int t = 1; t < nt; t++) pthread_create(&jth[t], NULL, join_chunk_fn, &jctx[t]);
        join_chunk_fn(&jctx[0]);
        for (int t = 1; t < nt; t++) pthread_join(jth[t], NULL);
        for (int t = 0; t < nt; t++) {
            stale_t3_dropped_count += jctx[t].stale_t3;
            for (int c = 0; c < NUM_CLAMPS; c++) clamp_counts[c] += jctx[t].clamps[c];
        }
        /* Compact matched requests in exact chronological order, resolving any fallback misses */
        size_t w = 0;
        for (size_t i = 0; i < all_mux.len; i++) {
            if (status[i] == 1) {
                if (w != i) matched.data[w] = matched.data[i];
                matched.data[w].request_id = (uint32_t)w;
                w++;
                continue;
            }
            const MuxReqRec *m = &all_mux.data[msort ? msort[i].orig_idx : i];
            uint32_t rx_base = 0, tx_base = 0;
            bool has_rx = (m->srv_ip != 0 && isn_map_get(&rx_isn_4t, m->cli_ip, m->cli_port, m->srv_ip, m->srv_port, m->t4_enter_mono_ns, &rx_base))
                       || isn_map_get(&rx_isn_3t, m->cli_ip, m->cli_port, 0, m->srv_port, m->t4_enter_mono_ns, &rx_base);
            bool has_tx = (m->srv_ip != 0 && isn_map_get(&tx_isn_4t, m->cli_ip, m->cli_port, m->srv_ip, m->srv_port, m->t4_enter_mono_ns, &tx_base))
                       || isn_map_get(&tx_isn_3t, m->cli_ip, m->cli_port, 0, m->srv_port, m->t4_enter_mono_ns, &tx_base);
            if (!has_rx || !has_tx) { unmatched_count++; continue; }
            uint32_t rx_end_seq = rx_base + m->rx_bytes_end;
            uint32_t tx_end_seq = tx_base + m->tx_bytes_end;
            const PktRec *rx_pkt = pkt_index_find_covering(&rx_index, m->cli_ip, m->cli_port, m->srv_ip, m->srv_port,
                                                           rx_end_seq, m->t4_exit_mono_ns, true);
            const PktRec *tx_pkt = pkt_index_find_covering(&tx_index, m->cli_ip, m->cli_port, m->srv_ip, m->srv_port,
                                                           tx_end_seq, m->t5_enter_mono_ns, false);
            if (!rx_pkt || !tx_pkt) {
                classify_miss(&rx_index, &tx_index, m, rx_pkt, tx_pkt, &unmatched_count, &beyond_count, &beyond_rx, &beyond_tx);
                continue;
            }

            bool has_t0 = (rx_pkt->has_t0 != 0);
            int64_t t0 = rx_pkt->t0_mono_ns;
            int64_t t1 = rx_pkt->t1_mono_ns;
            int64_t t2 = rx_pkt->t2_or_t6_mono_ns;
            bool has_t3 = (m->has_t3 != 0);
            int64_t t3 = m->t3_mono_ns;
            int64_t t4_enter = m->t4_enter_mono_ns;
            int64_t t4_exit = m->t4_exit_mono_ns;
            int64_t t5_enter = m->t5_enter_mono_ns;
            int64_t t5_exit = m->t5_exit_mono_ns;
            int64_t t6 = tx_pkt->t2_or_t6_mono_ns;
            if (has_t0 && t1 < t0) { t1 = t0; clamp_counts[CLAMP_T1_LT_T0]++; }
            if (t2 < t1) { t2 = t1; clamp_counts[CLAMP_T2_LT_T1]++; }
            if (has_t3 && t3 < t2) { has_t3 = false; stale_t3_dropped_count++; }
            if (has_t3) { if (t4_enter < t3) { t4_enter = t3; clamp_counts[CLAMP_T4_ENTER_LT_T3]++; } }
            else { if (t4_enter < t2) { t4_enter = t2; clamp_counts[CLAMP_T4_ENTER_LT_T2]++; } }
            if (t4_exit < t4_enter) { t4_exit = t4_enter; clamp_counts[CLAMP_T4_EXIT_LT_T4_ENTER]++; }
            if (t5_enter < t4_exit) { t5_enter = t4_exit; clamp_counts[CLAMP_T5_ENTER_LT_T4_EXIT]++; }
            if (t5_exit < t5_enter) { t5_exit = t5_enter; clamp_counts[CLAMP_T5_EXIT_LT_T5_ENTER]++; }
            if (t6 < t5_enter) { t6 = t5_enter; clamp_counts[CLAMP_T6_LT_T5_ENTER]++; }
            bool nic_t0 = ((rx_pkt->source == PKT_SRC_DPDK) ? dpdk_hw_rx_ts : ebpf_hw_rx_ts) && has_t0;
            bool use_t0 = nic_t0 && !t_start_sw;
            int64_t t_start = use_t0 ? t0 : t1;
            MatchedRequest *mr = &matched.data[w];
            memset(mr, 0, sizeof(*mr));
            mr->request_id = (uint32_t)w;
            mr->source = rx_pkt->source; mr->has_t0 = use_t0 ? 1 : 0; mr->nic_t0 = nic_t0 ? 1 : 0;
            mr->has_t3 = has_t3 ? 1 : 0;
            mr->rx_t1_sw_valid = rx_pkt->t1_sw_valid;
            mr->cli_ip = m->cli_ip; mr->cli_port = m->cli_port;
            mr->srv_ip = (m->srv_ip != 0) ? m->srv_ip : rx_pkt->srv_ip; mr->srv_port = m->srv_port;
            mr->mux_ring_idx = m->ring_idx; mr->mux_pid = m->pid; mr->mux_tid = m->tid;
            mr->mux_worker_id = m->worker_id; mr->mux_cpu = m->cpu;
            mr->rx_cpu = rx_pkt->cpu; mr->tx_cpu = tx_pkt->cpu;
            mr->rx_port_id = rx_pkt->port_id; mr->rx_queue_id = rx_pkt->queue_id;
            mr->rx_batch_len = rx_pkt->batch_len; mr->rx_pid = rx_pkt->pid;
            mr->rx_tid = rx_pkt->tid; mr->tx_tid = tx_pkt->tid;
            mr->rx_t1_mono_ns = rx_pkt->t1_mono_ns;
            mr->t0 = t0; mr->t1 = t1; mr->t2 = t2; mr->t3 = t3;
            mr->t4_enter = t4_enter; mr->t4_exit = t4_exit;
            mr->t5_enter = t5_enter; mr->t5_exit = t5_exit;
            mr->t6 = t6; mr->t_start = t_start; mr->total_ns = t6 - t_start;
            mr->rx_pkt_idx = (uint32_t)(rx_pkt - rx_index.pkts);
            mr->tx_pkt_idx = (uint32_t)(tx_pkt - tx_index.pkts);
            w++;
        }
        matched.len = w;
        free(status);
    } else {
    /* Serial path for small traces */
    size_t rx_mask = rx_index.end4_cap ? (rx_index.end4_cap - 1) : 0;
    size_t tx_mask = tx_index.end4_cap ? (tx_index.end4_cap - 1) : 0;
    typedef struct {
        size_t h4_rx;
        size_t h4_tx;
        uint32_t rx_end_seq;
        uint32_t tx_end_seq;
        uint8_t valid;
    } PfSlot;
    PfSlot pf_ring[32];
    memset(pf_ring, 0, sizeof(pf_ring));
    const size_t PF1 = 16, PF2 = 8;

    if (can_pf) {
        size_t init_n = (all_mux.len < PF1) ? all_mux.len : PF1;
        for (size_t j = 0; j < init_n; j++) {
            const MuxReqRec *mj = &all_mux.data[msort ? msort[j].orig_idx : j];
            uint32_t rb = 0, tb = 0;
            if (mj->srv_ip != 0 &&
                isn_map_get(&rx_isn_4t, mj->cli_ip, mj->cli_port, mj->srv_ip, mj->srv_port, mj->t4_enter_mono_ns, &rb) &&
                isn_map_get(&tx_isn_4t, mj->cli_ip, mj->cli_port, mj->srv_ip, mj->srv_port, mj->t4_enter_mono_ns, &tb)) {
                uint32_t rseq = rb + mj->rx_bytes_end;
                uint32_t tseq = tb + mj->tx_bytes_end;
                size_t hr = (size_t)(hash_end_key(mj->cli_ip, mj->cli_port, mj->srv_ip, mj->srv_port, rseq) & rx_mask);
                size_t ht = (size_t)(hash_end_key(mj->cli_ip, mj->cli_port, mj->srv_ip, mj->srv_port, tseq) & tx_mask);
                __builtin_prefetch(&rx_index.end4_head[hr], 0, 1);
                __builtin_prefetch(&tx_index.end4_head[ht], 0, 1);
                pf_ring[j & 31] = (PfSlot){hr, ht, rseq, tseq, 1};
            } else {
                pf_ring[j & 31].valid = 0;
            }
        }
        size_t init_k = (all_mux.len < PF2) ? all_mux.len : PF2;
        for (size_t k = 0; k < init_k; k++) {
            if (pf_ring[k & 31].valid) {
                uint32_t rc = rx_index.end4_head[pf_ring[k & 31].h4_rx];
                uint32_t tc = tx_index.end4_head[pf_ring[k & 31].h4_tx];
                if (rc != 0) __builtin_prefetch(&rx_index.pkts[rc - 1], 0, 1);
                if (tc != 0) __builtin_prefetch(&tx_index.pkts[tc - 1], 0, 1);
            }
        }
    }

    for (size_t i = 0; i < all_mux.len; i++) {
        if (can_pf) {
            size_t j = i + PF1;
            if (j < all_mux.len) {
                const MuxReqRec *mj = &all_mux.data[msort ? msort[j].orig_idx : j];
                uint32_t rb = 0, tb = 0;
                if (mj->srv_ip != 0 &&
                    isn_map_get(&rx_isn_4t, mj->cli_ip, mj->cli_port, mj->srv_ip, mj->srv_port, mj->t4_enter_mono_ns, &rb) &&
                    isn_map_get(&tx_isn_4t, mj->cli_ip, mj->cli_port, mj->srv_ip, mj->srv_port, mj->t4_enter_mono_ns, &tb)) {
                    uint32_t rseq = rb + mj->rx_bytes_end;
                    uint32_t tseq = tb + mj->tx_bytes_end;
                    size_t hr = (size_t)(hash_end_key(mj->cli_ip, mj->cli_port, mj->srv_ip, mj->srv_port, rseq) & rx_mask);
                    size_t ht = (size_t)(hash_end_key(mj->cli_ip, mj->cli_port, mj->srv_ip, mj->srv_port, tseq) & tx_mask);
                    __builtin_prefetch(&rx_index.end4_head[hr], 0, 1);
                    __builtin_prefetch(&tx_index.end4_head[ht], 0, 1);
                    pf_ring[j & 31] = (PfSlot){hr, ht, rseq, tseq, 1};
                } else {
                    pf_ring[j & 31].valid = 0;
                }
            }
            size_t k = i + PF2;
            if (k < all_mux.len && pf_ring[k & 31].valid) {
                uint32_t rc = rx_index.end4_head[pf_ring[k & 31].h4_rx];
                uint32_t tc = tx_index.end4_head[pf_ring[k & 31].h4_tx];
                if (rc != 0) __builtin_prefetch(&rx_index.pkts[rc - 1], 0, 1);
                if (tc != 0) __builtin_prefetch(&tx_index.pkts[tc - 1], 0, 1);
            }
        }
        const MuxReqRec *m = &all_mux.data[msort ? msort[i].orig_idx : i];
        const PktRec *rx_pkt = NULL;
        const PktRec *tx_pkt = NULL;
        if (can_pf && pf_ring[i & 31].valid) {
            const PfSlot *ps = &pf_ring[i & 31];
            rx_pkt = pkt_index_find_end4_fast(&rx_index, ps->h4_rx, m->cli_ip, m->cli_port, m->srv_ip, m->srv_port, ps->rx_end_seq, m->t4_exit_mono_ns, true);
            if (!rx_pkt) {
                rx_pkt = pkt_index_find_covering(&rx_index, m->cli_ip, m->cli_port, m->srv_ip, m->srv_port,
                                                 ps->rx_end_seq, m->t4_exit_mono_ns, true);
            }
            tx_pkt = pkt_index_find_end4_fast(&tx_index, ps->h4_tx, m->cli_ip, m->cli_port, m->srv_ip, m->srv_port, ps->tx_end_seq, m->t5_enter_mono_ns, false);
            if (!tx_pkt) {
                tx_pkt = pkt_index_find_covering(&tx_index, m->cli_ip, m->cli_port, m->srv_ip, m->srv_port,
                                                 ps->tx_end_seq, m->t5_enter_mono_ns, false);
            }
        } else {
            uint32_t rx_base = 0, tx_base = 0;
            bool has_rx = (m->srv_ip != 0 && isn_map_get(&rx_isn_4t, m->cli_ip, m->cli_port, m->srv_ip, m->srv_port, m->t4_enter_mono_ns, &rx_base))
                       || isn_map_get(&rx_isn_3t, m->cli_ip, m->cli_port, 0, m->srv_port, m->t4_enter_mono_ns, &rx_base);
            bool has_tx = (m->srv_ip != 0 && isn_map_get(&tx_isn_4t, m->cli_ip, m->cli_port, m->srv_ip, m->srv_port, m->t4_enter_mono_ns, &tx_base))
                       || isn_map_get(&tx_isn_3t, m->cli_ip, m->cli_port, 0, m->srv_port, m->t4_enter_mono_ns, &tx_base);
            if (!has_rx || !has_tx) {
                unmatched_count++;
                continue;
            }
            uint32_t rx_end_seq = rx_base + m->rx_bytes_end;
            uint32_t tx_end_seq = tx_base + m->tx_bytes_end;
            rx_pkt = pkt_index_find_covering(&rx_index, m->cli_ip, m->cli_port, m->srv_ip, m->srv_port,
                                             rx_end_seq, m->t4_exit_mono_ns, true);
            tx_pkt = pkt_index_find_covering(&tx_index, m->cli_ip, m->cli_port, m->srv_ip, m->srv_port,
                                             tx_end_seq, m->t5_enter_mono_ns, false);
        }
        if (!rx_pkt || !tx_pkt) {
            classify_miss(&rx_index, &tx_index, m, rx_pkt, tx_pkt, &unmatched_count, &beyond_count, &beyond_rx, &beyond_tx);
            continue;
        }

        bool has_t0 = (rx_pkt->has_t0 != 0);
        int64_t t0 = rx_pkt->t0_mono_ns;
        int64_t t1 = rx_pkt->t1_mono_ns;
        int64_t t2 = rx_pkt->t2_or_t6_mono_ns;
        bool has_t3 = (m->has_t3 != 0);
        int64_t t3 = m->t3_mono_ns;
        int64_t t4_enter = m->t4_enter_mono_ns;
        int64_t t4_exit = m->t4_exit_mono_ns;
        int64_t t5_enter = m->t5_enter_mono_ns;
        int64_t t5_exit = m->t5_exit_mono_ns;
        int64_t t6 = tx_pkt->t2_or_t6_mono_ns;

        if (has_t0 && t1 < t0) { t1 = t0; clamp_counts[CLAMP_T1_LT_T0]++; }
        if (t2 < t1) { t2 = t1; clamp_counts[CLAMP_T2_LT_T1]++; }
        if (has_t3 && t3 < t2) { has_t3 = false; stale_t3_dropped_count++; }
        if (has_t3) {
            if (t4_enter < t3) { t4_enter = t3; clamp_counts[CLAMP_T4_ENTER_LT_T3]++; }
        } else {
            if (t4_enter < t2) { t4_enter = t2; clamp_counts[CLAMP_T4_ENTER_LT_T2]++; }
        }
        if (t4_exit < t4_enter) { t4_exit = t4_enter; clamp_counts[CLAMP_T4_EXIT_LT_T4_ENTER]++; }
        if (t5_enter < t4_exit) { t5_enter = t4_exit; clamp_counts[CLAMP_T5_ENTER_LT_T4_EXIT]++; }
        if (t5_exit < t5_enter) { t5_exit = t5_enter; clamp_counts[CLAMP_T5_EXIT_LT_T5_ENTER]++; }
        if (t6 < t5_enter) { t6 = t5_enter; clamp_counts[CLAMP_T6_LT_T5_ENTER]++; }

        bool nic_t0 = ((rx_pkt->source == PKT_SRC_DPDK) ? dpdk_hw_rx_ts : ebpf_hw_rx_ts) && has_t0;
        bool use_t0 = nic_t0 && !t_start_sw;
        int64_t t_start = use_t0 ? t0 : t1;
        int64_t total_ns = t6 - t_start;

        MatchedRequest mr;
        memset(&mr, 0, sizeof(mr));
        mr.request_id = (uint32_t)matched.len;
        mr.source = rx_pkt->source;
        mr.has_t0 = use_t0 ? 1 : 0;
        mr.nic_t0 = nic_t0 ? 1 : 0;
        mr.has_t3 = has_t3 ? 1 : 0;
        mr.rx_t1_sw_valid = rx_pkt->t1_sw_valid;
        mr.cli_ip = m->cli_ip;
        mr.cli_port = m->cli_port;
        mr.srv_ip = (m->srv_ip != 0) ? m->srv_ip : rx_pkt->srv_ip;
        mr.srv_port = m->srv_port;
        mr.mux_ring_idx = m->ring_idx;
        mr.mux_pid = m->pid;
        mr.mux_tid = m->tid;
        mr.mux_worker_id = m->worker_id;
        mr.mux_cpu = m->cpu;
        mr.rx_cpu = rx_pkt->cpu;
        mr.tx_cpu = tx_pkt->cpu;
        mr.rx_port_id = rx_pkt->port_id;
        mr.rx_queue_id = rx_pkt->queue_id;
        mr.rx_batch_len = rx_pkt->batch_len;
        mr.rx_pid = rx_pkt->pid;
        mr.rx_tid = rx_pkt->tid;
        mr.tx_tid = tx_pkt->tid;
        mr.rx_t1_mono_ns = rx_pkt->t1_mono_ns;
        mr.t0 = t0;
        mr.t1 = t1;
        mr.t2 = t2;
        mr.t3 = t3;
        mr.t4_enter = t4_enter;
        mr.t4_exit = t4_exit;
        mr.t5_enter = t5_enter;
        mr.t5_exit = t5_exit;
        mr.t6 = t6;
        mr.t_start = t_start;
        mr.total_ns = total_ns;
        mr.rx_pkt_idx = (uint32_t)(rx_pkt - rx_index.pkts);
        mr.tx_pkt_idx = (uint32_t)(tx_pkt - tx_index.pkts);
        MatchedVec_push(&matched, mr);
    }
    } /* end serial join_mux */
    free(msort);

    int64_t rx_packets_claimed = 0, rx_end_packets_unclaimed = 0, tx_packets_claimed = 0, tx_end_packets_unclaimed = 0;
    int64_t rx_shared_requests = 0, tx_shared_requests = 0;
    {
        uint32_t *rx_hits = (uint32_t *)xcalloc(all_rx.len ? all_rx.len : 1, sizeof(uint32_t));
        uint32_t *tx_hits = (uint32_t *)xcalloc(all_tx.len ? all_tx.len : 1, sizeof(uint32_t));
        for (size_t i = 0; i < matched.len; i++) {
            rx_hits[matched.data[i].rx_pkt_idx]++;
            tx_hits[matched.data[i].tx_pkt_idx]++;
        }
        ClaimEnd *rx_ends = end_byte_offsets(&all_mux, false);
        ClaimEnd *tx_ends = end_byte_offsets(&all_mux, true);
        count_packet_claims(all_rx.data, all_rx.len, rx_hits, rx_ends, all_mux.len, &rx_isn_4t, &rx_isn_3t,
                            &rx_packets_claimed, &rx_end_packets_unclaimed, &rx_shared_requests);
        count_packet_claims(all_tx.data, all_tx.len, tx_hits, tx_ends, all_mux.len, &tx_isn_4t, &tx_isn_3t,
                            &tx_packets_claimed, &tx_end_packets_unclaimed, &tx_shared_requests);
        free(rx_ends);
        free(tx_ends);
        free(rx_hits);
        free(tx_hits);
    }
    pkt_index_free(&rx_index);
    pkt_index_free(&tx_index);
    isn_map_free(&rx_isn_4t);
    isn_map_free(&rx_isn_3t);
    isn_map_free(&tx_isn_4t);
    isn_map_free(&tx_isn_3t);

    /* 7. Join scheduler & build idle intervals and run 5-bucket conservation */
    phase_log("bucket", "matched=%zu unmatched=%" PRId64, matched.len, unmatched_count);
    if (sched_async) {
        pthread_join(sched_th, NULL);
    } else {
        build_sched_intervals(all_sched.data, all_sched.len, &stack_tids,
                              &preempt_by_tid, &irq_by_cpu, &net_rx_softirq_by_cpu, &wakeup_by_tid);
    }
    u32_set_free(&stack_tids);

    IvMap dpdk_idle_by_pq, mux_idle_by_pw, mux_idle_by_tid;
    build_idle_intervals(all_idle.data, all_idle.len, &dpdk_idle_by_pq, &mux_idle_by_pw, &mux_idle_by_tid);

    bool is_afpacket = (strcmp(ebpf_meta.mode, "afpacket") == 0);
    U32Vec flat_prec_ids = {0};
    int64_t sync_tx_clipped = 0;
    int64_t conservation_max_err_ns = run_5bucket_attribution(
        &matched, &headers, stack_name, is_afpacket, &all_rx,
        &preempt_by_tid, &irq_by_cpu, &net_rx_softirq_by_cpu, &wakeup_by_tid,
        &dpdk_idle_by_pq, &mux_idle_by_pw, &mux_idle_by_tid,
        &tx_submit_by_pw, &tx_submit_by_tid, cov_end, cov_has, &sync_tx_clipped, &flat_prec_ids);

    iv_map_free(&preempt_by_tid);
    iv_map_free(&irq_by_cpu);
    iv_map_free(&net_rx_softirq_by_cpu);
    iv_map_free(&wakeup_by_tid);
    iv_map_free(&dpdk_idle_by_pq);
    iv_map_free(&mux_idle_by_pw);
    iv_map_free(&mux_idle_by_tid);
    iv_map_free(&tx_submit_by_pw);
    iv_map_free(&tx_submit_by_tid);

    /* 8. Aggregate statistics & write JSON report */
    phase_log("write", "matched=%zu", matched.len);
    const char *driver_name = "unknown";
    size_t st_cnt[10] = {0};
    __int128 st_sum[10] = {0};
    int64_t st_min[10], st_max[10];
    for (int s = 0; s < 10; s++) { st_min[s] = INT64_MAX; st_max[s] = INT64_MIN; }
    __int128 b_sums[NUM_BUCKETS] = {0};
    int64_t b_mins[NUM_BUCKETS], b_maxs[NUM_BUCKETS];
    for (int b = 0; b < NUM_BUCKETS; b++) { b_mins[b] = INT64_MAX; b_maxs[b] = INT64_MIN; }
    bool any_matched_t0 = false;
    int64_t t1_sw_matched_count = 0;

    if (nt > 1 && matched.len >= 100000) {
        StatsChunkCtx sctx[8];
        pthread_t sth[8];
        for (int t = 0; t < nt; t++) {
            sctx[t].matched = matched.data;
            sctx[t].lo = (matched.len * (size_t)t) / (size_t)nt;
            sctx[t].hi = (matched.len * (size_t)(t + 1)) / (size_t)nt;
        }
        for (int t = 1; t < nt; t++) pthread_create(&sth[t], NULL, stats_chunk_fn, &sctx[t]);
        stats_chunk_fn(&sctx[0]);
        for (int t = 1; t < nt; t++) pthread_join(sth[t], NULL);
        for (int t = 0; t < nt; t++) {
            if (sctx[t].any_matched_t0) any_matched_t0 = true;
            t1_sw_matched_count += sctx[t].t1_sw_matched_count;
            for (int s = 0; s < 10; s++) {
                st_cnt[s] += sctx[t].st_cnt[s];
                st_sum[s] += sctx[t].st_sum[s];
                if (sctx[t].st_min[s] < st_min[s]) st_min[s] = sctx[t].st_min[s];
                if (sctx[t].st_max[s] > st_max[s]) st_max[s] = sctx[t].st_max[s];
            }
            for (int b = 0; b < NUM_BUCKETS; b++) {
                b_sums[b] += sctx[t].b_sums[b];
                if (sctx[t].b_mins[b] < b_mins[b]) b_mins[b] = sctx[t].b_mins[b];
                if (sctx[t].b_maxs[b] > b_maxs[b]) b_maxs[b] = sctx[t].b_maxs[b];
            }
        }
    } else if (matched.len > 0) {
        StatsChunkCtx sctx;
        sctx.matched = matched.data; sctx.lo = 0; sctx.hi = matched.len;
        stats_chunk_fn(&sctx);
        any_matched_t0 = sctx.any_matched_t0;
        t1_sw_matched_count = sctx.t1_sw_matched_count;
        memcpy(st_cnt, sctx.st_cnt, sizeof(st_cnt));
        memcpy(st_sum, sctx.st_sum, sizeof(st_sum));
        memcpy(st_min, sctx.st_min, sizeof(st_min));
        memcpy(st_max, sctx.st_max, sizeof(st_max));
        memcpy(b_sums, sctx.b_sums, sizeof(b_sums));
        memcpy(b_mins, sctx.b_mins, sizeof(b_mins));
        memcpy(b_maxs, sctx.b_maxs, sizeof(b_maxs));
    }
    bool hw_rx_ts_final = false;
    if (has_dpdk_pkts) {
        for (size_t i = 0; i < headers.len; i++) {
            if (headers.data[i].kind == SB_RING_DPDK_RX && headers.data[i].driver_name[0] != '\0') {
                driver_name = headers.data[i].driver_name;
                break;
            }
        }
        hw_rx_ts_final = dpdk_hw_rx_ts && (matched.len > 0 ? any_matched_t0 : true);
    } else {
        if (ebpf_meta.driver_name[0] != '\0') {
            driver_name = ebpf_meta.driver_name;
        } else {
            for (size_t i = 0; i < headers.len; i++) {
                if (headers.data[i].kind == SB_RING_EBPF && headers.data[i].driver_name[0] != '\0') {
                    driver_name = headers.data[i].driver_name;
                    break;
                }
            }
        }
        hw_rx_ts_final = ebpf_hw_rx_ts && (matched.len > 0 ? any_matched_t0 : true);
    }

    double window_ms = 0.0;
    if (ctrl.present && ctrl.open_mono_ns > 0 && ctrl.close_mono_ns > ctrl.open_mono_ns) {
        window_ms = (double)(ctrl.close_mono_ns - ctrl.open_mono_ns) / 1000000.0;
    } else if (matched.len > 0) {
        int64_t t_min = matched.data[0].t_start, t_max = matched.data[0].t6;
        for (size_t i = 1; i < matched.len; i++) {
            if (matched.data[i].t_start < t_min) t_min = matched.data[i].t_start;
            if (matched.data[i].t6 > t_max) t_max = matched.data[i].t6;
        }
        window_ms = (double)(t_max - t_min) / 1000000.0;
    }

    double unmatched_rate = (all_mux.len > 0) ? ((double)unmatched_count / (double)all_mux.len) : 0.0;
    int64_t monotonic_clamp_count = 0;
    for (int i = 0; i < NUM_CLAMPS; i++) monotonic_clamp_count += clamp_counts[i];

    uint64_t mux_ring_count = 0, ebpf_ring_count = 0, dpdk_ring_count = 0;
    uint64_t mux_records_total = 0, mux_records_dropped = 0, ebpf_records_dropped = 0, dpdk_records_dropped = 0;
    uint64_t mux_stamp_alloc_fail = 0, mux_framed_requests = 0;
    for (size_t i = 0; i < all_mux.len; i++) mux_framed_requests += all_mux.data[i].framed;
    uint64_t ktrace_ring_count = 0, ktrace_records_dropped = 0;
    for (size_t i = 0; i < headers.len; i++) {
        uint32_t k = headers.data[i].kind;
        if (k == SB_RING_MUX) {
            mux_ring_count++;
            mux_records_total += headers.data[i].records;
            mux_records_dropped += headers.data[i].dropped;
            mux_stamp_alloc_fail += headers.data[i].stamp_alloc_fail;
        } else if (k == SB_RING_EBPF) {
            ebpf_ring_count++;
            ebpf_records_dropped += headers.data[i].dropped;
        } else if (k == SB_RING_DPDK_RX || k == SB_RING_DPDK_TX) {
            dpdk_ring_count++;
            dpdk_records_dropped += headers.data[i].dropped;
        } else if (k == SB_RING_KTRACE) {
            ktrace_ring_count++;
            ktrace_records_dropped += headers.data[i].dropped;
        }
    }

    if (mux_ring_count == 0 || all_cs.len == 0) {
        fprintf(stderr,
                "stackbench-trace-join: WARNING: trace_dir=%s has "
                "mux_rings=%" PRIu64 " ebpf_rings=%" PRIu64 " "
                "dpdk_rings=%" PRIu64 " clock_syncs=%zu\n",
                trace_dir, mux_ring_count, ebpf_ring_count, dpdk_ring_count, all_cs.len);
    }

    mkdir_p_parent(out_path);
    FILE *out = fopen(out_path, "wb");
    if (!out) {
        fprintf(stderr, "ERROR: Failed to open output %s: %s\n", out_path, strerror(errno));
        return 1;
    }

    fputs("{\n  \"metadata\": {\n", out);
    fputs("    \"stack\": ", out); fprint_json_str(out, stack_name); fputs(",\n", out);
    fputs("    \"driver_name\": ", out); fprint_json_str(out, driver_name); fputs(",\n", out);
    fprintf(out, "    \"hw_rx_ts\": %s,\n", hw_rx_ts_final ? "true" : "false");
    fputs("    \"window_ms\": ", out); fprint_round(out, window_ms, 3); fputs(",\n", out);
    fprintf(out, "    \"matched_requests\": %zu,\n", matched.len);
    fprintf(out, "    \"unmatched_mux_requests\": %" PRId64 ",\n", unmatched_count);
    fputs("    \"unmatched_rate\": ", out); fprint_round(out, unmatched_rate, 6); fputs(",\n", out);
    /* Requests left out of unmatched_mux_requests: each packet they lack would be on rings that had filled
     * before it (ring_coverage_end_ns); by_dir counts those lacking the RX, the TX packet. */
    fprintf(out, "    \"unmatched_beyond_ring_coverage\": %" PRId64 ",\n", beyond_count);
    fprintf(out, "    \"unmatched_beyond_ring_coverage_by_dir\": {\"rx\": %" PRId64 ", \"tx\": %" PRId64 "},\n",
            beyond_rx, beyond_tx);
    /* Each ring that dropped records: its last record's time (CLOCK_MONOTONIC ns), by file name */
    fputs("    \"ring_coverage_end_ns\": {", out);
    for (size_t i = 0, k = 0; i < n_rings; i++) {
        if (!cov_has[i]) continue;
        fputs(k++ ? ", " : "", out);
        fprint_json_str(out, ring_names[i]);
        fprintf(out, ": %" PRId64, cov_end[i]);
    }
    fputs("},\n", out);
    /* Matched requests whose synchronous TX claim over (T5_exit, T6) stopped at their filled socket-mux ring's
     * coverage end, before T6 */
    fprintf(out, "    \"sync_tx_clipped_at_ring_coverage\": %" PRId64 ",\n", sync_tx_clipped);
    fprintf(out, "    \"conn_tuples_multi_isn\": %" PRId64 ",\n", conn_tuples_multi_isn);
    fprintf(out, "    \"clock_sync_pairs\": %zu,\n", all_cs.len + ebpf_meta.phc_sync.len);
    fprintf(out, "    \"clock_sync_dropped_wide\": %zu,\n", clock_sync_dropped_wide);
    fprintf(out, "    \"conservation_max_err_ns\": %" PRId64 ",\n", conservation_max_err_ns);
    fprintf(out, "    \"clock_bit_width\": %d,\n", has_dpdk_pkts ? detected_bit_width : 64);
    fprintf(out, "    \"t0_invalid_count\": %" PRId64 ",\n", t0_invalid_count);
    {
        size_t t_start_nic = 0, n_nic_t0 = 0;
        for (size_t i = 0; i < matched.len; i++) {
            if (matched.data[i].has_t0) t_start_nic++;
            if (matched.data[i].nic_t0) n_nic_t0++;
        }
        fprintf(out, "    \"t_start_mode\": \"%s\",\n", t_start_sw ? "sw" : "auto");
        fprintf(out, "    \"t_start_source\": {\"nic\": %zu, \"sw\": %zu},\n", t_start_nic, matched.len - t_start_nic);
        /* T1 - T0 of the requests whose NIC stamp converted, whether or not they start at it */
        fputs("    \"t0_to_t1_ns\": ", out);
        if (n_nic_t0 == 0) {
            fputs("{\"p50\": null, \"p90\": null, \"p99\": null},\n", out);
        } else {
            int64_t *d = (int64_t *)xmalloc(n_nic_t0 * sizeof(int64_t));
            size_t k = 0;
            for (size_t i = 0; i < matched.len; i++) {
                if (matched.data[i].nic_t0) d[k++] = matched.data[i].t1 - matched.data[i].t0;
            }
            size_t lb = 0;
            double p50 = percentile_select_i64(d, n_nic_t0, 0.50, &lb);
            double p90 = percentile_select_i64(d, n_nic_t0, 0.90, &lb);
            double p99 = percentile_select_i64(d, n_nic_t0, 0.99, &lb);
            free(d);
            fputs("{\"p50\": ", out); fprint_round(out, p50, 3);
            fputs(", \"p90\": ", out); fprint_round(out, p90, 3);
            fputs(", \"p99\": ", out); fprint_round(out, p99, 3); fputs("},\n", out);
        }
        fprintf(out, "    \"phc_anchor_count\": %zu,\n", phc_anchor_count);
        const struct { const char *key; bool has; int64_t val; } opt[] = {
            {"phc_width_min_ns", has_phc_width, phc_width_min_ns},
            {"phc_fit_residual_ns", has_phc_residual, phc_fit_residual},
        };
        for (size_t i = 0; i < sizeof(opt) / sizeof(opt[0]); i++) {
            if (opt[i].has) fprintf(out, "    \"%s\": %" PRId64 ",\n", opt[i].key, opt[i].val);
            else fprintf(out, "    \"%s\": null,\n", opt[i].key);
        }
        fprintf(out, "    \"nic_cal_anchor_count\": %zu,\n", nic_cal_anchor_count);
        const struct { const char *key; bool has; int64_t val; } nopt[] = {
            {"nic_cal_width_min_ns", has_nic_cal_width, nic_cal_width_min_ns},
            {"nic_cal_fit_residual_ns", has_nic_cal_residual, nic_cal_fit_residual},
        };
        for (size_t i = 0; i < sizeof(nopt) / sizeof(nopt[0]); i++) {
            if (nopt[i].has) fprintf(out, "    \"%s\": %" PRId64 ",\n", nopt[i].key, nopt[i].val);
            else fprintf(out, "    \"%s\": null,\n", nopt[i].key);
        }
    }
    fprintf(out, "    \"monotonic_clamp_count\": %" PRId64 ",\n", monotonic_clamp_count);
    fprintf(out, "    \"stale_t3_dropped_count\": %" PRId64 ",\n", stale_t3_dropped_count);

    /* monotonic_clamps_by_stage */
    fputs("    \"monotonic_clamps_by_stage\": {", out);
    bool first_clamp = true;
    for (int i = 0; i < NUM_CLAMPS; i++) {
        if (clamp_counts[i] > 0) {
            fprintf(out, "%s\n      \"%s\": %" PRId64, first_clamp ? "" : ",", CLAMP_NAMES[i], clamp_counts[i]);
            first_clamp = false;
        }
    }
    fputs(first_clamp ? "},\n" : "\n    },\n", out);

    fprintf(out, "    \"mux_ring_count\": %" PRIu64 ",\n", mux_ring_count);
    fprintf(out, "    \"ebpf_ring_count\": %" PRIu64 ",\n", ebpf_ring_count);
    fprintf(out, "    \"dpdk_ring_count\": %" PRIu64 ",\n", dpdk_ring_count);
    fprintf(out, "    \"mux_records_total\": %" PRIu64 ",\n", mux_records_total);
    fprintf(out, "    \"mux_records_dropped\": %" PRIu64 ",\n", mux_records_dropped);
    fprintf(out, "    \"mux_framed_requests\": %" PRIu64 ",\n", mux_framed_requests);
    fprintf(out, "    \"mux_stamp_alloc_fail\": %" PRIu64 ",\n", mux_stamp_alloc_fail);
    /* Requests the tracer lost for want of stamp memory: matched_requests undercounts the window. */
    fprintf(out, "    \"degraded\": %s,\n", mux_stamp_alloc_fail ? "true" : "false");
    fprintf(out, "    \"rx_packets_claimed\": %" PRId64 ",\n", rx_packets_claimed);
    fprintf(out, "    \"rx_shared_requests\": %" PRId64 ",\n", rx_shared_requests);
    fprintf(out, "    \"rx_end_packets_unclaimed\": %" PRId64 ",\n", rx_end_packets_unclaimed);
    fprintf(out, "    \"tx_packets_claimed\": %" PRId64 ",\n", tx_packets_claimed);
    fprintf(out, "    \"tx_end_packets_unclaimed\": %" PRId64 ",\n", tx_end_packets_unclaimed);
    fprintf(out, "    \"ebpf_records_dropped\": %" PRIu64 ",\n", ebpf_records_dropped);
    fprintf(out, "    \"dpdk_records_dropped\": %" PRIu64 ",\n", dpdk_records_dropped);
    fprintf(out, "    \"tx_submit_count\": %zu,\n", all_tx_sub.len);
    fprintf(out, "    \"t1_sw_matched_count\": %" PRId64 ",\n", t1_sw_matched_count);
    fprintf(out, "    \"ebpf_bpf_dropped\": %" PRId64 ",\n", ebpf_meta.has_bpf_dropped ? ebpf_meta.bpf_dropped : 0);

    fprintf(out, "    \"ebpf_records_by_type\": {\n"
                 "      \"conn_isn\": %" PRId64 ",\n"
                 "      \"ebpf_rx\": %" PRId64 ",\n"
                 "      \"ebpf_tx\": %" PRId64 ",\n"
                 "      \"ebpf_sched\": %" PRId64 "\n"
                 "    },\n",
            ec.conn_isn, ec.ebpf_rx, ec.ebpf_tx, ec.ebpf_sched);

    fputs("    \"ebpf_sched_by_subtype\": {\n", out);
    fprintf(out, "      \"sched_switch\": %" PRId64 ",\n", ec.sched_switch);
    fprintf(out, "      \"sched_waking\": %" PRId64 ",\n", ec.sched_waking);
    fprintf(out, "      \"irq_entry\": %" PRId64 ",\n", ec.irq_entry);
    fprintf(out, "      \"irq_exit\": %" PRId64 ",\n", ec.irq_exit);
    fprintf(out, "      \"softirq_entry\": %" PRId64 ",\n", ec.softirq_entry);
    fprintf(out, "      \"softirq_exit\": %" PRId64, ec.softirq_exit);
    if (ec.irq_span > 0) fprintf(out, ",\n      \"irq_span\": %" PRId64, ec.irq_span);
    if (ec.softirq_span > 0) fprintf(out, ",\n      \"softirq_span\": %" PRId64, ec.softirq_span);
    fputs("\n    },\n", out);
    fprintf(out, "    \"ktrace_ring_count\": %" PRIu64 ",\n", ktrace_ring_count);
    fprintf(out, "    \"ktrace_records_dropped\": %" PRIu64 ",\n", ktrace_records_dropped);
    fprintf(out, "    \"ktrace_records_by_type\": {\n"
                 "      \"clock_sync\": %" PRId64 ",\n"
                 "      \"rx\": %" PRId64 ",\n"
                 "      \"tx\": %" PRId64 ",\n"
                 "      \"irq_span\": %" PRId64 ",\n"
                 "      \"softirq_span\": %" PRId64 "\n"
                 "    }\n  },\n",
            ec.kt_clock_sync, ec.kt_rx, ec.kt_tx, ec.kt_irq_span, ec.kt_softirq_span);

    /* stages_ns: use precomputed parallel min/max/sum/count */
    fputs("  \"stages_ns\": {\n", out);
    static const char *STAGE_NAMES[10] = {
        "total", "t0_to_t1", "t1_to_t2", "t2_to_t3", "t3_to_t4_enter",
        "t4_enter_to_t4_exit", "t4_exit_to_t5_enter", "t5_enter_to_t5_exit",
        "t5_enter_to_t6", "t5_exit_to_t6"
    };

    I64Vec svals = {0};
    double overall_p99 = 0.0;
    __int128 sum_total_ns = st_sum[0];

    for (int s = 0; s < 10; s++) {
        if (st_cnt[s] == 0) {
            svals.len = 0;
            write_stage_summary(out, STAGE_NAMES[s], &svals, s < 9, s == 0 ? &overall_p99 : NULL);
        } else if (st_min[s] == st_max[s]) {
            double cval = (double)st_min[s];
            if (s == 0) overall_p99 = cval;
            fprintf(out, "    \"%s\": {\n", STAGE_NAMES[s]);
            fprintf(out, "      \"count\": %zu,\n", st_cnt[s]);
            fputs("      \"mean\": ", out); fprint_round(out, cval, 3); fputs(",\n", out);
            fprintf(out, "      \"min\": %" PRId64 ",\n", st_min[s]);
            fputs("      \"p50\": ", out); fprint_round(out, cval, 3); fputs(",\n", out);
            fputs("      \"p90\": ", out); fprint_round(out, cval, 3); fputs(",\n", out);
            fputs("      \"p95\": ", out); fprint_round(out, cval, 3); fputs(",\n", out);
            fputs("      \"p99\": ", out); fprint_round(out, cval, 3); fputs(",\n", out);
            fputs("      \"p999\": ", out); fprint_round(out, cval, 3); fputs(",\n", out);
            fprintf(out, "      \"max\": %" PRId64 "\n", st_max[s]);
            fprintf(out, "    }%s\n", (s < 9) ? "," : "");
        } else {
            I64Vec_reserve(&svals, st_cnt[s]);
            int64_t *dst = svals.data;
            size_t k = 0;
            for (size_t i = 0; i < matched.len; i++) {
                const MatchedRequest *r = &matched.data[i];
                switch (s) {
                    case 0: dst[k++] = r->total_ns; break;
                    case 1: if (r->has_t0) dst[k++] = r->t1 - r->t0; break;
                    case 2: dst[k++] = r->t2 - r->t1; break;
                    case 3: if (r->has_t3) dst[k++] = r->t3 - r->t2; break;
                    case 4: if (r->has_t3) dst[k++] = r->t4_enter - r->t3; break;
                    case 5: dst[k++] = r->t4_exit - r->t4_enter; break;
                    case 6: dst[k++] = r->t5_enter - r->t4_exit; break;
                    case 7: dst[k++] = r->t5_exit - r->t5_enter; break;
                    case 8: dst[k++] = r->t6 - r->t5_enter; break;
                    case 9: dst[k++] = (r->t6 > r->t5_exit) ? (r->t6 - r->t5_exit) : 0; break;
                }
            }
            svals.len = k;
            write_stage_summary(out, STAGE_NAMES[s], &svals, s < 9, s == 0 ? &overall_p99 : NULL);
        }
    }
    fputs("  },\n", out);

    /* buckets_ns: tail_p99_mean (O(1) when total_ns is constant, else parallel) + parallel quickselect */
    static const char *BUCKET_NAMES[NUM_BUCKETS] = {
        "exec", "notify_sync", "queue", "preempt_direct", "preempt_indirect"
    };
    __int128 b_tail_sums[NUM_BUCKETS] = {0};
    size_t tail_cnt = 0;
    if (matched.len > 0) {
        if (st_min[0] == st_max[0]) {
            tail_cnt = matched.len;
            memcpy(b_tail_sums, b_sums, sizeof(b_tail_sums));
        } else if (nt > 1 && matched.len >= 100000) {
            TailChunkCtx tctx[8];
            pthread_t tth[8];
            for (int t = 0; t < nt; t++) {
                tctx[t].matched = matched.data;
                tctx[t].lo = (matched.len * (size_t)t) / (size_t)nt;
                tctx[t].hi = (matched.len * (size_t)(t + 1)) / (size_t)nt;
                tctx[t].overall_p99 = overall_p99;
            }
            for (int t = 1; t < nt; t++) pthread_create(&tth[t], NULL, tail_chunk_fn, &tctx[t]);
            tail_chunk_fn(&tctx[0]);
            for (int t = 1; t < nt; t++) pthread_join(tth[t], NULL);
            for (int t = 0; t < nt; t++) {
                tail_cnt += tctx[t].tail_cnt;
                for (int b = 0; b < NUM_BUCKETS; b++) b_tail_sums[b] += tctx[t].b_tail_sums[b];
            }
        } else {
            TailChunkCtx tctx;
            tctx.matched = matched.data; tctx.lo = 0; tctx.hi = matched.len;
            tctx.overall_p99 = overall_p99;
            tail_chunk_fn(&tctx);
            tail_cnt = tctx.tail_cnt;
            memcpy(b_tail_sums, tctx.b_tail_sums, sizeof(b_tail_sums));
        }
    }
    fputs("  \"buckets_ns\": {\n", out);
    size_t bn = matched.len;
    BucketPctCtx bpctx[NUM_BUCKETS];
    pthread_t bpth[NUM_BUCKETS];
    bool bp_spawned[NUM_BUCKETS] = {false};
    if (nt > 1 && bn >= 100000) {
        for (int b = 0; b < NUM_BUCKETS; b++) {
            if (b_mins[b] != b_maxs[b]) {
                bpctx[b] = (BucketPctCtx){matched.data, bn, b, 0.0, 0.0, 0.0};
                pthread_create(&bpth[b], NULL, bucket_pct_fn, &bpctx[b]);
                bp_spawned[b] = true;
            }
        }
        for (int b = 0; b < NUM_BUCKETS; b++) {
            if (bp_spawned[b]) pthread_join(bpth[b], NULL);
        }
    }
    for (int b = 0; b < NUM_BUCKETS; b++) {
        double bp50 = 0.0, bp95 = 0.0, bp99 = 0.0;
        if (bn > 0) {
            if (b_mins[b] == b_maxs[b]) {
                bp50 = bp95 = bp99 = (double)b_mins[b];
            } else if (bp_spawned[b]) {
                bp50 = bpctx[b].p50; bp95 = bpctx[b].p95; bp99 = bpctx[b].p99;
            } else {
                I64Vec_reserve(&svals, bn);
                int64_t *dst = svals.data;
                for (size_t i = 0; i < bn; i++) dst[i] = matched.data[i].buckets[b];
                size_t lb = 0;
                bp50 = percentile_select_i64(dst, bn, 0.50, &lb);
                bp95 = percentile_select_i64(dst, bn, 0.95, &lb);
                bp99 = percentile_select_i64(dst, bn, 0.99, &lb);
            }
        }
        fprintf(out, "    \"%s\": {\n", BUCKET_NAMES[b]);
        fputs("      \"mean\": ", out); fprint_round(out, bn > 0 ? (double)b_sums[b] / (double)bn : 0.0, 3); fputs(",\n", out);
        fputs("      \"share_pct\": ", out); fprint_round(out, sum_total_ns > 0 ? (100.0 * (double)b_sums[b] / (double)sum_total_ns) : 0.0, 3); fputs(",\n", out);
        fputs("      \"p50\": ", out); fprint_round(out, bp50, 3); fputs(",\n", out);
        fputs("      \"p95\": ", out); fprint_round(out, bp95, 3); fputs(",\n", out);
        fputs("      \"p99\": ", out); fprint_round(out, bp99, 3); fputs(",\n", out);
        fputs("      \"tail_p99_mean\": ", out); fprint_round(out, tail_cnt > 0 ? (double)b_tail_sums[b] / (double)tail_cnt : 0.0, 3); fputs("\n", out);
        fprintf(out, "    }%s\n", (b < NUM_BUCKETS - 1) ? "," : "");
    }
    fputs("  },\n", out);
    I64Vec_free(&svals);

    write_conditional_bands(out, matched.data, matched.len);
    fputs(",\n", out);

    /* Top-K slowest request waterfalls: O(N) selection when K << N */
    size_t k_out = (waterfalls_k > 0) ? (size_t)waterfalls_k : 0;
    if (k_out > matched.len) k_out = matched.len;
    uint32_t *wf_idx = (uint32_t *)xmalloc((k_out ? k_out : 1) * sizeof(uint32_t));
    if (k_out > 0 && k_out <= 1024 && matched.len > k_out * 4) {
        size_t cur_k = 0;
        for (size_t i = 0; i < matched.len; i++) {
            int64_t tot = matched.data[i].total_ns;
            if (cur_k == k_out) {
                const MatchedRequest *last = &matched.data[wf_idx[cur_k - 1]];
                if (tot < last->total_ns || (tot == last->total_ns && matched.data[i].request_id >= last->request_id)) {
                    continue;
                }
            }
            size_t pos = cur_k < k_out ? cur_k++ : (k_out - 1);
            while (pos > 0) {
                const MatchedRequest *prev = &matched.data[wf_idx[pos - 1]];
                if (tot > prev->total_ns || (tot == prev->total_ns && matched.data[i].request_id < prev->request_id)) {
                    wf_idx[pos] = wf_idx[pos - 1];
                    pos--;
                } else {
                    break;
                }
            }
            wf_idx[pos] = (uint32_t)i;
        }
    } else if (k_out > 0) {
        uint32_t *all_idx = (uint32_t *)xmalloc(matched.len * sizeof(uint32_t));
        for (size_t i = 0; i < matched.len; i++) all_idx[i] = (uint32_t)i;
        g_sort_matched_base = matched.data;
        qsort(all_idx, matched.len, sizeof(uint32_t), cmp_waterfall_idx);
        memcpy(wf_idx, all_idx, k_out * sizeof(uint32_t));
        free(all_idx);
    }

    fputs("  \"waterfalls\": [", out);
    for (size_t wi = 0; wi < k_out; wi++) {
        const MatchedRequest *r = &matched.data[wf_idx[wi]];
        char cli_s[32], srv_s[32];
        format_ipv4_host(r->cli_ip, cli_s, sizeof(cli_s));
        format_ipv4_host(r->srv_ip, srv_s, sizeof(srv_s));
        fprintf(out, "%s\n    {\n", wi == 0 ? "" : ",");
        fprintf(out, "      \"request_id\": %u,\n", r->request_id);
        fprintf(out, "      \"conn\": \"%s:%u->%s:%u\",\n", cli_s, r->cli_port, srv_s, r->srv_port);
        fprintf(out, "      \"total_ns\": %" PRId64 ",\n", r->total_ns);
        fputs("      \"stages_ns\": {\n", out);
        fprintf(out, "        \"total\": %" PRId64 ",\n", r->total_ns);
        if (r->has_t0) fprintf(out, "        \"t0_to_t1\": %" PRId64 ",\n", r->t1 - r->t0);
        fprintf(out, "        \"t1_to_t2\": %" PRId64 ",\n", r->t2 - r->t1);
        if (r->has_t3) fprintf(out, "        \"t2_to_t3\": %" PRId64 ",\n", r->t3 - r->t2);
        if (r->has_t3) fprintf(out, "        \"t3_to_t4_enter\": %" PRId64 ",\n", r->t4_enter - r->t3);
        fprintf(out, "        \"t4_enter_to_t4_exit\": %" PRId64 ",\n", r->t4_exit - r->t4_enter);
        fprintf(out, "        \"t4_exit_to_t5_enter\": %" PRId64 ",\n", r->t5_enter - r->t4_exit);
        fprintf(out, "        \"t5_enter_to_t5_exit\": %" PRId64 ",\n", r->t5_exit - r->t5_enter);
        fprintf(out, "        \"t5_enter_to_t6\": %" PRId64 ",\n", r->t6 - r->t5_enter);
        fprintf(out, "        \"t5_exit_to_t6\": %" PRId64 "\n", (r->t6 > r->t5_exit) ? (r->t6 - r->t5_exit) : 0);
        fputs("      },\n", out);
        fprintf(out, "      \"buckets_ns\": {\n"
                     "        \"exec\": %" PRId64 ",\n"
                     "        \"notify_sync\": %" PRId64 ",\n"
                     "        \"queue\": %" PRId64 ",\n"
                     "        \"preempt_direct\": %" PRId64 ",\n"
                     "        \"preempt_indirect\": %" PRId64 "\n"
                     "      },\n",
                r->buckets[BKT_EXEC], r->buckets[BKT_NOTIFY_SYNC], r->buckets[BKT_QUEUE],
                r->buckets[BKT_PREEMPT_DIRECT], r->buckets[BKT_PREEMPT_INDIRECT]);
        fputs("      \"preceding_requests\": [", out);
        for (uint32_t pi = 0; pi < r->prec_len; pi++) {
            fprintf(out, "%s%u", pi == 0 ? "" : ", ", flat_prec_ids.data[r->prec_off + pi]);
        }
        fputs("]\n    }", out);
    }
    fputs(k_out > 0 ? "\n  ]\n}\n" : "]\n}\n", out);
    fclose(out);

    free(wf_idx);
    U32Vec_free(&flat_prec_ids);
    MatchedVec_free(&matched);
    PhcSampleVec_free(&ebpf_meta.phc_sync);
    RingHdrVec_free(&headers);
    ClockSyncVec_free(&all_cs);
    ConnIsnVec_free(&all_isn);
    PktVec_free(&all_rx);
    PktVec_free(&all_tx);
    IdleEdgeVec_free(&all_idle);
    MuxReqVec_free(&all_mux);
    SchedVec_free(&all_sched);
    TxSubmitVec_free(&all_tx_sub);
    free(cov_end);
    free(cov_has);
    for (size_t i = 0; i < n_rings; i++) free(ring_names[i]);
    free(ring_names);
    phase_log("done", "rings=%zu", n_rings);
    return 0;
}

int main(int argc, char **argv) {
    const char *trace_dir = NULL;
    const char *stack_name = NULL;
    const char *out_path = NULL;
    int waterfalls_k = 10;
    const char *t_start = "auto";
    clock_gettime(CLOCK_MONOTONIC, &g_join_start);

    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--trace-dir") == 0 && i + 1 < argc) {
            trace_dir = argv[++i];
        } else if (strncmp(argv[i], "--trace-dir=", 12) == 0) {
            trace_dir = argv[i] + 12;
        } else if (strcmp(argv[i], "--stack") == 0 && i + 1 < argc) {
            stack_name = argv[++i];
        } else if (strncmp(argv[i], "--stack=", 8) == 0) {
            stack_name = argv[i] + 8;
        } else if (strcmp(argv[i], "--out") == 0 && i + 1 < argc) {
            out_path = argv[++i];
        } else if (strncmp(argv[i], "--out=", 6) == 0) {
            out_path = argv[i] + 6;
        } else if (strcmp(argv[i], "--waterfalls") == 0 && i + 1 < argc) {
            waterfalls_k = atoi(argv[++i]);
        } else if (strncmp(argv[i], "--waterfalls=", 13) == 0) {
            waterfalls_k = atoi(argv[i] + 13);
        } else if (strcmp(argv[i], "--t-start") == 0 && i + 1 < argc) {
            t_start = argv[++i];
        } else if (strncmp(argv[i], "--t-start=", 10) == 0) {
            t_start = argv[i] + 10;
        } else if (strcmp(argv[i], "-h") == 0 || strcmp(argv[i], "--help") == 0) {
            fprintf(stderr, "Usage: stackbench-trace-join --trace-dir <dir> --stack <name> --out <path> [--waterfalls <K>] [--t-start auto|sw]\n");
            return 0;
        } else {
            fprintf(stderr, "stackbench-trace-join: unknown argument: %s\n", argv[i]);
            return 2;
        }
    }

    if (!trace_dir || !stack_name || !out_path) {
        fprintf(stderr, "Usage: stackbench-trace-join --trace-dir <dir> --stack <name> --out <path> [--waterfalls <K>] [--t-start auto|sw]\n");
        return 2;
    }
    /* auto: a request starts at its NIC stamp T0 when that converted, else at T1; sw: at T1 always
     * (T0 still converts and is reported, it only stays out of the request). */
    if (strcmp(t_start, "auto") != 0 && strcmp(t_start, "sw") != 0) {
        fprintf(stderr, "stackbench-trace-join: --t-start must be auto or sw: %s\n", t_start);
        return 2;
    }

    struct stat sb;
    if (stat(trace_dir, &sb) != 0 || !S_ISDIR(sb.st_mode)) {
        fprintf(stderr, "stackbench-trace-join: trace directory not found: %s\n", trace_dir);
        return 1;
    }

    return run_join(trace_dir, stack_name, out_path, waterfalls_k, strcmp(t_start, "sw") == 0);
}
