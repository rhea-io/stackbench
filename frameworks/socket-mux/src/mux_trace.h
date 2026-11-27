#ifndef MUX_TRACE_H
#define MUX_TRACE_H

#include <stdint.h>
#include <stddef.h>
#include <sys/socket.h>
#include <sys/types.h>

#ifdef __cplusplus
extern "C" {
#endif

struct mux_trace_worker;

#ifdef MUX_LATENCY_TRACE

/* ============================================================
 * Exact Binary Wire Format Contract
 * All integers are little-endian.
 * All IPv4 addresses and TCP ports are stored in host byte order
 * (ntohl/ntohs), server-centric (cli=remote client, srv=local server).
 * ============================================================ */

#define SB_CTRL_MAGIC   0x53425443U /* "SBTC" */
#define SB_CTRL_VERSION 1U

struct sb_trace_ctrl {
    uint32_t magic;
    uint32_t version;
    uint32_t active;        /* 0=paused, 1=open (atomic load/store) */
    uint32_t window_id;
    uint64_t open_mono_ns;
    uint64_t close_mono_ns;
    uint8_t  pad[32];
};

#define SB_RING_MAGIC   0x53425247U /* "SBRG" */
#define SB_RING_VERSION 1U

enum sb_ring_kind {
    SB_RING_DPDK_RX = 1,
    SB_RING_DPDK_TX = 2,
    SB_RING_MUX     = 3,
    SB_RING_EBPF    = 4,
};

struct sb_ring_header {
    uint32_t magic;
    uint32_t version;
    uint32_t kind;
    uint32_t pid;
    uint32_t tid;
    uint32_t port_or_worker;
    uint32_t queue_id;        /* 0 for mux */
    uint32_t hw_rx_ts;        /* 0 for mux */
    uint64_t capacity;
    uint64_t write_idx;       /* release store */
    uint64_t dropped;
    uint64_t tsc_hz_hint;
    char     driver_name[32]; /* backend name e.g. "ntcp", "linux", "caladan" */
    uint8_t  reserved[32];    /* pads header to 128 bytes (fields occupy 0..95) */
};

enum sb_rec_type {
    SB_REC_NONE       = 0,
    SB_REC_CLOCK_SYNC = 1,
    SB_REC_CONN_ISN   = 2,
    SB_REC_DPDK_RX    = 3,
    SB_REC_DPDK_TX    = 4,
    SB_REC_IDLE_EDGE  = 5,
    SB_REC_MUX_REQ    = 6,
    SB_REC_EBPF_RX    = 7,
    SB_REC_EBPF_TX    = 8,
    SB_REC_EBPF_SCHED = 9,
    SB_REC_TX_SUBMIT  = 10,
};

struct sb_rec_clock_sync {
    uint8_t  type;            /* SB_REC_CLOCK_SYNC */
    uint8_t  flags;           /* 0 for mux */
    uint16_t cpu;
    uint32_t tid;
    uint64_t rdtsc_lo;
    uint64_t mono_ns;         /* VDSO clock_gettime(CLOCK_MONOTONIC) */
    uint64_t rdtsc_mid;       /* brackets mono_ns with rdtsc_lo */
    uint64_t nic_clk_ticks;   /* 0 */
    uint64_t rdtsc_hi;        /* = rdtsc_mid */
    uint64_t aux;             /* 0 */
    uint8_t  pad[8];
};

#define SB_IDLE_LAYER_DPDK_RX   0U
#define SB_IDLE_LAYER_MUX_EPOLL 1U
#define SB_IDLE_STATE_EXIT      0U
#define SB_IDLE_STATE_ENTER     1U
#define SB_IDLE_STATE_SPAN      2U

struct sb_rec_idle_edge {
    uint8_t  type;            /* SB_REC_IDLE_EDGE */
    uint8_t  layer;           /* 1=mux_epoll */
    uint8_t  state;           /* 1=enter_idle, 0=exit_idle, 2=span [enter_ts, ts] */
    uint8_t  pad0;
    uint16_t cpu;
    uint16_t pad1;
    uint64_t ts;              /* rdtsc (exit_ts when state == SB_IDLE_STATE_SPAN) */
    uint32_t tid;
    uint32_t port_or_worker;  /* worker_id */
    uint32_t queue_id;        /* 0 */
    uint32_t pad2;
    uint64_t enter_ts;        /* rdtsc enter_ts when state == SB_IDLE_STATE_SPAN, else 0 */
    uint8_t  pad[24];
};

/* Sentinel for missing/overflow delta in sb_rec_mux_req */
#define SB_DELTA_NONE    0xFFFFFFFFU
#define SB_MUX_FLAG_T3   0x01U

struct sb_rec_mux_req {
    uint8_t  type;            /* SB_REC_MUX_REQ */
    uint8_t  flags;           /* bit0 = has_t3 */
    uint16_t cpu;
    uint32_t tid;
    uint64_t t5_send_exit;    /* rdtsc anchor */
    uint32_t dt3_epoll_ret;   /* t5_send_exit - t3_epoll_ret (or SB_DELTA_NONE) */
    uint32_t dt4_recv_enter;  /* t5_send_exit - t4_recv_enter */
    uint32_t dt4_recv_exit;   /* t5_send_exit - t4_recv_exit */
    uint32_t dt5_send_enter;  /* t5_send_exit - t5_send_enter */
    uint32_t cli_ip;
    uint32_t srv_ip;
    uint16_t cli_port;
    uint16_t srv_port;
    uint32_t rx_bytes_end;    /* cumulative accepted-conn RX bytes (mod 2^32) */
    uint32_t tx_bytes_end;    /* cumulative accepted-conn TX bytes (mod 2^32) */
    uint32_t rx_len;          /* not written: 0 (ring slots start zeroed, never reused) */
    uint32_t tx_len;          /* not written: 0 */
    uint32_t worker_id;
};

struct sb_rec_tx_submit {
    uint8_t  type;            /* SB_REC_TX_SUBMIT (10) */
    uint8_t  flags;           /* 0 */
    uint16_t cpu;
    uint32_t tid;
    uint64_t enter_ts;        /* rdtsc before io_uring_submit() */
    uint64_t exit_ts;         /* rdtsc after io_uring_submit() */
    uint32_t worker_id;
    uint32_t submitted;       /* io_uring_submit() return value (> 0) */
    uint8_t  pad[32];
};

union sb_trace_rec {
    uint8_t                  raw[64];
    uint8_t                  type;
    struct sb_rec_clock_sync clock_sync;
    struct sb_rec_idle_edge  idle_edge;
    struct sb_rec_mux_req    mux_req;
    struct sb_rec_tx_submit  tx_submit;
};

#ifndef __cplusplus
_Static_assert(sizeof(struct sb_trace_ctrl) == 64, "sb_trace_ctrl must be 64 bytes");
_Static_assert(sizeof(struct sb_ring_header) == 128, "sb_ring_header must be 128 bytes");
_Static_assert(sizeof(struct sb_rec_clock_sync) == 64, "sb_rec_clock_sync must be 64 bytes");
_Static_assert(sizeof(struct sb_rec_idle_edge) == 64, "sb_rec_idle_edge must be 64 bytes");
_Static_assert(offsetof(struct sb_rec_idle_edge, enter_ts) == 32, "sb_rec_idle_edge.enter_ts must be at offset 32");
_Static_assert(sizeof(struct sb_rec_mux_req) == 64, "sb_rec_mux_req must be 64 bytes");
_Static_assert(sizeof(struct sb_rec_tx_submit) == 64, "sb_rec_tx_submit must be 64 bytes");
_Static_assert(sizeof(union sb_trace_rec) == 64, "sb_trace_rec must be 64 bytes");
#else
static_assert(sizeof(struct sb_trace_ctrl) == 64, "sb_trace_ctrl must be 64 bytes");
static_assert(sizeof(struct sb_ring_header) == 128, "sb_ring_header must be 128 bytes");
static_assert(sizeof(struct sb_rec_clock_sync) == 64, "sb_rec_clock_sync must be 64 bytes");
static_assert(sizeof(struct sb_rec_idle_edge) == 64, "sb_rec_idle_edge must be 64 bytes");
static_assert(offsetof(struct sb_rec_idle_edge, enter_ts) == 32, "sb_rec_idle_edge.enter_ts must be at offset 32");
static_assert(sizeof(struct sb_rec_mux_req) == 64, "sb_rec_mux_req must be 64 bytes");
static_assert(sizeof(struct sb_rec_tx_submit) == 64, "sb_rec_tx_submit must be 64 bytes");
static_assert(sizeof(union sb_trace_rec) == 64, "sb_trace_rec must be 64 bytes");
#endif

static inline uint64_t mux_trace_rdtsc(void)
{
#if defined(__x86_64__) || defined(__i386__)
    uint32_t lo, hi;
    __asm__ __volatile__("rdtsc" : "=a"(lo), "=d"(hi));
    return ((uint64_t)hi << 32) | lo;
#else
    return 0;
#endif
}

int mux_trace_enabled(void);
struct mux_trace_worker *mux_trace_worker_init(uint32_t worker_id, const char *backend_name);
void mux_trace_worker_fini(struct mux_trace_worker *w);

void mux_trace_on_bind(struct mux_trace_worker *w, int fd,
                       const struct sockaddr *addr, socklen_t addrlen);
void mux_trace_on_bind_ip4(struct mux_trace_worker *w, int fd,
                           uint32_t srv_ip, uint16_t srv_port);

void mux_trace_on_accept(struct mux_trace_worker *w, int listen_fd, int client_fd,
                         const struct sockaddr *peer_addr, socklen_t peer_len,
                         const struct sockaddr *local_addr, socklen_t local_len);
void mux_trace_on_accept_ip4(struct mux_trace_worker *w, int listen_fd, int client_fd,
                             uint32_t cli_ip, uint16_t cli_port,
                             uint32_t srv_ip, uint16_t srv_port);

void mux_trace_on_close(struct mux_trace_worker *w, int fd);

void mux_trace_on_recv(struct mux_trace_worker *w, int fd, ssize_t n, uint64_t t_enter);
void mux_trace_on_send(struct mux_trace_worker *w, int fd, ssize_t n, uint64_t t_enter);
void mux_trace_on_tx_submit(struct mux_trace_worker *w, uint64_t enter_ts, uint32_t submitted);

void mux_trace_idle_enter(struct mux_trace_worker *w);
void mux_trace_idle_exit(struct mux_trace_worker *w);
void mux_trace_on_epoll_ret(struct mux_trace_worker *w, int rc);
void mux_trace_on_epoll_poll_ret(struct mux_trace_worker *w, int rc);

#else /* !MUX_LATENCY_TRACE */

static inline uint64_t mux_trace_rdtsc(void) { return 0; }
static inline int mux_trace_enabled(void) { return 0; }
static inline struct mux_trace_worker *mux_trace_worker_init(uint32_t worker_id, const char *backend_name)
{
    (void)worker_id; (void)backend_name;
#ifdef __cplusplus
    return nullptr;
#else
    return NULL;
#endif
}
static inline void mux_trace_worker_fini(struct mux_trace_worker *w) { (void)w; }

static inline void mux_trace_on_bind(struct mux_trace_worker *w, int fd,
                                     const struct sockaddr *addr, socklen_t addrlen)
{
    (void)w; (void)fd; (void)addr; (void)addrlen;
}
static inline void mux_trace_on_bind_ip4(struct mux_trace_worker *w, int fd,
                                         uint32_t srv_ip, uint16_t srv_port)
{
    (void)w; (void)fd; (void)srv_ip; (void)srv_port;
}
static inline void mux_trace_on_accept(struct mux_trace_worker *w, int listen_fd, int client_fd,
                                       const struct sockaddr *peer_addr, socklen_t peer_len,
                                       const struct sockaddr *local_addr, socklen_t local_len)
{
    (void)w; (void)listen_fd; (void)client_fd;
    (void)peer_addr; (void)peer_len; (void)local_addr; (void)local_len;
}
static inline void mux_trace_on_accept_ip4(struct mux_trace_worker *w, int listen_fd, int client_fd,
                                           uint32_t cli_ip, uint16_t cli_port,
                                           uint32_t srv_ip, uint16_t srv_port)
{
    (void)w; (void)listen_fd; (void)client_fd;
    (void)cli_ip; (void)cli_port; (void)srv_ip; (void)srv_port;
}
static inline void mux_trace_on_close(struct mux_trace_worker *w, int fd)
{
    (void)w; (void)fd;
}
static inline void mux_trace_on_recv(struct mux_trace_worker *w, int fd, ssize_t n, uint64_t t_enter)
{
    (void)w; (void)fd; (void)n; (void)t_enter;
}
static inline void mux_trace_on_send(struct mux_trace_worker *w, int fd, ssize_t n, uint64_t t_enter)
{
    (void)w; (void)fd; (void)n; (void)t_enter;
}
static inline void mux_trace_on_tx_submit(struct mux_trace_worker *w, uint64_t enter_ts, uint32_t submitted)
{
    (void)w; (void)enter_ts; (void)submitted;
}
static inline void mux_trace_idle_enter(struct mux_trace_worker *w) { (void)w; }
static inline void mux_trace_idle_exit(struct mux_trace_worker *w) { (void)w; }
static inline void mux_trace_on_epoll_ret(struct mux_trace_worker *w, int rc) { (void)w; (void)rc; }
static inline void mux_trace_on_epoll_poll_ret(struct mux_trace_worker *w, int rc) { (void)w; (void)rc; }

#endif /* MUX_LATENCY_TRACE */

#ifdef __cplusplus
}
#endif

#endif /* MUX_TRACE_H */
