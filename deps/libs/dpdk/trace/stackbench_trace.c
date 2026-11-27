/* SPDX-License-Identifier: BSD-3-Clause
 * Stackbench opt-in per-request latency breakdown tracer (DPDK ethdev hook).
 */

#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <pthread.h>
#include <sched.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

#include "stackbench_trace.h"

#ifndef STACKBENCH_TRACE_MOCK_DPDK
#include <rte_cycles.h>
#include <rte_ethdev.h>
#include <rte_mbuf.h>
#include <rte_mbuf_dyn.h>
#include <rte_tcp.h>
#endif

#define sb_likely(x)   __builtin_expect(!!(x), 1)
#define sb_unlikely(x) __builtin_expect(!!(x), 0)

#define SB_DEFAULT_RING_MB 16UL
#define SB_MIN_RING_MB     1UL
#define SB_MAX_RING_MB     4096UL

struct sb_parsed_tcp {
	uint32_t src_ip;      /* host byte order */
	uint32_t dst_ip;      /* host byte order */
	uint16_t src_port;    /* host byte order */
	uint16_t dst_port;    /* host byte order */
	uint32_t tcp_seq;     /* host byte order */
	uint32_t payload_len;
	uint8_t  tcp_flags;
};

struct sb_ring {
	struct sb_ring_header *hdr;
	union sb_trace_rec    *slots;
	uint64_t               capacity;
	uint64_t               local_write_idx;
	uint64_t               local_dropped;
	size_t                 map_size;
};

struct sb_queue_ctx {
	struct sb_ring ring;
	uint16_t       port_id;
	uint16_t       queue_id;
	uint8_t        hw_rx_ts;
	uint8_t        was_active;
	uint8_t        is_idle;
	uint8_t        tid_set;
	int            ts_off;
	uint64_t       ts_flag_mask;
	uint64_t       idle_enter_tsc;
	uint64_t       last_sync_tsc;
	uint64_t       sync_interval_tsc;
};

struct sb_port_state {
	char                               driver_name[32];
	uint16_t                           rx_cap;
	uint16_t                           tx_cap;
	struct sb_queue_ctx              **rx_q;
	struct sb_queue_ctx              **tx_q;
	const struct rte_eth_rxtx_callback **rx_cb;
	const struct rte_eth_rxtx_callback **tx_cb;
};

static pthread_mutex_t       g_trace_lock = PTHREAD_MUTEX_INITIALIZER;
static struct sb_trace_ctrl *g_ctrl;
static struct sb_port_state  g_ports[RTE_MAX_ETHPORTS];

static __thread uint32_t sb_tls_tid;

static inline uint32_t
sb_gettid_cached(void)
{
	if (sb_unlikely(sb_tls_tid == 0U))
		sb_tls_tid = (uint32_t)syscall(SYS_gettid);
	return sb_tls_tid;
}

static inline uint16_t
sb_getcpu(void)
{
	int c = sched_getcpu();

	return (c >= 0) ? (uint16_t)c : 0U;
}

static inline uint64_t
sb_rdtscp(uint16_t *cpu_out)
{
#if !defined(STACKBENCH_TRACE_MOCK_DPDK) && (defined(__x86_64__) || defined(__i386__))
	uint32_t lo, hi, aux;

	__asm__ __volatile__("rdtscp" : "=a"(lo), "=d"(hi), "=c"(aux));
	*cpu_out = (uint16_t)(aux & 0xFFFU);
	return ((uint64_t)hi << 32) | (uint64_t)lo;
#else
	*cpu_out = sb_getcpu();
	return rte_rdtsc();
#endif
}

/*
 * Per-thread CPU cache. While the calling thread's affinity mask is exactly
 * the CPU rdtscp reports, a record takes that CPU and a plain rdtsc; any
 * other thread (unpinned, or a mask of several CPUs) keeps rdtscp. Each
 * thread re-checks its mask with sched_getaffinity() on its first call after
 * check_tsc, one clock-sync interval (~50 ms) after the last check, so a
 * thread re-pinned elsewhere is picked up within one interval.
 */
struct sb_cpu_cache {
	uint64_t check_tsc;
	uint16_t cpu;
	uint8_t  pinned;
};

static __thread struct sb_cpu_cache sb_tls_cpu;
static uint64_t g_cpu_check_interval_tsc = 1ULL;

static __attribute__((noinline)) uint64_t
sb_read_tsc_and_cpu_slow(uint16_t *cpu_out)
{
	struct sb_cpu_cache *c = &sb_tls_cpu;
	uint64_t t = sb_rdtscp(cpu_out);

	if (t >= c->check_tsc) {
		cpu_set_t set;

		c->pinned = (sched_getaffinity(0, sizeof(set), &set) == 0 &&
			     CPU_COUNT(&set) == 1 && CPU_ISSET(*cpu_out, &set))
			    ? 1U : 0U;
		c->cpu = *cpu_out;
		c->check_tsc = t + __atomic_load_n(&g_cpu_check_interval_tsc,
						   __ATOMIC_RELAXED);
	}
	return t;
}

static inline uint64_t
sb_read_tsc_and_cpu(uint16_t *cpu_out)
{
	const struct sb_cpu_cache *c = &sb_tls_cpu;

	if (sb_likely(c->pinned)) {
		uint64_t t = rte_rdtsc();

		if (sb_likely(t < c->check_tsc)) {
			*cpu_out = c->cpu;
			return t;
		}
	}
	return sb_read_tsc_and_cpu_slow(cpu_out);
}

static void
sb_prefault_ring_pages(void *map, size_t len)
{
	long page_sz = sysconf(_SC_PAGESIZE);
	size_t step = (page_sz > 0) ? (size_t)page_sz : 4096U;
	volatile uint8_t *p = (volatile uint8_t *)map;
	size_t off;

	for (off = 0; off < len; off += step)
		p[off] = 0U;
}

static inline uint16_t
sb_read_be16(const uint8_t *p)
{
	return (uint16_t)(((uint16_t)p[0] << 8) | (uint16_t)p[1]);
}

static inline uint32_t
sb_read_be32(const uint8_t *p)
{
	return ((uint32_t)p[0] << 24) |
	       ((uint32_t)p[1] << 16) |
	       ((uint32_t)p[2] << 8)  |
	       (uint32_t)p[3];
}

static const char *
sb_trace_dir_if_enabled(void)
{
	const char *dir = getenv("STACKBENCH_TRACE_DIR");
	const char *en = getenv("STACKBENCH_DPDK_TRACE");

	if (dir == NULL || dir[0] == '\0')
		return NULL;
	if (en == NULL || strcmp(en, "1") != 0)
		return NULL;
	return dir;
}

static uint64_t
sb_ring_bytes_from_env(void)
{
	const char *val = getenv("STACKBENCH_DPDK_RING_MB");
	unsigned long mb = SB_DEFAULT_RING_MB;

	if (val == NULL || val[0] == '\0')
		val = getenv("STACKBENCH_TRACE_RING_MB");

	if (val != NULL && val[0] != '\0') {
		char *end = NULL;
		unsigned long parsed;

		errno = 0;
		parsed = strtoul(val, &end, 10);
		if (errno == 0 && end != val && *end == '\0') {
			if (parsed < SB_MIN_RING_MB)
				mb = SB_MIN_RING_MB;
			else if (parsed > SB_MAX_RING_MB)
				mb = SB_MAX_RING_MB;
			else
				mb = parsed;
		}
	}
	return (uint64_t)mb * 1024ULL * 1024ULL;
}

static void
sb_copy_driver_name(char dst[32], const char *src)
{
	size_t n;

	memset(dst, 0, 32);
	if (src == NULL)
		return;
	n = strnlen(src, 31);
	memcpy(dst, src, n);
	dst[n] = '\0';
}

static struct sb_trace_ctrl *
sb_ctrl_open(const char *trace_dir)
{
	char path[PATH_MAX];
	struct stat st;
	struct sb_trace_ctrl *ctrl;
	void *map;
	int fd;
	int n;

	n = snprintf(path, sizeof(path), "%s/ctrl", trace_dir);
	if (n <= 0 || (size_t)n >= sizeof(path)) {
		fprintf(stderr, "stackbench_dpdk_trace: ctrl path too long for dir=%s\n",
			trace_dir);
		return NULL;
	}

	fd = open(path, O_RDWR | O_CREAT, 0644);
	if (fd < 0) {
		fprintf(stderr, "stackbench_dpdk_trace: open(%s) failed: %s\n",
			path, strerror(errno));
		return NULL;
	}

	if (fstat(fd, &st) != 0) {
		fprintf(stderr, "stackbench_dpdk_trace: fstat(%s) failed: %s\n",
			path, strerror(errno));
		close(fd);
		return NULL;
	}
	if (st.st_size < (off_t)sizeof(struct sb_trace_ctrl)) {
		if (ftruncate(fd, (off_t)sizeof(struct sb_trace_ctrl)) != 0) {
			fprintf(stderr, "stackbench_dpdk_trace: ftruncate(%s) failed: %s\n",
				path, strerror(errno));
			close(fd);
			return NULL;
		}
		(void)posix_fallocate(fd, 0, (off_t)sizeof(struct sb_trace_ctrl));
	}

	map = mmap(NULL, sizeof(struct sb_trace_ctrl),
		   PROT_READ | PROT_WRITE, MAP_SHARED | MAP_POPULATE, fd, 0);
	if (map == MAP_FAILED) {
		map = mmap(NULL, sizeof(struct sb_trace_ctrl),
			   PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
	}
	close(fd);
	if (map == MAP_FAILED) {
		fprintf(stderr, "stackbench_dpdk_trace: mmap(%s) failed: %s\n",
			path, strerror(errno));
		return NULL;
	}

	ctrl = (struct sb_trace_ctrl *)map;
	if (__atomic_load_n(&ctrl->magic, __ATOMIC_ACQUIRE) == 0U) {
		uint32_t expected = 0U;

		__atomic_store_n(&ctrl->version, SB_CTRL_VERSION,
				 __ATOMIC_RELAXED);
		__atomic_compare_exchange_n(&ctrl->magic, &expected,
					    SB_CTRL_MAGIC, 0,
					    __ATOMIC_RELEASE,
					    __ATOMIC_RELAXED);
	}
	return ctrl;
}

static int
sb_ring_open(struct sb_ring *r, const char *path, uint32_t kind,
	     uint32_t pid, uint32_t tid, uint32_t port_or_worker,
	     uint32_t queue_id, uint32_t hw_rx_ts, uint64_t tsc_hz_hint,
	     const char *driver_name, uint64_t ring_bytes)
{
	struct sb_ring_header *hdr;
	void *map;
	uint64_t capacity;
	int fd;

	memset(r, 0, sizeof(*r));
	if (ring_bytes < sizeof(struct sb_ring_header) + sizeof(union sb_trace_rec)) {
		fprintf(stderr, "stackbench_dpdk_trace: invalid ring_bytes=%llu for %s\n",
			(unsigned long long)ring_bytes, path);
		return -1;
	}

	capacity = (ring_bytes - sizeof(struct sb_ring_header)) /
		   sizeof(union sb_trace_rec);

	fd = open(path, O_RDWR | O_CREAT | O_TRUNC, 0644);
	if (fd < 0) {
		fprintf(stderr, "stackbench_dpdk_trace: open(%s) failed: %s\n",
			path, strerror(errno));
		return -1;
	}

	if (ftruncate(fd, (off_t)ring_bytes) != 0) {
		fprintf(stderr, "stackbench_dpdk_trace: ftruncate(%s) failed: %s\n",
			path, strerror(errno));
		close(fd);
		return -1;
	}
	(void)posix_fallocate(fd, 0, (off_t)ring_bytes);

	map = mmap(NULL, (size_t)ring_bytes, PROT_READ | PROT_WRITE,
		   MAP_SHARED | MAP_POPULATE, fd, 0);
	if (map == MAP_FAILED) {
		map = mmap(NULL, (size_t)ring_bytes, PROT_READ | PROT_WRITE,
			   MAP_SHARED, fd, 0);
	}
	close(fd);
	if (map == MAP_FAILED) {
		fprintf(stderr, "stackbench_dpdk_trace: mmap(%s) failed: %s\n",
			path, strerror(errno));
		return -1;
	}

	sb_prefault_ring_pages(map, (size_t)ring_bytes);

	hdr = (struct sb_ring_header *)map;
	memset(hdr, 0, sizeof(*hdr));
	hdr->version = SB_RING_VERSION;
	hdr->kind = kind;
	hdr->pid = pid;
	hdr->tid = tid;
	hdr->port_or_worker = port_or_worker;
	hdr->queue_id = queue_id;
	hdr->hw_rx_ts = hw_rx_ts;
	hdr->capacity = capacity;
	hdr->write_idx = 0ULL;
	hdr->dropped = 0ULL;
	hdr->tsc_hz_hint = tsc_hz_hint;
	sb_copy_driver_name(hdr->driver_name, driver_name);
	__atomic_store_n(&hdr->magic, SB_RING_MAGIC, __ATOMIC_RELEASE);

	r->hdr = hdr;
	r->slots = (union sb_trace_rec *)((uint8_t *)map + sizeof(struct sb_ring_header));
	r->capacity = capacity;
	r->local_write_idx = 0ULL;
	r->local_dropped = 0ULL;
	r->map_size = (size_t)ring_bytes;
	return 0;
}

static void
sb_ring_close(struct sb_ring *r)
{
	if (r->hdr != NULL && r->map_size > 0)
		munmap(r->hdr, r->map_size);
	memset(r, 0, sizeof(*r));
}

static inline union sb_trace_rec *
sb_ring_reserve(struct sb_ring *r)
{
	uint64_t idx = r->local_write_idx;

	if (sb_unlikely(idx >= r->capacity)) {
		r->local_dropped++;
		__atomic_store_n(&r->hdr->dropped, r->local_dropped,
				 __ATOMIC_RELAXED);
		return NULL;
	}
	return &r->slots[idx];
}

static inline void
sb_ring_commit(struct sb_ring *r)
{
	r->local_write_idx++;
	__atomic_store_n(&r->hdr->write_idx, r->local_write_idx,
			 __ATOMIC_RELEASE);
}

static inline void
sb_ring_write(struct sb_ring *r, const union sb_trace_rec *rec)
{
	union sb_trace_rec *slot = sb_ring_reserve(r);

	if (sb_unlikely(slot == NULL))
		return;
	*slot = *rec;
	sb_ring_commit(r);
}

/*
 * Parse Ethernet (+ up to 2 optional 802.1Q/802.1ad VLAN tags) + IPv4 + TCP.
 * All IP/port/seq fields are returned in host byte order.
 * Returns 1 if valid IPv4 TCP packet, 0 otherwise.
 */
static __attribute__((noinline)) int
sb_parse_eth_ipv4_tcp_slow(const uint8_t *data, uint32_t data_len, uint32_t pkt_len,
			   struct sb_parsed_tcp *out)
{
	uint32_t off;
	uint16_t eth_type;
	uint8_t ver_ihl;
	uint32_t ip_hdr_len;
	uint32_t ip_total_len;
	uint16_t frag;
	uint32_t tcp_hdr_len;
	int v;

	if (sb_unlikely(data == NULL || data_len < 14U))
		return 0;

	eth_type = sb_read_be16(data + 12U);
	off = 14U;

	for (v = 0; v < 2 && (eth_type == 0x8100U || eth_type == 0x88A8U); v++) {
		if (sb_unlikely(off + 4U > data_len))
			return 0;
		eth_type = sb_read_be16(data + off + 2U);
		off += 4U;
	}

	if (eth_type != 0x0800U)
		return 0;

	if (sb_unlikely(off + 20U > data_len))
		return 0;

	ver_ihl = data[off];
	if (sb_unlikely((ver_ihl >> 4) != 4U))
		return 0;

	ip_hdr_len = (uint32_t)(ver_ihl & 0x0FU) * 4U;
	if (sb_unlikely(ip_hdr_len < 20U || off + ip_hdr_len > data_len))
		return 0;

	/* Ignore non-first IPv4 fragments (no TCP header). */
	frag = sb_read_be16(data + off + 6U);
	if (sb_unlikely((frag & 0x1FFFU) != 0U))
		return 0;

	/* Protocol must be TCP (6). */
	if (data[off + 9U] != 6U)
		return 0;

	ip_total_len = sb_read_be16(data + off + 2U);
	out->src_ip = sb_read_be32(data + off + 12U);
	out->dst_ip = sb_read_be32(data + off + 16U);

	off += ip_hdr_len;
	if (sb_unlikely(off + 20U > data_len))
		return 0;

	tcp_hdr_len = (uint32_t)(data[off + 12U] >> 4) * 4U;
	if (sb_unlikely(tcp_hdr_len < 20U || off + tcp_hdr_len > data_len))
		return 0;

	out->src_port = sb_read_be16(data + off + 0U);
	out->dst_port = sb_read_be16(data + off + 2U);
	out->tcp_seq = sb_read_be32(data + off + 4U);
	out->tcp_flags = data[off + 13U];

	if (ip_total_len >= ip_hdr_len + tcp_hdr_len) {
		out->payload_len = ip_total_len - ip_hdr_len - tcp_hdr_len;
	} else if (ip_total_len == 0U && pkt_len >= off + tcp_hdr_len) {
		/* TSO TX mbufs may leave IPv4 total_length == 0. */
		out->payload_len = pkt_len - (off + tcp_hdr_len);
	} else {
		return 0;
	}

	return 1;
}

static inline uint16_t
sb_load_be16(const uint8_t *p)
{
	uint16_t v;

	memcpy(&v, p, sizeof(v));
	return __builtin_bswap16(v);
}

static inline uint32_t
sb_load_be32(const uint8_t *p)
{
	uint32_t v;

	memcpy(&v, p, sizeof(v));
	return __builtin_bswap32(v);
}

/*
 * sb_parse_eth_ipv4_tcp_slow() with a fast path for the common frame: no VLAN
 * tag, IPv4 with IHL 5, not a non-first fragment, TCP, the TCP header within
 * data_len and an IPv4 total length that covers both headers. Such a frame
 * gets exactly the slow parser's result; any other (tags, IP options, TSO's
 * total length 0, truncation, rejects) goes to the slow parser.
 */
static inline int
sb_parse_eth_ipv4_tcp(const uint8_t *data, uint32_t data_len, uint32_t pkt_len,
		      struct sb_parsed_tcp *out)
{
	if (sb_likely(data != NULL && data_len >= 54U &&
		      sb_load_be16(data + 12U) == 0x0800U && data[14] == 0x45U &&
		      data[23] == 6U &&
		      (sb_load_be16(data + 20U) & 0x1FFFU) == 0U)) {
		uint32_t tcp_hdr_len = (uint32_t)(data[46] >> 4) * 4U;
		uint32_t ip_total_len = sb_load_be16(data + 16U);

		if (sb_likely(tcp_hdr_len >= 20U && 34U + tcp_hdr_len <= data_len &&
			      ip_total_len >= 20U + tcp_hdr_len)) {
			out->src_ip = sb_load_be32(data + 26U);
			out->dst_ip = sb_load_be32(data + 30U);
			out->src_port = sb_load_be16(data + 34U);
			out->dst_port = sb_load_be16(data + 36U);
			out->tcp_seq = sb_load_be32(data + 38U);
			out->tcp_flags = data[47];
			out->payload_len = ip_total_len - 20U - tcp_hdr_len;
			return 1;
		}
	}
	return sb_parse_eth_ipv4_tcp_slow(data, data_len, pkt_len, out);
}

static void
sb_emit_clock_sync(struct sb_queue_ctx *q, uint32_t tid, uint16_t cpu)
{
	union sb_trace_rec rec;
	struct timespec ts;
	uint64_t r0, r1, r2;
	uint64_t nic_clk = 0ULL;
	uint8_t flags = 0U;

	memset(&rec, 0, sizeof(rec));
	r0 = rte_rdtsc();
	clock_gettime(CLOCK_MONOTONIC, &ts);
	r1 = rte_rdtsc();
	if (q->hw_rx_ts) {
		if (rte_eth_read_clock(q->port_id, &nic_clk) == 0)
			flags |= SB_CLOCK_SYNC_F_NIC_CLK;
	}
	r2 = rte_rdtsc();

	rec.clock_sync.type = SB_REC_CLOCK_SYNC;
	rec.clock_sync.flags = flags;
	rec.clock_sync.cpu = cpu;
	rec.clock_sync.tid = tid;
	rec.clock_sync.rdtsc_lo = r0;
	rec.clock_sync.mono_ns = (uint64_t)ts.tv_sec * 1000000000ULL +
				 (uint64_t)ts.tv_nsec;
	rec.clock_sync.rdtsc_mid = r1;
	rec.clock_sync.nic_clk_ticks = nic_clk;
	rec.clock_sync.rdtsc_hi = r2;
	rec.clock_sync.aux = 0ULL;

	sb_ring_write(&q->ring, &rec);
	q->last_sync_tsc = r2;
}

static inline void
sb_emit_conn_isn(struct sb_queue_ctx *q, uint8_t dir, uint16_t cpu,
		 uint32_t tid, uint64_t ts, uint32_t cli_ip, uint32_t srv_ip,
		 uint16_t cli_port, uint16_t srv_port, uint32_t tcp_seq)
{
	union sb_trace_rec rec;

	memset(&rec, 0, sizeof(rec));
	rec.conn_isn.type = SB_REC_CONN_ISN;
	rec.conn_isn.dir = dir;
	rec.conn_isn.cpu = cpu;
	rec.conn_isn.tid = tid;
	rec.conn_isn.ts = ts;
	rec.conn_isn.cli_ip = cli_ip;
	rec.conn_isn.srv_ip = srv_ip;
	rec.conn_isn.cli_port = cli_port;
	rec.conn_isn.srv_port = srv_port;
	rec.conn_isn.first_data_seq = tcp_seq + 1U;
	rec.conn_isn.byte_offset = 0ULL;

	sb_ring_write(&q->ring, &rec);
}

static inline void
sb_emit_idle_span(struct sb_queue_ctx *q, uint16_t cpu, uint32_t tid,
		  uint64_t enter_ts, uint64_t exit_ts)
{
	union sb_trace_rec rec;

	memset(&rec, 0, sizeof(rec));
	rec.idle_edge.type = SB_REC_IDLE_EDGE;
	rec.idle_edge.layer = SB_IDLE_LAYER_DPDK_RX;
	rec.idle_edge.state = SB_IDLE_STATE_SPAN;
	rec.idle_edge.cpu = cpu;
	rec.idle_edge.ts = exit_ts;
	rec.idle_edge.tid = tid;
	rec.idle_edge.port_or_worker = q->port_id;
	rec.idle_edge.queue_id = q->queue_id;
	rec.idle_edge.enter_ts = enter_ts;

	sb_ring_write(&q->ring, &rec);
}

static uint16_t
sb_dpdk_rx_cb(uint16_t port_id, uint16_t queue_id, struct rte_mbuf *pkts[],
	      uint16_t nb_pkts, uint16_t max_pkts, void *user_param)
{
	struct sb_queue_ctx *q = (struct sb_queue_ctx *)user_param;
	uint8_t is_active;
	uint64_t t1 = 0ULL;
	uint32_t tid = 0U;
	uint16_t cpu = 0U;
	uint16_t i;

	(void)max_pkts;
	if (sb_unlikely(q == NULL || q->ring.hdr == NULL))
		return nb_pkts;

	is_active = (g_ctrl != NULL &&
		     __atomic_load_n(&g_ctrl->active, __ATOMIC_RELAXED) != 0U)
		    ? 1U : 0U;

	/* Fast path: paused steady-state (!is_active && !q->was_active).
	 * Avoid rdtsc/rdtscp/getcpu up front; still scan for SYN lazily. */
	if (sb_likely(!is_active && !q->was_active)) {
		uint8_t have_ts = 0U;

		if (nb_pkts == 0U)
			return 0U;

		for (i = 0U; i < nb_pkts; i++) {
			struct rte_mbuf *m = pkts[i];
			struct sb_parsed_tcp pkt;

			if (sb_unlikely(m == NULL))
				continue;

			if (!sb_parse_eth_ipv4_tcp(rte_pktmbuf_mtod(m, const uint8_t *),
						   rte_pktmbuf_data_len(m),
						   rte_pktmbuf_pkt_len(m),
						   &pkt))
				continue;

			/* Unconditionally capture client SYN (even when !active). */
			if (sb_unlikely((pkt.tcp_flags & (RTE_TCP_SYN_FLAG | RTE_TCP_ACK_FLAG)) ==
					RTE_TCP_SYN_FLAG)) {
				if (!have_ts) {
					t1 = sb_read_tsc_and_cpu(&cpu);
					tid = sb_gettid_cached();
					if (sb_unlikely(!q->tid_set)) {
						__atomic_store_n(&q->ring.hdr->tid, tid,
								 __ATOMIC_RELAXED);
						q->tid_set = 1U;
					}
					have_ts = 1U;
				}
				sb_emit_conn_isn(q, 0U, cpu, tid, t1,
						 pkt.src_ip, pkt.dst_ip,
						 pkt.src_port, pkt.dst_port,
						 pkt.tcp_seq);
			}
		}
		return nb_pkts;
	}

	/* Steady-state active empty poll: use plain rte_rdtsc() to avoid
	 * rdtscp serialization when nothing arrived and no idle transition
	 * needs to be recorded. */
	if (is_active && q->was_active && nb_pkts == 0U && (!q->hw_rx_ts || q->is_idle)) {
		t1 = rte_rdtsc();
		if (sb_unlikely(t1 > q->last_sync_tsc &&
				(t1 - q->last_sync_tsc) >= q->sync_interval_tsc)) {
			tid = sb_gettid_cached();
			if (sb_unlikely(!q->tid_set)) {
				__atomic_store_n(&q->ring.hdr->tid, tid, __ATOMIC_RELAXED);
				q->tid_set = 1U;
			}
			(void)sb_read_tsc_and_cpu(&cpu);
			sb_emit_clock_sync(q, tid, cpu);
		}
		return 0U;
	}

	t1 = sb_read_tsc_and_cpu(&cpu);
	tid = sb_gettid_cached();
	if (sb_unlikely(!q->tid_set)) {
		__atomic_store_n(&q->ring.hdr->tid, tid, __ATOMIC_RELAXED);
		q->tid_set = 1U;
	}

	/* Window open/close or periodic ~50 ms clock sync while active. */
	if (sb_unlikely(is_active != q->was_active)) {
		if (!is_active) {
			if (q->hw_rx_ts && q->is_idle)
				sb_emit_idle_span(q, cpu, tid, q->idle_enter_tsc, t1);
			q->is_idle = 0U;
		}
		sb_emit_clock_sync(q, tid, cpu);
		q->was_active = is_active;
	} else if (is_active &&
		   sb_unlikely(t1 > q->last_sync_tsc &&
			       (t1 - q->last_sync_tsc) >= q->sync_interval_tsc)) {
		sb_emit_clock_sync(q, tid, cpu);
	}

	if (is_active) {
		if (!q->hw_rx_ts) {
			if (nb_pkts == 0U)
				return 0U;
		} else {
			if (nb_pkts == 0U) {
				if (!q->is_idle) {
					q->idle_enter_tsc = t1;
					q->is_idle = 1U;
				}
				return 0U;
			}
			if (q->is_idle) {
				q->is_idle = 0U;
				sb_emit_idle_span(q, cpu, tid, q->idle_enter_tsc, t1);
			}
		}
	} else if (nb_pkts == 0U) {
		return 0U;
	}

	for (i = 0U; i < nb_pkts; i++) {
		struct rte_mbuf *m = pkts[i];
		struct sb_parsed_tcp pkt;

		if (sb_unlikely(m == NULL))
			continue;

		if (!sb_parse_eth_ipv4_tcp(rte_pktmbuf_mtod(m, const uint8_t *),
					   rte_pktmbuf_data_len(m),
					   rte_pktmbuf_pkt_len(m),
					   &pkt))
			continue;

		/* Unconditionally capture client SYN (even when !active). */
		if (sb_unlikely((pkt.tcp_flags & (RTE_TCP_SYN_FLAG | RTE_TCP_ACK_FLAG)) ==
				RTE_TCP_SYN_FLAG)) {
			sb_emit_conn_isn(q, 0U, cpu, tid, t1,
					 pkt.src_ip, pkt.dst_ip,
					 pkt.src_port, pkt.dst_port,
					 pkt.tcp_seq);
		}

		if (is_active && pkt.payload_len > 0U) {
			union sb_trace_rec *rec = sb_ring_reserve(&q->ring);

			if (sb_likely(rec != NULL)) {
				uint8_t flags = 0U;
				uint64_t t0_raw = 0ULL;

				if (q->hw_rx_ts && (m->ol_flags & q->ts_flag_mask) != 0ULL) {
					t0_raw = *RTE_MBUF_DYNFIELD(m, q->ts_off, uint64_t *);
					flags |= SB_DPDK_PKT_F_T0_HW;
				}

				rec->dpdk_pkt.type = SB_REC_DPDK_RX;
				rec->dpdk_pkt.flags = flags;
				rec->dpdk_pkt.cpu = cpu;
				rec->dpdk_pkt.tid = tid;
				rec->dpdk_pkt.rdtsc = t1;
				rec->dpdk_pkt.t0_nic_raw = t0_raw;
				rec->dpdk_pkt.cli_ip = pkt.src_ip;
				rec->dpdk_pkt.srv_ip = pkt.dst_ip;
				rec->dpdk_pkt.cli_port = pkt.src_port;
				rec->dpdk_pkt.srv_port = pkt.dst_port;
				rec->dpdk_pkt.tcp_seq = pkt.tcp_seq;
				rec->dpdk_pkt.payload_len = pkt.payload_len;
				rec->dpdk_pkt.port_id = port_id;
				rec->dpdk_pkt.queue_id = queue_id;
				rec->dpdk_pkt.batch_len = nb_pkts;
				memset(rec->dpdk_pkt.pad, 0, sizeof(rec->dpdk_pkt.pad));

				sb_ring_commit(&q->ring);
			}
		}
	}

	return nb_pkts;
}

static uint16_t
sb_dpdk_tx_cb(uint16_t port_id, uint16_t queue_id, struct rte_mbuf *pkts[],
	      uint16_t nb_pkts, void *user_param)
{
	struct sb_queue_ctx *q = (struct sb_queue_ctx *)user_param;
	uint8_t is_active;
	uint64_t t6 = 0ULL;
	uint32_t tid = 0U;
	uint16_t cpu = 0U;
	uint16_t i;

	if (sb_unlikely(q == NULL || q->ring.hdr == NULL))
		return nb_pkts;

	is_active = (g_ctrl != NULL &&
		     __atomic_load_n(&g_ctrl->active, __ATOMIC_RELAXED) != 0U)
		    ? 1U : 0U;

	/* Fast path: paused steady-state (!is_active && !q->was_active).
	 * Avoid rdtsc/rdtscp/getcpu up front; still scan for SYN-ACK lazily. */
	if (sb_likely(!is_active && !q->was_active)) {
		uint8_t have_ts = 0U;

		if (nb_pkts == 0U)
			return 0U;

		for (i = 0U; i < nb_pkts; i++) {
			struct rte_mbuf *m = pkts[i];
			struct sb_parsed_tcp pkt;

			if (sb_unlikely(m == NULL))
				continue;

			if (!sb_parse_eth_ipv4_tcp(rte_pktmbuf_mtod(m, const uint8_t *),
						   rte_pktmbuf_data_len(m),
						   rte_pktmbuf_pkt_len(m),
						   &pkt))
				continue;

			/* Unconditionally capture server SYN-ACK (even when !active). */
			if (sb_unlikely((pkt.tcp_flags & (RTE_TCP_SYN_FLAG | RTE_TCP_ACK_FLAG)) ==
					(RTE_TCP_SYN_FLAG | RTE_TCP_ACK_FLAG))) {
				if (!have_ts) {
					t6 = sb_read_tsc_and_cpu(&cpu);
					tid = sb_gettid_cached();
					if (sb_unlikely(!q->tid_set)) {
						__atomic_store_n(&q->ring.hdr->tid, tid,
								 __ATOMIC_RELAXED);
						q->tid_set = 1U;
					}
					have_ts = 1U;
				}
				sb_emit_conn_isn(q, 1U, cpu, tid, t6,
						 pkt.dst_ip, pkt.src_ip,
						 pkt.dst_port, pkt.src_port,
						 pkt.tcp_seq);
			}
		}
		return nb_pkts;
	}

	if (is_active && q->was_active && nb_pkts == 0U) {
		t6 = rte_rdtsc();
		if (sb_unlikely(t6 > q->last_sync_tsc &&
				(t6 - q->last_sync_tsc) >= q->sync_interval_tsc)) {
			tid = sb_gettid_cached();
			if (sb_unlikely(!q->tid_set)) {
				__atomic_store_n(&q->ring.hdr->tid, tid, __ATOMIC_RELAXED);
				q->tid_set = 1U;
			}
			(void)sb_read_tsc_and_cpu(&cpu);
			sb_emit_clock_sync(q, tid, cpu);
		}
		return 0U;
	}

	t6 = sb_read_tsc_and_cpu(&cpu);
	tid = sb_gettid_cached();
	if (sb_unlikely(!q->tid_set)) {
		__atomic_store_n(&q->ring.hdr->tid, tid, __ATOMIC_RELAXED);
		q->tid_set = 1U;
	}

	if (sb_unlikely(is_active != q->was_active)) {
		sb_emit_clock_sync(q, tid, cpu);
		q->was_active = is_active;
	} else if (is_active &&
		   sb_unlikely(t6 > q->last_sync_tsc &&
			       (t6 - q->last_sync_tsc) >= q->sync_interval_tsc)) {
		sb_emit_clock_sync(q, tid, cpu);
	}

	if (nb_pkts == 0U)
		return 0U;

	for (i = 0U; i < nb_pkts; i++) {
		struct rte_mbuf *m = pkts[i];
		struct sb_parsed_tcp pkt;

		if (sb_unlikely(m == NULL))
			continue;

		if (!sb_parse_eth_ipv4_tcp(rte_pktmbuf_mtod(m, const uint8_t *),
					   rte_pktmbuf_data_len(m),
					   rte_pktmbuf_pkt_len(m),
					   &pkt))
			continue;

		/* Unconditionally capture server SYN-ACK (even when !active). */
		if (sb_unlikely((pkt.tcp_flags & (RTE_TCP_SYN_FLAG | RTE_TCP_ACK_FLAG)) ==
				(RTE_TCP_SYN_FLAG | RTE_TCP_ACK_FLAG))) {
			sb_emit_conn_isn(q, 1U, cpu, tid, t6,
					 pkt.dst_ip, pkt.src_ip,
					 pkt.dst_port, pkt.src_port,
					 pkt.tcp_seq);
		}

		if (is_active && pkt.payload_len > 0U) {
			union sb_trace_rec *rec = sb_ring_reserve(&q->ring);

			if (sb_likely(rec != NULL)) {
				rec->dpdk_pkt.type = SB_REC_DPDK_TX;
				rec->dpdk_pkt.flags = 0U;
				rec->dpdk_pkt.cpu = cpu;
				rec->dpdk_pkt.tid = tid;
				rec->dpdk_pkt.rdtsc = t6;
				rec->dpdk_pkt.t0_nic_raw = 0ULL;
				rec->dpdk_pkt.cli_ip = pkt.dst_ip;
				rec->dpdk_pkt.srv_ip = pkt.src_ip;
				rec->dpdk_pkt.cli_port = pkt.dst_port;
				rec->dpdk_pkt.srv_port = pkt.src_port;
				rec->dpdk_pkt.tcp_seq = pkt.tcp_seq;
				rec->dpdk_pkt.payload_len = pkt.payload_len;
				rec->dpdk_pkt.port_id = port_id;
				rec->dpdk_pkt.queue_id = queue_id;
				rec->dpdk_pkt.batch_len = nb_pkts;
				memset(rec->dpdk_pkt.pad, 0, sizeof(rec->dpdk_pkt.pad));

				sb_ring_commit(&q->ring);
			}
		}
	}

	return nb_pkts;
}

static int
sb_ensure_queue_arrays(struct sb_queue_ctx ***q_arr,
		       const struct rte_eth_rxtx_callback ***cb_arr,
		       uint16_t *cap, uint16_t needed)
{
	struct sb_queue_ctx **new_q;
	const struct rte_eth_rxtx_callback **new_cb;

	if (needed <= *cap)
		return 0;

	new_q = (struct sb_queue_ctx **)realloc(*q_arr,
			(size_t)needed * sizeof(*new_q));
	if (new_q == NULL)
		return -1;
	memset(new_q + *cap, 0, (size_t)(needed - *cap) * sizeof(*new_q));
	*q_arr = new_q;

	new_cb = (const struct rte_eth_rxtx_callback **)realloc(*cb_arr,
			(size_t)needed * sizeof(*new_cb));
	if (new_cb == NULL)
		return -1;
	memset(new_cb + *cap, 0, (size_t)(needed - *cap) * sizeof(*new_cb));
	*cb_arr = new_cb;

	*cap = needed;
	return 0;
}

int
stackbench_trace_prepare_conf(uint16_t port_id,
			      const struct rte_eth_conf *orig_conf,
			      struct rte_eth_conf *out_conf,
			      int *added_rx_ts)
{
	struct rte_eth_dev_info info;

	if (added_rx_ts != NULL)
		*added_rx_ts = 0;

	if (sb_trace_dir_if_enabled() == NULL)
		return 0;

	if (orig_conf == NULL || out_conf == NULL)
		return 0;

	if (port_id >= RTE_MAX_ETHPORTS || !rte_eth_dev_is_valid_port(port_id))
		return 0;

	if (rte_eth_dev_info_get(port_id, &info) != 0)
		return 0;

	pthread_mutex_lock(&g_trace_lock);
	sb_copy_driver_name(g_ports[port_id].driver_name, info.driver_name);
	pthread_mutex_unlock(&g_trace_lock);

	*out_conf = *orig_conf;

	if ((info.rx_offload_capa & RTE_ETH_RX_OFFLOAD_TIMESTAMP) != 0ULL) {
		(void)rte_mbuf_dyn_rx_timestamp_register(NULL, NULL);
		if ((out_conf->rxmode.offloads & RTE_ETH_RX_OFFLOAD_TIMESTAMP) == 0ULL) {
			out_conf->rxmode.offloads |= RTE_ETH_RX_OFFLOAD_TIMESTAMP;
			if (added_rx_ts != NULL)
				*added_rx_ts = 1;
		}
		return 1;
	}

	return 0;
}

void
stackbench_trace_on_start(uint16_t port_id)
{
	const char *trace_dir;
	struct rte_eth_dev_info info;
	struct rte_eth_conf cur_conf;
	struct sb_port_state *port;
	uint64_t clk_probe = 0ULL;
	uint64_t tsc_hz;
	uint64_t sync_interval_tsc;
	uint64_t ring_bytes;
	uint64_t ts_flag_mask;
	uint32_t hw_rx_ts;
	uint32_t pid;
	uint32_t tid;
	uint16_t cpu;
	uint16_t q;
	int conf_has_ts;
	int clk_rc;
	int ts_off;
	int ts_flag_bit;

	trace_dir = sb_trace_dir_if_enabled();
	if (trace_dir == NULL)
		return;

	if (port_id >= RTE_MAX_ETHPORTS || !rte_eth_dev_is_valid_port(port_id)) {
		fprintf(stderr, "stackbench_dpdk_trace: port %u invalid on start\n",
			(unsigned int)port_id);
		return;
	}

	pthread_mutex_lock(&g_trace_lock);

	if (g_ctrl == NULL) {
		g_ctrl = sb_ctrl_open(trace_dir);
		if (g_ctrl == NULL) {
			pthread_mutex_unlock(&g_trace_lock);
			return;
		}
	}

	if (rte_eth_dev_info_get(port_id, &info) != 0) {
		fprintf(stderr, "stackbench_dpdk_trace: rte_eth_dev_info_get(port=%u) failed\n",
			(unsigned int)port_id);
		pthread_mutex_unlock(&g_trace_lock);
		return;
	}

	port = &g_ports[port_id];
	if (info.driver_name != NULL && info.driver_name[0] != '\0')
		sb_copy_driver_name(port->driver_name, info.driver_name);

	memset(&cur_conf, 0, sizeof(cur_conf));
	conf_has_ts = (rte_eth_dev_conf_get(port_id, &cur_conf) == 0 &&
		       (cur_conf.rxmode.offloads & RTE_ETH_RX_OFFLOAD_TIMESTAMP) != 0ULL);

	clk_rc = rte_eth_read_clock(port_id, &clk_probe);
	ts_off = rte_mbuf_dynfield_lookup(RTE_MBUF_DYNFIELD_TIMESTAMP_NAME, NULL);
	ts_flag_bit = rte_mbuf_dynflag_lookup(RTE_MBUF_DYNFLAG_RX_TIMESTAMP_NAME, NULL);

	hw_rx_ts = (conf_has_ts && clk_rc == 0 &&
		    ts_off >= 0 && ts_flag_bit >= 0 && ts_flag_bit < 64)
		   ? 1U : 0U;
	ts_flag_mask = hw_rx_ts ? (1ULL << (unsigned int)ts_flag_bit) : 0ULL;

	tsc_hz = rte_get_tsc_hz();
	sync_interval_tsc = (tsc_hz >= 20ULL) ? (tsc_hz / 20ULL) : 1ULL;
	__atomic_store_n(&g_cpu_check_interval_tsc, sync_interval_tsc, __ATOMIC_RELAXED);
	ring_bytes = sb_ring_bytes_from_env();
	pid = (uint32_t)getpid();
	tid = sb_gettid_cached();
	cpu = sb_getcpu();

	if (info.nb_rx_queues > 0U) {
		if (sb_ensure_queue_arrays(&port->rx_q, &port->rx_cb,
					   &port->rx_cap, info.nb_rx_queues) != 0) {
			fprintf(stderr,
				"stackbench_dpdk_trace: port %u rx queue array alloc failed (queues=%u)\n",
				(unsigned int)port_id, (unsigned int)info.nb_rx_queues);
		} else {
			for (q = 0U; q < info.nb_rx_queues; q++) {
				struct sb_queue_ctx *ctx;
				const struct rte_eth_rxtx_callback *cb;
				char path[PATH_MAX];
				int n;

				if (port->rx_cb[q] != NULL) {
					ctx = port->rx_q[q];
					ctx->hw_rx_ts = (uint8_t)hw_rx_ts;
					ctx->ts_off = ts_off;
					ctx->ts_flag_mask = ts_flag_mask;
					if (ctx->ring.hdr != NULL)
						ctx->ring.hdr->hw_rx_ts = hw_rx_ts;
					sb_emit_clock_sync(ctx, tid, cpu);
					continue;
				}

				n = snprintf(path, sizeof(path),
					     "%s/dpdk_%u_rx_p%u_q%u.ring",
					     trace_dir, pid, (unsigned int)port_id,
					     (unsigned int)q);
				if (n <= 0 || (size_t)n >= sizeof(path)) {
					fprintf(stderr,
						"stackbench_dpdk_trace: rx ring path too long for dir=%s\n",
						trace_dir);
					continue;
				}

				ctx = (struct sb_queue_ctx *)calloc(1, sizeof(*ctx));
				if (ctx == NULL) {
					fprintf(stderr,
						"stackbench_dpdk_trace: port %u rx q%u calloc failed\n",
						(unsigned int)port_id, (unsigned int)q);
					continue;
				}

				if (sb_ring_open(&ctx->ring, path, SB_RING_DPDK_RX,
						 pid, tid, port_id, q, hw_rx_ts,
						 tsc_hz, port->driver_name,
						 ring_bytes) != 0) {
					free(ctx);
					continue;
				}

				ctx->port_id = port_id;
				ctx->queue_id = q;
				ctx->hw_rx_ts = (uint8_t)hw_rx_ts;
				ctx->ts_off = ts_off;
				ctx->ts_flag_mask = ts_flag_mask;
				ctx->sync_interval_tsc = sync_interval_tsc;

				sb_emit_clock_sync(ctx, tid, cpu);

				cb = rte_eth_add_rx_callback(port_id, q, sb_dpdk_rx_cb, ctx);
				if (cb == NULL) {
					fprintf(stderr,
						"stackbench_dpdk_trace: rte_eth_add_rx_callback(port=%u, q=%u) failed\n",
						(unsigned int)port_id, (unsigned int)q);
					sb_ring_close(&ctx->ring);
					free(ctx);
					continue;
				}

				port->rx_q[q] = ctx;
				port->rx_cb[q] = cb;
				fprintf(stderr,
					"stackbench_dpdk_trace: port %u rx q%u (%s) mapped %s (cap=%llu, hw_rx_ts=%u)\n",
					(unsigned int)port_id, (unsigned int)q,
					port->driver_name[0] ? port->driver_name : "unknown",
					path, (unsigned long long)ctx->ring.capacity,
					(unsigned int)hw_rx_ts);
			}
		}
	}

	if (info.nb_tx_queues > 0U) {
		if (sb_ensure_queue_arrays(&port->tx_q, &port->tx_cb,
					   &port->tx_cap, info.nb_tx_queues) != 0) {
			fprintf(stderr,
				"stackbench_dpdk_trace: port %u tx queue array alloc failed (queues=%u)\n",
				(unsigned int)port_id, (unsigned int)info.nb_tx_queues);
		} else {
			for (q = 0U; q < info.nb_tx_queues; q++) {
				struct sb_queue_ctx *ctx;
				const struct rte_eth_rxtx_callback *cb;
				char path[PATH_MAX];
				int n;

				if (port->tx_cb[q] != NULL) {
					sb_emit_clock_sync(port->tx_q[q], tid, cpu);
					continue;
				}

				n = snprintf(path, sizeof(path),
					     "%s/dpdk_%u_tx_p%u_q%u.ring",
					     trace_dir, pid, (unsigned int)port_id,
					     (unsigned int)q);
				if (n <= 0 || (size_t)n >= sizeof(path)) {
					fprintf(stderr,
						"stackbench_dpdk_trace: tx ring path too long for dir=%s\n",
						trace_dir);
					continue;
				}

				ctx = (struct sb_queue_ctx *)calloc(1, sizeof(*ctx));
				if (ctx == NULL) {
					fprintf(stderr,
						"stackbench_dpdk_trace: port %u tx q%u calloc failed\n",
						(unsigned int)port_id, (unsigned int)q);
					continue;
				}

				if (sb_ring_open(&ctx->ring, path, SB_RING_DPDK_TX,
						 pid, tid, port_id, q, 0U,
						 tsc_hz, port->driver_name,
						 ring_bytes) != 0) {
					free(ctx);
					continue;
				}

				ctx->port_id = port_id;
				ctx->queue_id = q;
				ctx->hw_rx_ts = 0U;
				ctx->sync_interval_tsc = sync_interval_tsc;

				sb_emit_clock_sync(ctx, tid, cpu);

				cb = rte_eth_add_tx_callback(port_id, q, sb_dpdk_tx_cb, ctx);
				if (cb == NULL) {
					fprintf(stderr,
						"stackbench_dpdk_trace: rte_eth_add_tx_callback(port=%u, q=%u) failed\n",
						(unsigned int)port_id, (unsigned int)q);
					sb_ring_close(&ctx->ring);
					free(ctx);
					continue;
				}

				port->tx_q[q] = ctx;
				port->tx_cb[q] = cb;
				fprintf(stderr,
					"stackbench_dpdk_trace: port %u tx q%u (%s) mapped %s (cap=%llu)\n",
					(unsigned int)port_id, (unsigned int)q,
					port->driver_name[0] ? port->driver_name : "unknown",
					path, (unsigned long long)ctx->ring.capacity);
			}
		}
	}

	pthread_mutex_unlock(&g_trace_lock);
}
