/* SPDX-License-Identifier: BSD-3-Clause
 * Userspace unit tests for deps/libs/dpdk/trace/stackbench_trace.{h,c}.
 */

#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

/* ---------------- Mock minimal DPDK API for userspace testing ---------------- */

#define STACKBENCH_TRACE_MOCK_DPDK 1

#define RTE_MAX_ETHPORTS 8U
#define RTE_ETH_RX_OFFLOAD_TIMESTAMP (1ULL << 14)

#define RTE_TCP_FIN_FLAG 0x01U
#define RTE_TCP_SYN_FLAG 0x02U
#define RTE_TCP_PSH_FLAG 0x08U
#define RTE_TCP_ACK_FLAG 0x10U

#define RTE_MBUF_DYNFIELD_TIMESTAMP_NAME  "rte_dynfield_timestamp"
#define RTE_MBUF_DYNFLAG_RX_TIMESTAMP_NAME "rte_dynflag_rx_timestamp"
#define RTE_MBUF_DYNFIELD(m, offset, type) ((type)((uintptr_t)(m) + (size_t)(offset)))

struct rte_mbuf {
	uint8_t  *buf_addr;
	uint16_t  data_off;
	uint16_t  data_len;
	uint32_t  pkt_len;
	uint64_t  ol_flags;
	uint64_t  dyn_timestamp;
};

#define rte_pktmbuf_mtod(m, t) ((t)((m)->buf_addr + (m)->data_off))
#define rte_pktmbuf_data_len(m) ((m)->data_len)
#define rte_pktmbuf_pkt_len(m)  ((m)->pkt_len)

struct rte_eth_rxmode {
	uint64_t offloads;
};

struct rte_eth_conf {
	struct rte_eth_rxmode rxmode;
};

struct rte_eth_dev_info {
	const char *driver_name;
	uint64_t    rx_offload_capa;
	uint16_t    nb_rx_queues;
	uint16_t    nb_tx_queues;
};

typedef uint16_t (*rte_rx_callback_fn)(uint16_t port_id, uint16_t queue,
				       struct rte_mbuf *pkts[], uint16_t nb_pkts,
				       uint16_t max_pkts, void *user_param);
typedef uint16_t (*rte_tx_callback_fn)(uint16_t port_id, uint16_t queue,
				       struct rte_mbuf *pkts[], uint16_t nb_pkts,
				       void *user_param);

struct rte_eth_rxtx_callback {
	rte_rx_callback_fn rx_fn;
	rte_tx_callback_fn tx_fn;
	void              *param;
};

struct mock_port {
	int                        valid;
	const char                *driver_name;
	uint64_t                   rx_offload_capa;
	uint16_t                   nb_rx_queues;
	uint16_t                   nb_tx_queues;
	struct rte_eth_conf        cur_conf;
	int                        read_clock_rc;
	uint64_t                   nic_clk;
	int                        rx_cb_count[4];
	int                        tx_cb_count[4];
	struct rte_eth_rxtx_callback rx_cbs[4];
	struct rte_eth_rxtx_callback tx_cbs[4];
};

static struct mock_port g_mock_ports[RTE_MAX_ETHPORTS];
static uint64_t         g_mock_tsc = 1000000ULL;
static uint64_t         g_mock_tsc_hz = 2000000000ULL; /* 2 GHz -> 50ms = 100M ticks */
static int              g_mock_dyn_registered;

static uint64_t rte_rdtsc(void)
{
	g_mock_tsc += 10ULL;
	return g_mock_tsc;
}

static uint64_t rte_get_tsc_hz(void)
{
	return g_mock_tsc_hz;
}

static int rte_eth_dev_is_valid_port(uint16_t port_id)
{
	return port_id < RTE_MAX_ETHPORTS && g_mock_ports[port_id].valid;
}

static int rte_eth_dev_info_get(uint16_t port_id, struct rte_eth_dev_info *info)
{
	if (!rte_eth_dev_is_valid_port(port_id))
		return -ENODEV;
	memset(info, 0, sizeof(*info));
	info->driver_name = g_mock_ports[port_id].driver_name;
	info->rx_offload_capa = g_mock_ports[port_id].rx_offload_capa;
	info->nb_rx_queues = g_mock_ports[port_id].nb_rx_queues;
	info->nb_tx_queues = g_mock_ports[port_id].nb_tx_queues;
	return 0;
}

static int rte_eth_dev_conf_get(uint16_t port_id, struct rte_eth_conf *conf)
{
	if (!rte_eth_dev_is_valid_port(port_id))
		return -ENODEV;
	*conf = g_mock_ports[port_id].cur_conf;
	return 0;
}

static int rte_eth_read_clock(uint16_t port_id, uint64_t *clock)
{
	if (!rte_eth_dev_is_valid_port(port_id))
		return -ENODEV;
	if (g_mock_ports[port_id].read_clock_rc != 0)
		return g_mock_ports[port_id].read_clock_rc;
	g_mock_ports[port_id].nic_clk += 100ULL;
	*clock = g_mock_ports[port_id].nic_clk;
	return 0;
}

static int rte_mbuf_dyn_rx_timestamp_register(int *field_offset, uint64_t *rx_flag)
{
	g_mock_dyn_registered = 1;
	if (field_offset != NULL)
		*field_offset = (int)offsetof(struct rte_mbuf, dyn_timestamp);
	if (rx_flag != NULL)
		*rx_flag = (1ULL << 55);
	return 0;
}

static int rte_mbuf_dynfield_lookup(const char *name, void *params)
{
	(void)params;
	if (g_mock_dyn_registered && strcmp(name, RTE_MBUF_DYNFIELD_TIMESTAMP_NAME) == 0)
		return (int)offsetof(struct rte_mbuf, dyn_timestamp);
	return -ENOENT;
}

static int rte_mbuf_dynflag_lookup(const char *name, void *params)
{
	(void)params;
	if (g_mock_dyn_registered && strcmp(name, RTE_MBUF_DYNFLAG_RX_TIMESTAMP_NAME) == 0)
		return 55;
	return -ENOENT;
}

static const struct rte_eth_rxtx_callback *
rte_eth_add_rx_callback(uint16_t port_id, uint16_t queue_id,
			rte_rx_callback_fn fn, void *user_param)
{
	if (!rte_eth_dev_is_valid_port(port_id) || queue_id >= 4U)
		return NULL;
	g_mock_ports[port_id].rx_cb_count[queue_id]++;
	g_mock_ports[port_id].rx_cbs[queue_id].rx_fn = fn;
	g_mock_ports[port_id].rx_cbs[queue_id].param = user_param;
	return &g_mock_ports[port_id].rx_cbs[queue_id];
}

static const struct rte_eth_rxtx_callback *
rte_eth_add_tx_callback(uint16_t port_id, uint16_t queue_id,
			rte_tx_callback_fn fn, void *user_param)
{
	if (!rte_eth_dev_is_valid_port(port_id) || queue_id >= 4U)
		return NULL;
	g_mock_ports[port_id].tx_cb_count[queue_id]++;
	g_mock_ports[port_id].tx_cbs[queue_id].tx_fn = fn;
	g_mock_ports[port_id].tx_cbs[queue_id].param = user_param;
	return &g_mock_ports[port_id].tx_cbs[queue_id];
}

/* Include implementation under test directly with mocked DPDK. */
#include "stackbench_trace.c"

/* ---------------- Packet builder helpers ---------------- */

static void
put_be16(uint8_t *p, uint16_t v)
{
	p[0] = (uint8_t)(v >> 8);
	p[1] = (uint8_t)(v & 0xFFU);
}

static void
put_be32(uint8_t *p, uint32_t v)
{
	p[0] = (uint8_t)(v >> 24);
	p[1] = (uint8_t)((v >> 16) & 0xFFU);
	p[2] = (uint8_t)((v >> 8) & 0xFFU);
	p[3] = (uint8_t)(v & 0xFFU);
}

static size_t
build_tcp_pkt(uint8_t *buf, int num_vlans, uint16_t outer_tpid,
	      uint32_t src_ip, uint32_t dst_ip,
	      uint16_t src_port, uint16_t dst_port,
	      uint32_t seq, uint8_t tcp_flags,
	      uint16_t ip_opts_bytes, uint16_t tcp_opts_bytes,
	      uint16_t payload_len, int tso_zero_iplen)
{
	size_t off = 0;
	uint16_t ip_hdr_len = (uint16_t)(20U + ip_opts_bytes);
	uint16_t tcp_hdr_len = (uint16_t)(20U + tcp_opts_bytes);
	uint16_t ip_total = (uint16_t)(ip_hdr_len + tcp_hdr_len + payload_len);

	memset(buf, 0, 256);
	/* Ethernet dst/src MAC */
	buf[0] = 0x02; buf[6] = 0x04;
	if (num_vlans == 0) {
		put_be16(buf + 12, 0x0800U);
		off = 14;
	} else if (num_vlans == 1) {
		put_be16(buf + 12, outer_tpid);
		put_be16(buf + 14, 100U);
		put_be16(buf + 16, 0x0800U);
		off = 18;
	} else {
		put_be16(buf + 12, outer_tpid);
		put_be16(buf + 14, 200U);
		put_be16(buf + 16, 0x8100U);
		put_be16(buf + 18, 100U);
		put_be16(buf + 20, 0x0800U);
		off = 22;
	}

	/* IPv4 header */
	buf[off + 0] = (uint8_t)((4U << 4) | (ip_hdr_len / 4U));
	put_be16(buf + off + 2, tso_zero_iplen ? 0U : ip_total);
	buf[off + 9] = 6U; /* TCP */
	put_be32(buf + off + 12, src_ip);
	put_be32(buf + off + 16, dst_ip);
	off += ip_hdr_len;

	/* TCP header */
	put_be16(buf + off + 0, src_port);
	put_be16(buf + off + 2, dst_port);
	put_be32(buf + off + 4, seq);
	buf[off + 12] = (uint8_t)((tcp_hdr_len / 4U) << 4);
	buf[off + 13] = tcp_flags;
	off += tcp_hdr_len;

	if (payload_len > 0)
		memset(buf + off, 'A', payload_len);
	return off + payload_len;
}

static struct sb_ring_header *
map_ring_ro(const char *path, size_t *out_size)
{
	struct stat st;
	void *p;
	int fd = open(path, O_RDONLY);

	assert(fd >= 0);
	assert(fstat(fd, &st) == 0);
	p = mmap(NULL, (size_t)st.st_size, PROT_READ, MAP_SHARED, fd, 0);
	close(fd);
	assert(p != MAP_FAILED);
	*out_size = (size_t)st.st_size;
	return (struct sb_ring_header *)p;
}

/* ---------------- Test cases ---------------- */

static void
test_wire_layout(void)
{
	assert(sizeof(struct sb_trace_ctrl) == 64);
	assert(offsetof(struct sb_trace_ctrl, active) == 8);
	assert(offsetof(struct sb_trace_ctrl, open_mono_ns) == 16);
	assert(offsetof(struct sb_trace_ctrl, close_mono_ns) == 24);

	assert(sizeof(struct sb_ring_header) == 128);
	assert(offsetof(struct sb_ring_header, hw_rx_ts) == 28);
	assert(offsetof(struct sb_ring_header, capacity) == 32);
	assert(offsetof(struct sb_ring_header, write_idx) == 40);
	assert(offsetof(struct sb_ring_header, dropped) == 48);
	assert(offsetof(struct sb_ring_header, tsc_hz_hint) == 56);
	assert(offsetof(struct sb_ring_header, driver_name) == 64);

	assert(sizeof(struct sb_rec_clock_sync) == 64);
	assert(sizeof(struct sb_rec_conn_isn) == 64);
	assert(sizeof(struct sb_rec_dpdk_pkt) == 64);
	assert(sizeof(struct sb_rec_idle_edge) == 64);
	assert(offsetof(struct sb_rec_idle_edge, enter_ts) == 32);
	assert(sizeof(union sb_trace_rec) == 64);
}

static void
test_ring_bytes_from_env(void)
{
	const char *orig_dpdk = getenv("STACKBENCH_DPDK_RING_MB");
	const char *orig_trace = getenv("STACKBENCH_TRACE_RING_MB");
	char *saved_dpdk = orig_dpdk ? strdup(orig_dpdk) : NULL;
	char *saved_trace = orig_trace ? strdup(orig_trace) : NULL;
	const uint64_t MiB = 1024ULL * 1024ULL;

	unsetenv("STACKBENCH_DPDK_RING_MB");
	unsetenv("STACKBENCH_TRACE_RING_MB");
	assert(sb_ring_bytes_from_env() == 16ULL * MiB);

	setenv("STACKBENCH_DPDK_RING_MB", "1536", 1);
	assert(sb_ring_bytes_from_env() == 1536ULL * MiB);

	setenv("STACKBENCH_DPDK_RING_MB", "4096", 1);
	assert(sb_ring_bytes_from_env() == 4096ULL * MiB);

	setenv("STACKBENCH_DPDK_RING_MB", "8192", 1);
	assert(sb_ring_bytes_from_env() == 4096ULL * MiB);

	/* STACKBENCH_DPDK_RING_MB overrides STACKBENCH_TRACE_RING_MB. */
	setenv("STACKBENCH_DPDK_RING_MB", "1536", 1);
	setenv("STACKBENCH_TRACE_RING_MB", "512", 1);
	assert(sb_ring_bytes_from_env() == 1536ULL * MiB);

	/* Fallback to STACKBENCH_TRACE_RING_MB when unset. */
	unsetenv("STACKBENCH_DPDK_RING_MB");
	assert(sb_ring_bytes_from_env() == 512ULL * MiB);

	/* Fallback to STACKBENCH_TRACE_RING_MB when empty. */
	setenv("STACKBENCH_DPDK_RING_MB", "", 1);
	assert(sb_ring_bytes_from_env() == 512ULL * MiB);

	/* Restore original env vars. */
	if (saved_dpdk != NULL) {
		setenv("STACKBENCH_DPDK_RING_MB", saved_dpdk, 1);
		free(saved_dpdk);
	} else {
		unsetenv("STACKBENCH_DPDK_RING_MB");
	}
	if (saved_trace != NULL) {
		setenv("STACKBENCH_TRACE_RING_MB", saved_trace, 1);
		free(saved_trace);
	} else {
		unsetenv("STACKBENCH_TRACE_RING_MB");
	}
}

static void
test_parser(void)
{
	uint8_t buf[256];
	struct sb_parsed_tcp parsed;
	size_t len;

	/* Plain IPv4 TCP */
	len = build_tcp_pkt(buf, 0, 0, 0x0A000001U, 0x0A000002U,
			    40000U, 8080U, 0x11223344U,
			    RTE_TCP_PSH_FLAG | RTE_TCP_ACK_FLAG,
			    0, 0, 64, 0);
	assert(sb_parse_eth_ipv4_tcp(buf, (uint32_t)len, (uint32_t)len, &parsed) == 1);
	assert(parsed.src_ip == 0x0A000001U);
	assert(parsed.dst_ip == 0x0A000002U);
	assert(parsed.src_port == 40000U);
	assert(parsed.dst_port == 8080U);
	assert(parsed.tcp_seq == 0x11223344U);
	assert(parsed.payload_len == 64U);
	assert(parsed.tcp_flags == (RTE_TCP_PSH_FLAG | RTE_TCP_ACK_FLAG));

	/* Single 802.1Q VLAN with IP/TCP options */
	len = build_tcp_pkt(buf, 1, 0x8100U, 0xC0A8010AU, 0xC0A80114U,
			    12345U, 443U, 999U, RTE_TCP_SYN_FLAG,
			    4, 12, 0, 0);
	assert(sb_parse_eth_ipv4_tcp(buf, (uint32_t)len, (uint32_t)len, &parsed) == 1);
	assert(parsed.src_ip == 0xC0A8010AU);
	assert(parsed.dst_ip == 0xC0A80114U);
	assert(parsed.src_port == 12345U);
	assert(parsed.dst_port == 443U);
	assert(parsed.tcp_seq == 999U);
	assert(parsed.payload_len == 0U);
	assert(parsed.tcp_flags == RTE_TCP_SYN_FLAG);

	/* Double QinQ 0x88A8 + 0x8100 */
	len = build_tcp_pkt(buf, 2, 0x88A8U, 0x01020304U, 0x05060708U,
			    5555U, 6666U, 0xFFFFFFFFU, RTE_TCP_FIN_FLAG,
			    0, 0, 12, 0);
	assert(sb_parse_eth_ipv4_tcp(buf, (uint32_t)len, (uint32_t)len, &parsed) == 1);
	assert(parsed.src_ip == 0x01020304U);
	assert(parsed.dst_port == 6666U);
	assert(parsed.tcp_seq == 0xFFFFFFFFU);
	assert(parsed.payload_len == 12U);

	/* TSO packet with ip_total_len == 0 uses pkt_len */
	len = build_tcp_pkt(buf, 0, 0, 0x0A000001U, 0x0A000002U,
			    8080U, 40000U, 500U, RTE_TCP_ACK_FLAG,
			    0, 0, 100, 1);
	assert(sb_parse_eth_ipv4_tcp(buf, (uint32_t)len, (uint32_t)len + 400U, &parsed) == 1);
	assert(parsed.payload_len == 500U);

	/* Non-TCP (UDP proto=17) rejected */
	len = build_tcp_pkt(buf, 0, 0, 1, 2, 3, 4, 5, 0, 0, 0, 10, 0);
	buf[14 + 9] = 17U;
	assert(sb_parse_eth_ipv4_tcp(buf, (uint32_t)len, (uint32_t)len, &parsed) == 0);

	/* Non-first fragment rejected */
	len = build_tcp_pkt(buf, 0, 0, 1, 2, 3, 4, 5, 0, 0, 0, 10, 0);
	put_be16(buf + 14 + 6, 0x0008U);
	assert(sb_parse_eth_ipv4_tcp(buf, (uint32_t)len, (uint32_t)len, &parsed) == 0);

	/* Truncated TCP header rejected */
	len = build_tcp_pkt(buf, 0, 0, 1, 2, 3, 4, 5, 0, 0, 0, 0, 0);
	assert(sb_parse_eth_ipv4_tcp(buf, (uint32_t)(len - 1), (uint32_t)(len - 1), &parsed) == 0);
}

static void
test_stop_on_full_ring(const char *tmp_dir)
{
	char path[PATH_MAX];
	struct sb_ring ring;
	union sb_trace_rec rec;
	uint64_t i;

	snprintf(path, sizeof(path), "%s/stop_full.ring", tmp_dir);
	/* Header (128B) + 4 slots (256B) = 384B */
	assert(sb_ring_open(&ring, path, SB_RING_DPDK_RX, 123, 456, 0, 0,
			    1, 2000000000ULL, "net_mlx5",
			    sizeof(struct sb_ring_header) + 4 * sizeof(union sb_trace_rec)) == 0);
	assert(ring.capacity == 4ULL);
	assert(ring.hdr->magic == SB_RING_MAGIC);
	assert(ring.hdr->version == SB_RING_VERSION);
	assert(strcmp(ring.hdr->driver_name, "net_mlx5") == 0);

	for (i = 0; i < 9; i++) {
		memset(&rec, 0, sizeof(rec));
		rec.conn_isn.type = SB_REC_CONN_ISN;
		rec.conn_isn.first_data_seq = (uint32_t)(1000U + i);
		sb_ring_write(&ring, &rec);
	}

	assert(ring.hdr->write_idx == 4ULL);
	assert(ring.hdr->dropped == 5ULL);
	/* Earliest records (pre-window CONN_ISN) must never be overwritten. */
	assert(ring.slots[0].conn_isn.first_data_seq == 1000U);
	assert(ring.slots[3].conn_isn.first_data_seq == 1003U);

	sb_ring_close(&ring);
}

static void
test_dpdk_lifecycle_and_window(const char *tmp_dir)
{
	struct rte_eth_conf orig_conf, out_conf;
	int added_rx_ts = -1;
	uint8_t pkt0[256], pkt1[256], pkt2[256];
	struct rte_mbuf m0, m1, m2;
	struct rte_mbuf *burst[2];
	char ring_path[PATH_MAX];
	struct sb_ring_header *rx0_hdr, *tx0_hdr, *rx1_hdr;
	const union sb_trace_rec *recs;
	size_t map_sz;
	uint32_t pid = (uint32_t)getpid();

	/* Configure mock port 0 (mlx5 with HW timestamp) and port 1 (virtio without). */
	memset(g_mock_ports, 0, sizeof(g_mock_ports));
	g_mock_ports[0].valid = 1;
	g_mock_ports[0].driver_name = "net_mlx5";
	g_mock_ports[0].rx_offload_capa = RTE_ETH_RX_OFFLOAD_TIMESTAMP;
	g_mock_ports[0].nb_rx_queues = 1;
	g_mock_ports[0].nb_tx_queues = 1;
	g_mock_ports[0].read_clock_rc = 0;
	g_mock_ports[0].nic_clk = 500000ULL;

	g_mock_ports[1].valid = 1;
	g_mock_ports[1].driver_name = "net_virtio";
	g_mock_ports[1].rx_offload_capa = 0;
	g_mock_ports[1].nb_rx_queues = 1;
	g_mock_ports[1].nb_tx_queues = 1;
	g_mock_ports[1].read_clock_rc = -ENOTSUP;

	/* Disabled by default when env vars not set -> zero-op. */
	unsetenv("STACKBENCH_TRACE_DIR");
	unsetenv("STACKBENCH_DPDK_TRACE");
	memset(&orig_conf, 0, sizeof(orig_conf));
	assert(stackbench_trace_prepare_conf(0, &orig_conf, &out_conf, &added_rx_ts) == 0);
	assert(added_rx_ts == 0);
	stackbench_trace_on_start(0);
	assert(g_mock_ports[0].rx_cb_count[0] == 0);

	/* Enable tracing with 1 MiB ring. */
	setenv("STACKBENCH_TRACE_DIR", tmp_dir, 1);
	setenv("STACKBENCH_DPDK_TRACE", "1", 1);
	setenv("STACKBENCH_TRACE_RING_MB", "1", 1);

	/* Port 0 prepare_conf adds RX timestamp offload. */
	assert(stackbench_trace_prepare_conf(0, &orig_conf, &out_conf, &added_rx_ts) == 1);
	assert(added_rx_ts == 1);
	assert((out_conf.rxmode.offloads & RTE_ETH_RX_OFFLOAD_TIMESTAMP) != 0ULL);
	g_mock_ports[0].cur_conf = out_conf;

	/* Port 1 prepare_conf does not add unsupported offload. */
	assert(stackbench_trace_prepare_conf(1, &orig_conf, &out_conf, &added_rx_ts) == 0);
	assert(added_rx_ts == 0);
	g_mock_ports[1].cur_conf = orig_conf;

	/* Start both ports (and restart port 0 to test double-attach guard). */
	stackbench_trace_on_start(0);
	stackbench_trace_on_start(0);
	stackbench_trace_on_start(1);

	assert(g_mock_ports[0].rx_cb_count[0] == 1);
	assert(g_mock_ports[0].tx_cb_count[0] == 1);
	assert(g_mock_ports[1].rx_cb_count[0] == 1);
	assert(g_mock_ports[1].tx_cb_count[0] == 1);

	/* ctrl file must be initialized with magic/version and active == 0. */
	assert(g_ctrl != NULL);
	assert(g_ctrl->magic == SB_CTRL_MAGIC);
	assert(g_ctrl->version == SB_CTRL_VERSION);
	assert(g_ctrl->active == 0U);

	/* Open port 0 RX/TX rings and port 1 RX ring for inspection. */
	snprintf(ring_path, sizeof(ring_path), "%s/dpdk_%u_rx_p0_q0.ring", tmp_dir, pid);
	rx0_hdr = map_ring_ro(ring_path, &map_sz);
	assert(rx0_hdr->magic == SB_RING_MAGIC);
	assert(rx0_hdr->kind == SB_RING_DPDK_RX);
	assert(rx0_hdr->hw_rx_ts == 1U);
	assert(strcmp(rx0_hdr->driver_name, "net_mlx5") == 0);
	/* Two initial CLOCK_SYNC records (one per start). */
	assert(rx0_hdr->write_idx == 2ULL);
	recs = (const union sb_trace_rec *)((const uint8_t *)rx0_hdr + sizeof(*rx0_hdr));
	assert(recs[0].clock_sync.type == SB_REC_CLOCK_SYNC);
	assert((recs[0].clock_sync.flags & SB_CLOCK_SYNC_F_NIC_CLK) != 0U);
	assert(recs[0].clock_sync.nic_clk_ticks > 0ULL);

	snprintf(ring_path, sizeof(ring_path), "%s/dpdk_%u_rx_p1_q0.ring", tmp_dir, pid);
	rx1_hdr = map_ring_ro(ring_path, &map_sz);
	assert(rx1_hdr->hw_rx_ts == 0U);
	assert(strcmp(rx1_hdr->driver_name, "net_virtio") == 0);
	assert(rx1_hdr->write_idx == 1ULL);
	{
		const union sb_trace_rec *r1 =
			(const union sb_trace_rec *)((const uint8_t *)rx1_hdr + sizeof(*rx1_hdr));
		assert(r1[0].clock_sync.type == SB_REC_CLOCK_SYNC);
		assert(r1[0].clock_sync.flags == 0U);
		assert(r1[0].clock_sync.nic_clk_ticks == 0ULL);
	}

	snprintf(ring_path, sizeof(ring_path), "%s/dpdk_%u_tx_p0_q0.ring", tmp_dir, pid);
	tx0_hdr = map_ring_ro(ring_path, &map_sz);
	assert(tx0_hdr->kind == SB_RING_DPDK_TX);
	assert(tx0_hdr->hw_rx_ts == 0U);

	/* Pre-window (active == 0): empty poll -> no IDLE_EDGE. */
	assert(g_mock_ports[0].rx_cbs[0].rx_fn(0, 0, burst, 0, 32,
					       g_mock_ports[0].rx_cbs[0].param) == 0);
	assert(rx0_hdr->write_idx == 2ULL);

	/* Pre-window: client SYN on RX -> CONN_ISN(dir=0, first_data_seq=seq+1) emitted! */
	memset(&m0, 0, sizeof(m0));
	m0.buf_addr = pkt0;
	m0.data_len = (uint16_t)build_tcp_pkt(pkt0, 0, 0, 0x0A000001U, 0x0A000002U,
					      50000U, 80U, 0xFFFFFFFFU,
					      RTE_TCP_SYN_FLAG, 0, 0, 0, 0);
	m0.pkt_len = m0.data_len;
	/* Pre-window: data packet on RX -> NOT emitted while !active. */
	memset(&m1, 0, sizeof(m1));
	m1.buf_addr = pkt1;
	m1.data_len = (uint16_t)build_tcp_pkt(pkt1, 0, 0, 0x0A000001U, 0x0A000002U,
					      50000U, 80U, 100U,
					      RTE_TCP_PSH_FLAG | RTE_TCP_ACK_FLAG,
					      0, 0, 32, 0);
	m1.pkt_len = m1.data_len;
	burst[0] = &m0;
	burst[1] = &m1;
	assert(g_mock_ports[0].rx_cbs[0].rx_fn(0, 0, burst, 2, 32,
					       g_mock_ports[0].rx_cbs[0].param) == 2);
	assert(rx0_hdr->write_idx == 3ULL);
	assert(recs[2].conn_isn.type == SB_REC_CONN_ISN);
	assert(recs[2].conn_isn.dir == 0U);
	assert(recs[2].conn_isn.cli_ip == 0x0A000001U);
	assert(recs[2].conn_isn.srv_ip == 0x0A000002U);
	assert(recs[2].conn_isn.cli_port == 50000U);
	assert(recs[2].conn_isn.srv_port == 80U);
	assert(recs[2].conn_isn.first_data_seq == 0U); /* uint32 wrap: 0xFFFFFFFF + 1 == 0 */

	/* Pre-window: server SYN-ACK on TX -> CONN_ISN(dir=1, cli=dst, srv=src) emitted! */
	uint64_t tx_before = tx0_hdr->write_idx;
	memset(&m2, 0, sizeof(m2));
	m2.buf_addr = pkt2;
	m2.data_len = (uint16_t)build_tcp_pkt(pkt2, 1, 0x8100U, 0x0A000002U, 0x0A000001U,
					      80U, 50000U, 7000U,
					      RTE_TCP_SYN_FLAG | RTE_TCP_ACK_FLAG,
					      0, 0, 0, 0);
	m2.pkt_len = m2.data_len;
	burst[0] = &m2;
	assert(g_mock_ports[0].tx_cbs[0].tx_fn(0, 0, burst, 1,
					       g_mock_ports[0].tx_cbs[0].param) == 1);
	assert(tx0_hdr->write_idx == tx_before + 1ULL);
	{
		const union sb_trace_rec *trecs =
			(const union sb_trace_rec *)((const uint8_t *)tx0_hdr + sizeof(*tx0_hdr));
		assert(trecs[tx_before].conn_isn.type == SB_REC_CONN_ISN);
		assert(trecs[tx_before].conn_isn.dir == 1U);
		assert(trecs[tx_before].conn_isn.cli_ip == 0x0A000001U);
		assert(trecs[tx_before].conn_isn.srv_ip == 0x0A000002U);
		assert(trecs[tx_before].conn_isn.cli_port == 50000U);
		assert(trecs[tx_before].conn_isn.srv_port == 80U);
		assert(trecs[tx_before].conn_isn.first_data_seq == 7001U);
	}

	/* Open measurement window (active = 1). */
	__atomic_store_n(&g_ctrl->active, 1U, __ATOMIC_RELEASE);

	/* Empty poll on hw_rx_ts == 1: emits CLOCK_SYNC (window open) only;
	 * idle enter is buffered until burst or window close. */
	assert(g_mock_ports[0].rx_cbs[0].rx_fn(0, 0, burst, 0, 32,
					       g_mock_ports[0].rx_cbs[0].param) == 0);
	assert(rx0_hdr->write_idx == 4ULL);
	assert(recs[3].clock_sync.type == SB_REC_CLOCK_SYNC);

	/* Second empty poll while idle: fast path, no record written. */
	assert(g_mock_ports[0].rx_cbs[0].rx_fn(0, 0, burst, 0, 32,
					       g_mock_ports[0].rx_cbs[0].param) == 0);
	assert(rx0_hdr->write_idx == 4ULL);

	/* Non-empty RX burst: emits 1 IDLE_EDGE(SPAN) + 2 DPDK_RX records. */
	memset(&m0, 0, sizeof(m0));
	m0.buf_addr = pkt0;
	m0.data_len = (uint16_t)build_tcp_pkt(pkt0, 0, 0, 0x0A000001U, 0x0A000002U,
					      50000U, 80U, 1000U,
					      RTE_TCP_PSH_FLAG | RTE_TCP_ACK_FLAG,
					      0, 0, 40, 0);
	m0.pkt_len = m0.data_len;
	m0.ol_flags = (1ULL << 55);
	m0.dyn_timestamp = 987654321ULL;

	memset(&m1, 0, sizeof(m1));
	m1.buf_addr = pkt1;
	m1.data_len = (uint16_t)build_tcp_pkt(pkt1, 2, 0x88A8U, 0x0A000001U, 0x0A000002U,
					      50000U, 80U, 1040U,
					      RTE_TCP_FIN_FLAG | RTE_TCP_ACK_FLAG,
					      0, 0, 20, 0);
	m1.pkt_len = m1.data_len;
	m1.ol_flags = 0ULL; /* no HW timestamp flag on second packet */
	m1.dyn_timestamp = 111111ULL;

	burst[0] = &m0;
	burst[1] = &m1;
	assert(g_mock_ports[0].rx_cbs[0].rx_fn(0, 0, burst, 2, 32,
					       g_mock_ports[0].rx_cbs[0].param) == 2);
	assert(rx0_hdr->write_idx == 7ULL);
	assert(recs[4].idle_edge.type == SB_REC_IDLE_EDGE);
	assert(recs[4].idle_edge.layer == SB_IDLE_LAYER_DPDK_RX);
	assert(recs[4].idle_edge.state == SB_IDLE_STATE_SPAN);
	assert(recs[4].idle_edge.enter_ts > 0ULL);
	assert(recs[4].idle_edge.enter_ts < recs[4].idle_edge.ts);
	assert(recs[4].idle_edge.port_or_worker == 0U);
	assert(recs[4].idle_edge.queue_id == 0U);

	assert(recs[5].dpdk_pkt.type == SB_REC_DPDK_RX);
	assert(recs[5].dpdk_pkt.flags == (SB_DPDK_PKT_F_T0_HW | SB_DPDK_PKT_F_TCP_PSH));
	assert(recs[5].dpdk_pkt.t0_nic_raw == 987654321ULL);
	assert(recs[5].dpdk_pkt.tcp_seq == 1000U);
	assert(recs[5].dpdk_pkt.payload_len == 40U);
	assert(recs[5].dpdk_pkt.batch_len == 2U);
	assert(recs[5].dpdk_pkt.batch_idx == 0U);

	assert(recs[6].dpdk_pkt.type == SB_REC_DPDK_RX);
	assert(recs[6].dpdk_pkt.flags == SB_DPDK_PKT_F_TCP_FIN);
	assert(recs[6].dpdk_pkt.t0_nic_raw == 0ULL);
	assert(recs[6].dpdk_pkt.tcp_seq == 1040U);
	assert(recs[6].dpdk_pkt.payload_len == 20U);
	assert(recs[6].dpdk_pkt.batch_len == 2U);
	assert(recs[6].dpdk_pkt.batch_idx == 1U);
	assert(recs[5].dpdk_pkt.rdtsc == recs[6].dpdk_pkt.rdtsc);

	/* Advance TSC by >= 50ms -> periodic CLOCK_SYNC emitted on active empty poll;
	 * idle enter is buffered (no IDLE_EDGE written yet). */
	g_mock_tsc += g_mock_tsc_hz / 20ULL + 100ULL;
	assert(g_mock_ports[0].rx_cbs[0].rx_fn(0, 0, burst, 0, 32,
					       g_mock_ports[0].rx_cbs[0].param) == 0);
	assert(rx0_hdr->write_idx == 8ULL);
	assert(recs[7].clock_sync.type == SB_REC_CLOCK_SYNC);

	/* Second idle -> burst transition: emits a distinct SB_IDLE_STATE_SPAN
	 * (not coalesced across nb_pkts > 0U). */
	burst[0] = &m0;
	assert(g_mock_ports[0].rx_cbs[0].rx_fn(0, 0, burst, 1, 32,
					       g_mock_ports[0].rx_cbs[0].param) == 1);
	assert(rx0_hdr->write_idx == 10ULL);
	assert(recs[8].idle_edge.type == SB_REC_IDLE_EDGE);
	assert(recs[8].idle_edge.layer == SB_IDLE_LAYER_DPDK_RX);
	assert(recs[8].idle_edge.state == SB_IDLE_STATE_SPAN);
	assert(recs[8].idle_edge.enter_ts > recs[4].idle_edge.ts);
	assert(recs[8].idle_edge.enter_ts < recs[8].idle_edge.ts);
	assert(recs[9].dpdk_pkt.type == SB_REC_DPDK_RX);

	/* Enter idle again on port 0 (buffered), then verify port 1 (hw_rx_ts == 0)
	 * emits 0 IDLE_EDGE records across empty polls and bursts. */
	assert(g_mock_ports[0].rx_cbs[0].rx_fn(0, 0, burst, 0, 32,
					       g_mock_ports[0].rx_cbs[0].param) == 0);
	assert(rx0_hdr->write_idx == 10ULL);

	assert(g_mock_ports[1].rx_cbs[0].rx_fn(1, 0, burst, 0, 32,
					       g_mock_ports[1].rx_cbs[0].param) == 0);
	assert(g_mock_ports[1].rx_cbs[0].rx_fn(1, 0, burst, 0, 32,
					       g_mock_ports[1].rx_cbs[0].param) == 0);
	burst[0] = &m0;
	assert(g_mock_ports[1].rx_cbs[0].rx_fn(1, 0, burst, 1, 32,
					       g_mock_ports[1].rx_cbs[0].param) == 1);
	assert(g_mock_ports[1].rx_cbs[0].rx_fn(1, 0, burst, 0, 32,
					       g_mock_ports[1].rx_cbs[0].param) == 0);

	/* Active TX burst: emits CLOCK_SYNC(window open) + DPDK_TX with cli=dst, srv=src. */
	tx_before = tx0_hdr->write_idx;
	memset(&m2, 0, sizeof(m2));
	m2.buf_addr = pkt2;
	m2.data_len = (uint16_t)build_tcp_pkt(pkt2, 0, 0, 0x0A000002U, 0x0A000001U,
					      80U, 50000U, 7001U,
					      RTE_TCP_PSH_FLAG | RTE_TCP_ACK_FLAG,
					      0, 0, 128, 0);
	m2.pkt_len = m2.data_len;
	burst[0] = &m2;
	assert(g_mock_ports[0].tx_cbs[0].tx_fn(0, 0, burst, 1,
					       g_mock_ports[0].tx_cbs[0].param) == 1);
	assert(tx0_hdr->write_idx == tx_before + 2ULL);
	{
		const union sb_trace_rec *trecs =
			(const union sb_trace_rec *)((const uint8_t *)tx0_hdr + sizeof(*tx0_hdr));
		assert(trecs[tx_before].clock_sync.type == SB_REC_CLOCK_SYNC);
		assert(trecs[tx_before + 1].dpdk_pkt.type == SB_REC_DPDK_TX);
		assert(trecs[tx_before + 1].dpdk_pkt.flags == SB_DPDK_PKT_F_TCP_PSH);
		assert(trecs[tx_before + 1].dpdk_pkt.cli_ip == 0x0A000001U);
		assert(trecs[tx_before + 1].dpdk_pkt.srv_ip == 0x0A000002U);
		assert(trecs[tx_before + 1].dpdk_pkt.cli_port == 50000U);
		assert(trecs[tx_before + 1].dpdk_pkt.srv_port == 80U);
		assert(trecs[tx_before + 1].dpdk_pkt.tcp_seq == 7001U);
		assert(trecs[tx_before + 1].dpdk_pkt.payload_len == 128U);
	}

	/* Close window (active = 0):
	 * - port 0 (hw_rx_ts == 1, currently idle) flushes 1 SB_IDLE_STATE_SPAN
	 *   + CLOCK_SYNC(window close), and drops data pkt.
	 * - port 1 (hw_rx_ts == 0) emits CLOCK_SYNC(window close) and 0 IDLE_EDGEs total. */
	__atomic_store_n(&g_ctrl->active, 0U, __ATOMIC_RELEASE);
	burst[0] = &m0;
	assert(g_mock_ports[0].rx_cbs[0].rx_fn(0, 0, burst, 1, 32,
					       g_mock_ports[0].rx_cbs[0].param) == 1);
	assert(rx0_hdr->write_idx == 12ULL);
	assert(recs[10].idle_edge.type == SB_REC_IDLE_EDGE);
	assert(recs[10].idle_edge.layer == SB_IDLE_LAYER_DPDK_RX);
	assert(recs[10].idle_edge.state == SB_IDLE_STATE_SPAN);
	assert(recs[10].idle_edge.enter_ts > recs[8].idle_edge.ts);
	assert(recs[10].idle_edge.enter_ts < recs[10].idle_edge.ts);
	assert(recs[11].clock_sync.type == SB_REC_CLOCK_SYNC);

	assert(g_mock_ports[1].rx_cbs[0].rx_fn(1, 0, burst, 0, 32,
					       g_mock_ports[1].rx_cbs[0].param) == 0);
	{
		const union sb_trace_rec *r1 =
			(const union sb_trace_rec *)((const uint8_t *)rx1_hdr + sizeof(*rx1_hdr));
		uint64_t idx;

		assert(rx1_hdr->write_idx == 4ULL); /* start + open + 1 pkt + close */
		for (idx = 0ULL; idx < rx1_hdr->write_idx; idx++)
			assert(r1[idx].type != SB_REC_IDLE_EDGE);
	}

	munmap(rx0_hdr, map_sz);
	munmap(rx1_hdr, map_sz);
	munmap(tx0_hdr, map_sz);
}

int
main(void)
{
	char tmp_tmpl[] = "/tmp/sb_trace_test_XXXXXX";
	char *tmp_dir = mkdtemp(tmp_tmpl);
	char cmd[PATH_MAX + 32];

	assert(tmp_dir != NULL);

	test_wire_layout();
	test_ring_bytes_from_env();
	test_parser();
	test_stop_on_full_ring(tmp_dir);
	test_dpdk_lifecycle_and_window(tmp_dir);

	snprintf(cmd, sizeof(cmd), "rm -rf '%s'", tmp_dir);
	assert(system(cmd) == 0);

	printf("PASS: all stackbench_trace unit tests succeeded\n");
	return 0;
}
