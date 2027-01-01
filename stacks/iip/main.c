/* Modified for StackBench.
 *
 * Copyright 2023 Kenichi Yasukata
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 *
 */

#ifndef SKIP_IOSUB_DEFINITION

#include <errno.h>
#include <rte_common.h>
#include <rte_log.h>
#include <rte_malloc.h>
#include <rte_memory.h>
#include <rte_memcpy.h>
#include <rte_eal.h>
#include <rte_launch.h>
#include <rte_atomic.h>
#include <rte_cycles.h>
#include <rte_prefetch.h>
#include <rte_lcore.h>
#include <rte_per_lcore.h>
#include <rte_branch_prediction.h>
#include <rte_interrupts.h>
#include <rte_random.h>
#include <rte_debug.h>
#include <rte_ether.h>
#include <rte_ethdev.h>
#include <rte_mempool.h>
#include <rte_mbuf.h>
#include <rte_bus_pci.h>
#include <rte_thash.h>

#ifndef NUM_RX_DESC
#define NUM_RX_DESC (1024)
#endif
#ifndef NUM_TX_DESC
#define NUM_TX_DESC NUM_RX_DESC
#endif
#ifndef NUM_NETSTACK_PB
#define NUM_NETSTACK_PB (8192)
#endif
#ifndef NUM_NETSTACK_TCP_CONN
#define NUM_NETSTACK_TCP_CONN (512)
#endif
/* Use the backend's capacities for the arrays in struct iip_workspace. */
#ifndef II_CONF_POOL_NUM_PB
#define II_CONF_POOL_NUM_PB NUM_NETSTACK_PB
#endif
#ifndef II_CONF_POOL_NUM_TCP_CONN
#define II_CONF_POOL_NUM_TCP_CONN NUM_NETSTACK_TCP_CONN
#endif
#ifndef ETH_RX_BATCH
#define ETH_RX_BATCH (32)
#endif
#ifndef ETH_TX_BATCH
#define ETH_TX_BATCH ETH_RX_BATCH
#endif

#ifdef __cplusplus
#include <atomic>
static std::atomic<uint8_t> stat_idx = 0;
#else
static _Atomic uint8_t stat_idx = 0;
#endif

#define IIP_PKT_P struct rte_mbuf *

struct io_opaque {
	uint32_t ipv4_addr_be;
	uint8_t ethernet_addr[6];
	uint16_t portid;
	uint16_t queueid;
	uint16_t socketid;
	struct {
		struct {
			struct rte_mbuf *m[ETH_TX_BATCH];
			uint16_t cnt;
		} tx;
	} eth;
	struct {
		struct {
			uint64_t rx_pkt;
			uint64_t rx_drop;
			uint64_t tx_pkt;
			uint64_t tx_fail;
		} eth;
	} stat[2];
};

#define IIP_OPAQUE_P void *

static uint16_t helper_ip4_get_connection_affinity(uint16_t protocol, uint32_t local_ip4_be, uint16_t local_port_be, uint32_t peer_ip4_be, uint16_t peer_port_be, void *opaque);

#endif

#ifndef SKIP_IOSUB_IMPLEMENTATION

#ifndef IIP_DPDK_APP_MBUFS
#define IIP_DPDK_APP_MBUFS (0)
#endif

static uint32_t ip4_addr_be[RTE_MAX_ETHPORTS];
static struct rte_ether_addr ports_eth_addr[RTE_MAX_ETHPORTS];
static struct rte_eth_conf nic_conf[RTE_MAX_ETHPORTS];
static struct rte_mempool *pktmbuf_pool[RTE_MAX_LCORE];
static struct io_opaque io_opaque[RTE_MAX_LCORE][RTE_MAX_ETHPORTS];
static int32_t __iosub_max_epoll_wait_ms = 0;
#define IIP_DPDK_MTU_MAX (9000)
static uint16_t iip_dpdk_mtu = RTE_ETHER_MTU;

static uint16_t helper_ip4_get_connection_affinity(uint16_t protocol, uint32_t local_ip4_be, uint16_t local_port_be, uint32_t peer_ip4_be, uint16_t peer_port_be, void *opaque)
{
	void **opaque_array = (void **) opaque;
	struct io_opaque *iop = (struct io_opaque *) opaque_array[0];
	{
		uint8_t is_supported = 0;
		switch (protocol) {
		case 6: /* tcp */
			if (nic_conf[iop->portid].rx_adv_conf.rss_conf.rss_hf & RTE_ETH_RSS_TCP)
				is_supported = 1;
			break;
		case 17: /* upd */
			if (nic_conf[iop->portid].rx_adv_conf.rss_conf.rss_hf & RTE_ETH_RSS_UDP)
				is_supported = 1;
			break;
		default:
			break;
		}
		if (!is_supported) {
			if (rte_lcore_count() /* XXX: assuming this is num_queue */ == 1)
				return 0;
			else
				return UINT16_MAX;
		}
	}
	{
		struct rte_eth_dev_info dev_info;
		memset(&dev_info, 0, sizeof(dev_info));
		assert(rte_eth_dev_info_get(iop->portid, &dev_info) >= 0);

		uint8_t rss_key_buf[255];
		struct rte_eth_rss_conf rss_conf;
		memset(rss_key_buf, 0, sizeof(rss_key_buf));
		rss_conf.rss_key = rss_key_buf;
		rss_conf.rss_key_len = sizeof(rss_key_buf);
		assert(!rte_eth_dev_rss_hash_conf_get(iop->portid, &rss_conf));

		struct rte_eth_rss_reta_entry64 reta_conf[8];
		reta_conf[0].mask = 0xffffffffffffffff;
		reta_conf[1].mask = 0xffffffffffffffff;
		reta_conf[2].mask = 0xffffffffffffffff;
		reta_conf[3].mask = 0xffffffffffffffff;
		reta_conf[4].mask = 0xffffffffffffffff;
		reta_conf[5].mask = 0xffffffffffffffff;
		reta_conf[6].mask = 0xffffffffffffffff;
		reta_conf[7].mask = 0xffffffffffffffff;
		assert(dev_info.reta_size <= 512);
		assert(!rte_eth_dev_rss_reta_query(iop->portid, reta_conf, dev_info.reta_size));

		{
			struct rte_ipv4_tuple input_tuple = {
				.src_addr = ntohl(peer_ip4_be),
				.dst_addr = ntohl(local_ip4_be),
				.dport = ntohs(local_port_be),
				.sport = ntohs(peer_port_be),
			};
			uint32_t idx = rte_softrss((uint32_t *) &input_tuple, RTE_THASH_V4_L4_LEN, rss_conf.rss_key) & ((1 << (31 - __builtin_clz(dev_info.reta_size))) - 1) /* lsb */;
			return reta_conf[idx / RTE_ETH_RETA_GROUP_SIZE].reta[idx % RTE_ETH_RETA_GROUP_SIZE];
		}
	}
}

/* How often no packet buffer was left; iip_dpdk_release() tells it. Only the
 * branch of an allocation that has already failed counts, and not atomically,
 * which would add instructions to the others: two owners that fail at once may
 * count as one, never as none. */
static uint64_t iip_dpdk_no_buffer;

static IIP_PKT_P iip_dpdk_got(IIP_PKT_P pkt)
{
	if (unlikely(!pkt))
		iip_dpdk_no_buffer++;
	return pkt;
}

/* The engine's own packets, which run out before DPDK's buffers do: the engine,
 * which is included after this file, takes them here. */
static enum iip_rc iip_dpdk_alloc_pb(struct ii_pb__pool *pool, II_PB_P *pb_id)
{
	enum iip_rc rc = ii_alloc_pb(pool, pb_id);
	if (unlikely(rc != IIP_ERR_OK))
		iip_dpdk_no_buffer++;
	return rc;
}
#define ii_alloc_pb iip_dpdk_alloc_pb

static IIP_PKT_P dpdk_iip_ops_pkt_alloc(IIP_OPAQUE_P opaque)
{
	void **opaque_array = (void **) opaque;
	struct io_opaque *iop = (struct io_opaque *) opaque_array[0];
	assert(pktmbuf_pool[iop->socketid]);
	return iip_dpdk_got(rte_pktmbuf_alloc(pktmbuf_pool[iop->socketid]));
}

static IIP_PKT_P dpdk_iip_ops_pkt_clone(IIP_PKT_P pkt, IIP_OPAQUE_P opaque)
{
	void **opaque_array = (void **) opaque;
	struct io_opaque *iop = (struct io_opaque *) opaque_array[0];
	assert(pktmbuf_pool[iop->socketid]);
	assert(pkt);
	return iip_dpdk_got(rte_pktmbuf_clone((struct rte_mbuf *) pkt, pktmbuf_pool[iop->socketid]));
}

static int dpdk_iip_ops_ethernet_flush(IIP_OPAQUE_P opaque)
{
	void **opaque_array = (void **) opaque;
	struct io_opaque *iop = (struct io_opaque *) opaque_array[0];
	if (iop->eth.tx.cnt) {
		uint16_t cnt = rte_eth_tx_burst(iop->portid, iop->queueid, iop->eth.tx.m, rte_eth_tx_prepare(iop->portid, iop->queueid, iop->eth.tx.m, iop->eth.tx.cnt));
		if (cnt != iop->eth.tx.cnt) {
			//printf("tx failed: %u %u\n", cnt, iop->eth.tx.cnt);
			{
				uint16_t i;
				for (i = cnt; i < iop->eth.tx.cnt; i++)
					rte_pktmbuf_free(iop->eth.tx.m[i]);
			}
		}
		iop->stat[stat_idx].eth.tx_pkt += cnt;
		iop->stat[stat_idx].eth.tx_fail += iop->eth.tx.cnt - cnt;
		iop->eth.tx.cnt = 0;
	}
	return 0;
}

static int dpdk_iip_ops_ethernet_push(IIP_PKT_P _m, IIP_OPAQUE_P opaque)
{
	void **opaque_array = (void **) opaque;
	struct io_opaque *iop = (struct io_opaque *) opaque_array[0];
	rte_pktmbuf_pkt_len((struct rte_mbuf *) _m) = 0;
	{
		struct rte_mbuf *m = (struct rte_mbuf *) _m;
		while (m) {
			rte_pktmbuf_pkt_len((struct rte_mbuf *) _m) += rte_pktmbuf_data_len(m);
			m = m->next;
		}
	}
	iop->eth.tx.m[iop->eth.tx.cnt++] = (struct rte_mbuf *) _m;
	if (iop->eth.tx.cnt == ETH_TX_BATCH)
		dpdk_iip_ops_ethernet_flush(opaque);
	return 0;
}

static int dpdk_iip_ops_ethernet_hdr_craft(uint8_t *buf, const uint8_t *dst_ethernet_addr, uint16_t proto_be, IIP_OPAQUE_P opaque)
{
	void **opaque_array = (void **) opaque;
	struct io_opaque *iop = (struct io_opaque *) opaque_array[0];
	buf[ 0] = dst_ethernet_addr[0];
	buf[ 1] = dst_ethernet_addr[1];
	buf[ 2] = dst_ethernet_addr[2];
	buf[ 3] = dst_ethernet_addr[3];
	buf[ 4] = dst_ethernet_addr[4];
	buf[ 5] = dst_ethernet_addr[5];
	buf[ 6] = iop->ethernet_addr[0];
	buf[ 7] = iop->ethernet_addr[1];
	buf[ 8] = iop->ethernet_addr[2];
	buf[ 9] = iop->ethernet_addr[3];
	buf[10] = iop->ethernet_addr[4];
	buf[11] = iop->ethernet_addr[5];
	buf[12] = proto_be % 256;
	buf[13] = proto_be / 256;
	return 0;
}

static bool dpdk_iip_ops_ethernet_addr_match(const uint8_t *ethernet_addr, IIP_OPAQUE_P opaque)
{
	void **opaque_array = (void **) opaque;
	struct io_opaque *iop = (struct io_opaque *) opaque_array[0];
	if (!memcmp(ethernet_addr, iop->ethernet_addr, 6))
		return true;
	else
		return false;
}

static bool dpdk_iip_ops_ipv4_addr_match(uint32_t ipv4_addr_be, IIP_OPAQUE_P opaque)
{
	void **opaque_array = (void **) opaque;
	struct io_opaque *iop = (struct io_opaque *) opaque_array[0];
	if (iop->ipv4_addr_be == ipv4_addr_be)
		return true;
	else
		return false;
}

/* The owner keeps its workspace and callback arguments between polls. */
struct iip_dpdk_engine {
	struct iip_workspace *workspace;
	void *opaque[3];
	unsigned lcore_id;
	uint16_t queue_id;
};

static uint8_t iip_dpdk_engine_active[RTE_MAX_LCORE];

static void iip_dpdk_engine_init(struct iip_dpdk_engine *engine, void *app_global)
{
	uint16_t core_idx = rte_lcore_index(rte_lcore_id());
	assert(engine && !engine->workspace);
	assert(rte_lcore_id() < RTE_MAX_LCORE && !iip_dpdk_engine_active[rte_lcore_id()]);
	assert(rte_lcore_is_enabled(rte_lcore_id()));
	engine->lcore_id = rte_lcore_id();
	engine->queue_id = core_idx;
	{ /* set queue id */
		uint16_t portid;
		RTE_ETH_FOREACH_DEV(portid) {
			io_opaque[core_idx][portid].portid = portid;
			io_opaque[core_idx][portid].queueid = core_idx;
			io_opaque[core_idx][portid].socketid = rte_socket_id_by_idx(rte_lcore_to_socket_id(rte_lcore_id()));
		}
	}
	if (__iosub_max_epoll_wait_ms) { /* enable rx interrupt */
		uint16_t portid;
		RTE_ETH_FOREACH_DEV(portid)
			assert(!rte_eth_dev_rx_intr_ctl_q(portid, core_idx, RTE_EPOLL_PER_THREAD, RTE_INTR_EVENT_ADD, NULL));
	}
	{
		uint16_t portid;
		RTE_ETH_FOREACH_DEV(portid) {
			memcpy(io_opaque[core_idx][portid].ethernet_addr, ports_eth_addr[portid].addr_bytes, 6);
			io_opaque[core_idx][portid].ipv4_addr_be = ip4_addr_be[portid];
		}
	}
	struct iip_workspace *w = rte_zmalloc(NULL, sizeof(*w), 8);
	assert(w);
	for (uint32_t i = 0; i < II_CONF_POOL_NUM_PB; i++)
		w->pbs.queue[i] = i;
	for (uint32_t i = 0; i < II_CONF_POOL_NUM_TCP_CONN; i++)
		w->tcp_conns.queue[i] = i;
	engine->workspace = w;
	engine->opaque[0] = &io_opaque[core_idx];
	engine->opaque[1] = app_global;
	engine->opaque[2] = __app_thread_init(engine->workspace, core_idx, engine->opaque);
	iip_dpdk_engine_active[engine->lcore_id] = 1;
}

static uint64_t iip_dpdk_poll(struct iip_dpdk_engine *engine, uint32_t *next_us)
{
	assert(engine && engine->workspace && engine->lcore_id == rte_lcore_id());
	assert(next_us);
	struct iip_workspace *workspace = engine->workspace;
	void **opaque = engine->opaque;
	uint16_t core_idx = engine->queue_id;
	uint64_t total_rx_cnt = 0;
	*next_us = (__iosub_max_epoll_wait_ms < 0 ? UINT32_MAX : __iosub_max_epoll_wait_ms * 1000U);
	uint16_t portid;
	RTE_ETH_FOREACH_DEV(portid) {
		struct rte_mbuf *m[ETH_RX_BATCH];
		uint32_t t[3], delay;
		struct io_opaque *io = &io_opaque[core_idx][portid];
		opaque[0] = io;
		iip_ops_util_now_ns(t, opaque);
		workspace->now_ms = t[1] * 1000UL + t[2] / 1000000UL;
		uint16_t cnt = rte_eth_rx_burst(portid, core_idx, m, ETH_RX_BATCH);
		total_rx_cnt += cnt;
		io->stat[stat_idx].eth.rx_pkt += cnt;
		iip_run(workspace, m, cnt, &delay, opaque);
		if (delay < *next_us)
			*next_us = delay;
		__app_loop(workspace, ports_eth_addr[portid].addr_bytes, ip4_addr_be[portid], &delay, opaque);
		if (delay < *next_us)
			*next_us = delay;
	}
	return total_rx_cnt;
}

/* Let the owner keep polling until native cleanup has returned all packets. */
static int __attribute__((unused)) iip_dpdk_engine_destroy(struct iip_dpdk_engine *engine)
{
	if (!engine)
		return -EINVAL;
	if (!engine->workspace)
		return 0;
	if (engine->lcore_id != rte_lcore_id())
		return -EINVAL;
	struct iip_workspace *w = engine->workspace;
	if (w->tcp.used_conns.cnt || w->tcp_conns.used_cnt || w->pbs.used_cnt)
		return -EBUSY;
	for (unsigned i = 0; i < II_CONF_IPV4_FRAG_ARRAY_LEN; i++)
		if (w->ipv4_frag[i].cnt)
			return -EBUSY;

	uint16_t portid;
	RTE_ETH_FOREACH_DEV(portid) {
		engine->opaque[0] = &io_opaque[engine->queue_id][portid];
		dpdk_iip_ops_ethernet_flush(engine->opaque);
		if (__iosub_max_epoll_wait_ms)
			assert(!rte_eth_dev_rx_intr_ctl_q(portid, engine->queue_id,
					RTE_EPOLL_PER_THREAD, RTE_INTR_EVENT_DEL, NULL));
	}
	rte_free(w);
	iip_dpdk_engine_active[engine->lcore_id] = 0;
	memset(engine, 0, sizeof(*engine));
	return 0;
}

/* Main-lcore only, after owners destroyed engines and workers were joined.
 * Stop/close ports before checking pools: RX/TX rings still hold buffers
 * even when every engine is quiescent. Never free pools that still have
 * application- or driver-owned buffers after this teardown. */
static int iip_dpdk_release(void)
{
	if (rte_lcore_id() != rte_get_main_lcore())
		return -EINVAL;
	for (unsigned i = 0; i < RTE_MAX_LCORE; i++) {
		if (iip_dpdk_engine_active[i])
			return -EBUSY;
	}
	uint16_t portid;
	/* What the driver could not refill its RX rings with counts too. */
	RTE_ETH_FOREACH_DEV(portid) {
		struct rte_eth_stats stats;
		int ret = rte_eth_stats_get(portid, &stats);
		if (ret)
			return ret;
		iip_dpdk_no_buffer += stats.rx_nombuf;
	}
	fprintf(stderr, "iip: packet buffers ran out %" PRIu64 " times\n", iip_dpdk_no_buffer);
	RTE_ETH_FOREACH_DEV(portid) {
		int ret = rte_eth_dev_stop(portid);
		if (ret)
			return ret;
		ret = rte_eth_dev_close(portid);
		if (ret)
			return ret;
	}
	for (unsigned i = 0; i < RTE_MAX_LCORE; i++) {
		if (pktmbuf_pool[i] && !rte_mempool_full(pktmbuf_pool[i]))
			return -EBUSY;
		if (pktmbuf_pool[i]) {
			rte_mempool_free(pktmbuf_pool[i]);
			pktmbuf_pool[i] = NULL;
		}
	}
	return rte_eal_cleanup();
}

/* The exit status of a server that ran out of packet buffers; nothing else ends with it. */
#define IIP_DPDK_EXIT_NO_BUFFER 97

static int __attribute__((unused)) iip_dpdk_cleanup(void)
{
	int ret = iip_dpdk_release();
	return iip_dpdk_no_buffer ? IIP_DPDK_EXIT_NO_BUFFER : ret;
}

/* Original benchmark loop, including its interrupt wait/statistics/stop policy. */
static int lcore_thread_fn(void *app_global)
{
	struct iip_dpdk_engine engine = { 0 };
	iip_dpdk_engine_init(&engine, app_global);
	uint16_t core_idx = engine.queue_id;
	void **opaque = engine.opaque;
	uint64_t prev_print = 0;
	do {
		uint32_t next_us;
		uint64_t total_rx_cnt = iip_dpdk_poll(&engine, &next_us);
		{
			if (!total_rx_cnt && next_us) {
				{
					uint16_t portid;
					RTE_ETH_FOREACH_DEV(portid)
						assert(!rte_eth_dev_rx_intr_enable(portid, core_idx));
				}
				{
					struct rte_epoll_event ev;
					(void) rte_epoll_wait(RTE_EPOLL_PER_THREAD, &ev, 1, ((next_us == UINT32_MAX) ? __iosub_max_epoll_wait_ms : (int32_t)(next_us / 1000U)));
				}
				{
					uint16_t portid;
					RTE_ETH_FOREACH_DEV(portid)
						rte_eth_dev_rx_intr_disable(portid, core_idx);
				}
			}
		}
		if (!core_idx) {
			struct timespec ts;
			assert(!clock_gettime(CLOCK_REALTIME, &ts));
			if (prev_print + 1000000000UL < ts.tv_sec * 1000000000UL + ts.tv_nsec) {
#if 0
				stat_idx = (stat_idx ? 0 : 1);
				asm volatile ("" ::: "memory");
				{
					uint16_t portid;
					RTE_ETH_FOREACH_DEV(portid) {
						{
							uint64_t total_rx = 0, total_tx = 0;
							struct rte_eth_stats s;
							assert(!rte_eth_stats_get(portid, &s));
							assert(!rte_eth_stats_reset(portid));
							{
								uint16_t i;
								for (i = 0; i < rte_lcore_count(); i++) {
									printf("\x1b[33mport[%u]:queue[%u]: rx %lu drop %lu tx %lu fail %lu (rx-error %lu, rx-nobuf %lu tx-error %lu)\n\x1b[39m",
											portid, i,
											io_opaque[i][portid].stat[stat_idx ? 0 : 1].eth.rx_pkt,
											io_opaque[i][portid].stat[stat_idx ? 0 : 1].eth.rx_drop,
											io_opaque[i][portid].stat[stat_idx ? 0 : 1].eth.tx_pkt,
											io_opaque[i][portid].stat[stat_idx ? 0 : 1].eth.tx_fail,
											s.ierrors,
											s.rx_nombuf,
											s.oerrors);
									total_rx += io_opaque[i][portid].stat[stat_idx ? 0 : 1].eth.rx_pkt;
									total_tx += io_opaque[i][portid].stat[stat_idx ? 0 : 1].eth.tx_pkt;
									memset(&io_opaque[i][portid].stat[stat_idx ? 0 : 1], 0, sizeof(io_opaque[i][portid].stat[stat_idx ? 0 : 1]));
								}
							}
							printf("\x1b[33meth total: rx %lu tx %lu\n\x1b[39m", total_rx, total_tx);
						}
					}
				}
#endif
				prev_print = ts.tv_sec * 1000000000UL + ts.tv_nsec;
			}
		}
	} while (!__app_should_stop(opaque));
	return 0;
}

static void iip_dpdk_parse_args(int argc, char *const *argv)
{
	{ /* parse arguments */
		int ch;
		/* The application may have left getopt inside an option cluster. */
		optind = 0;
		iip_dpdk_mtu = RTE_ETHER_MTU;
		while ((ch = getopt(argc, argv, "a:e:m:")) != -1) {
			switch (ch) {
				case 'a':
					{ /* format: portid,address (e.g., 1,192.168.0.1 */
						char tmpbuf[64];
						size_t l = strlen(optarg);
						assert(l < (sizeof(tmpbuf) - 1));
						memcpy(tmpbuf, optarg, l);
						tmpbuf[l] = '\0';
						{
							size_t i;
							for (i = 0; i < l; i++) {
								if (tmpbuf[i] == ',') {
									tmpbuf[i] = '\0';
									break;
								}
							}
							assert(i != 0 && i != l);
							{
								uint16_t portid = atoi(&tmpbuf[0]);
								assert(portid < RTE_MAX_ETHPORTS);
								assert(inet_pton(AF_INET, &tmpbuf[i + 1], &ip4_addr_be[portid]) == 1);
								printf("port[%u]: local ip %u.%u.%u.%u\n",
										portid,
										(ip4_addr_be[portid] >>  0) & 0x0ff,
										(ip4_addr_be[portid] >>  8) & 0x0ff,
										(ip4_addr_be[portid] >> 16) & 0x0ff,
										(ip4_addr_be[portid] >> 24) & 0x0ff);
							}
						}
					}
					break;
				case 'e':
					assert(sscanf(optarg, "%d", &__iosub_max_epoll_wait_ms) == 1);
					break;
				case 'm': /* stackbench: port MTU */
					{
						char *end;
						errno = 0;
						unsigned long mtu = strtoul(optarg, &end, 10);
						if (errno || *optarg < '0' || *optarg > '9' || *end || mtu < RTE_ETHER_MTU || mtu > IIP_DPDK_MTU_MAX) {
							fprintf(stderr, "iip: -m %s: the MTU must be %u to %u\n", optarg, RTE_ETHER_MTU, IIP_DPDK_MTU_MAX);
							abort();
						}
						iip_dpdk_mtu = (uint16_t) mtu;
					}
					break;
				default:
					assert(0);
					break;
			}
		}
	}
}

static void iip_dpdk_init(int *argcp, char *const **argvp)
{
	int argc = *argcp;
	char *const *argv = *argvp;
	{ /* zero clear global variables */
		memset(ports_eth_addr, 0, sizeof(ports_eth_addr));
		memset(nic_conf, 0, sizeof(nic_conf));
		memset(pktmbuf_pool, 0, sizeof(pktmbuf_pool));
		memset(io_opaque, 0, sizeof(io_opaque));
	}

	{ /* dpdk init */
		int ret;
		assert((ret = rte_eal_init(argc, (char **) argv)) >= 0);
		argc -= ret;
		argv += ret;
	}

	assert(0 < rte_eth_dev_count_avail());

	iip_dpdk_parse_args(argc, argv);

	{
		uint32_t socket_core_cnt[RTE_MAX_NUMA_NODES];
		memset(socket_core_cnt, 0, sizeof(socket_core_cnt));
		{
			uint32_t core_id;
			RTE_LCORE_FOREACH(core_id) {
				uint32_t socket_id = rte_lcore_to_socket_id(core_id);
				assert(socket_id < RTE_MAX_NUMA_NODES);
				socket_core_cnt[socket_id]++;
			}
		}
		{
			uint32_t i;
			for (i = 0; i < RTE_MAX_NUMA_NODES; i++) {
				if (socket_core_cnt[i]) {
					uint32_t cache_size = 512; /* batch size took from the core pool */
					/* Budget retained one-mbuf TCP packets and application pins
					 * separately from RX rings and two-segment TX frames. */
					uint32_t mem_size = RTE_MAX((rte_eth_dev_count_avail() * (NUM_RX_DESC + NUM_TX_DESC)
							+ cache_size) * 2 * socket_core_cnt[i], 8192U);
					mem_size += (II_CONF_POOL_NUM_PB + IIP_DPDK_APP_MBUFS) * socket_core_cnt[i];
					printf("create mbuf pool for socket %u (%u cores, %u mbufs, cache cnt %u)\n", i, socket_core_cnt[i], mem_size, cache_size);
					{
						char mempool_name[32];
						snprintf(mempool_name, sizeof(mempool_name), "mem-%u", i);
						assert((pktmbuf_pool[i] = rte_pktmbuf_pool_create(mempool_name,
										mem_size, cache_size, 0,
										0xffff /* large buffer */,
										rte_socket_id_by_idx(i))) != NULL);
					}
				}
			}
		}
	}

	{ /* dpdk interface init */
		uint32_t num_queue = rte_lcore_count();
		{
			uint16_t portid;
			RTE_ETH_FOREACH_DEV(portid) {
				uint16_t nb_rxd = NUM_RX_DESC;
				uint16_t nb_txd = NUM_TX_DESC;
				struct rte_eth_dev_info dev_info;
				memset(&dev_info, 0, sizeof(dev_info));
				assert(rte_eth_dev_info_get(portid, &dev_info) >= 0);

				printf("driver: %s\n", dev_info.driver_name);
				printf("max queue rx %u tx %u\n", dev_info.max_rx_queues, dev_info.max_tx_queues);
				assert(num_queue <= dev_info.max_rx_queues);
				assert(num_queue <= dev_info.max_tx_queues);
				if (strlen(dev_info.driver_name) == strlen("net_ixgbe") && !strncmp(dev_info.driver_name, "net_ixgbe", strlen("net_ixgbe")) && num_queue > 16)
					printf("[WARNING] Up to 16 rx queues available for RSS in ixgbe (using %u)\n", num_queue);
				printf("MTU: min %u max %u\n", dev_info.min_mtu, dev_info.max_mtu);
				assert(nic_conf[portid].rxmode.max_lro_pkt_size < dev_info.max_mtu);

				if (iip_dpdk_mtu > RTE_ETHER_MTU)
					nic_conf[portid].rxmode.mtu = iip_dpdk_mtu;
				if (__iosub_max_epoll_wait_ms)
					nic_conf[portid].intr_conf.rxq = 1;
				nic_conf[portid].rxmode.mq_mode = RTE_ETH_MQ_RX_RSS;
				nic_conf[portid].txmode.mq_mode = RTE_ETH_MQ_TX_NONE;
				{
					const char *skip_targets[] = {
						"net_virtio_user",
						NULL,
					};
					{
						uint64_t i;
						for (i = 0; skip_targets[i]; i++) {
							if (strlen(dev_info.driver_name) == strlen(skip_targets[i])
									&& !strncmp(dev_info.driver_name, skip_targets[i], strlen(skip_targets[i]))) {
								printf("we do not activate RSS of %s\n", skip_targets[i]);
								nic_conf[portid].rxmode.mq_mode = RTE_ETH_MQ_RX_NONE;
								dev_info.flow_type_rss_offloads = 0;
								break;
							}
						}
					}
				}
				{
					const char *skip_targets[] = {
						"net_tap",
						"net_vhost",
						"net_virtio_user",
						NULL,
					};
					{
						uint64_t i;
						for (i = 0; skip_targets[i]; i++) {
							if (strlen(dev_info.driver_name) == strlen(skip_targets[i])
									&& !strncmp(dev_info.driver_name, skip_targets[i], strlen(skip_targets[i]))) {
								printf("we do not activate offloading features of %s\n", skip_targets[i]);
								dev_info.rx_offload_capa = 0;
								dev_info.tx_offload_capa = 0;
								break;
							}
						}
					}
				}
				{
					printf("RSS TCP: ");
					if (dev_info.flow_type_rss_offloads & RTE_ETH_RSS_TCP) {
						nic_conf[portid].rx_adv_conf.rss_conf.rss_hf |= RTE_ETH_RSS_TCP & dev_info.flow_type_rss_offloads;
						printf("ok (nic feature %lx tcp-rss-all %lx)\n", dev_info.flow_type_rss_offloads, RTE_ETH_RSS_TCP);
					} else printf("no\n"); /* TODO: software-based RSS */
				}
				{
					printf("RSS UDP: ");
					if (dev_info.flow_type_rss_offloads & RTE_ETH_RSS_UDP) {
						nic_conf[portid].rx_adv_conf.rss_conf.rss_hf |= RTE_ETH_RSS_UDP & dev_info.flow_type_rss_offloads;
						printf("ok (nic feature %lx udp-rss-all %lx)\n", dev_info.flow_type_rss_offloads, RTE_ETH_RSS_TCP);
					} else printf("no\n"); /* TODO: software-based RSS */
				}
				{
					printf("RX checksum: ");
					if (dev_info.rx_offload_capa & RTE_ETH_RX_OFFLOAD_CHECKSUM) {
						nic_conf[portid].rxmode.offloads |= RTE_ETH_RX_OFFLOAD_CHECKSUM & dev_info.rx_offload_capa;
						printf("ok\n");
					} else printf("no\n");
				}
#ifdef STACKBENCH_ETHDEV_RECORD
				const uint64_t required_rx = RTE_ETH_RX_OFFLOAD_TIMESTAMP | RTE_ETH_RX_OFFLOAD_RSS_HASH;
				if ((dev_info.rx_offload_capa & required_rx) != required_rx ||
						!(nic_conf[portid].rx_adv_conf.rss_conf.rss_hf & RTE_ETH_RSS_NONFRAG_IPV4_TCP)) {
					fprintf(stderr, "iip: port %u (%s): recording requires RX timestamps and IPv4 TCP RSS hashes\n",
							portid, dev_info.driver_name);
					abort();
				}
				nic_conf[portid].rxmode.offloads |= required_rx;
#endif
				/* One received frame per descriptor, including at jumbo MTUs. */
				printf("RX LRO: off\n");
				{
					printf("TX multi-seg: ");
					if (dev_info.tx_offload_capa & RTE_ETH_TX_OFFLOAD_MULTI_SEGS) {
						nic_conf[portid].txmode.offloads |= RTE_ETH_TX_OFFLOAD_MULTI_SEGS;
						printf("ok\n");
					} else printf("no\n");
				}
				{
					printf("TX IPv4 checksum: ");
					if (dev_info.tx_offload_capa & RTE_ETH_TX_OFFLOAD_IPV4_CKSUM) {
						nic_conf[portid].txmode.offloads |= RTE_ETH_TX_OFFLOAD_IPV4_CKSUM;
						printf("ok\n");
					} else printf("no\n");
				}
				{
					printf("TX TCP checksum: ");
					if (dev_info.tx_offload_capa & RTE_ETH_TX_OFFLOAD_TCP_CKSUM) {
						nic_conf[portid].txmode.offloads |= RTE_ETH_TX_OFFLOAD_TCP_CKSUM;
						printf("ok\n");
					} else printf("no\n");
				}
				{
					printf("TX TCP TSO: ");
					if (dev_info.tx_offload_capa & RTE_ETH_TX_OFFLOAD_TCP_TSO) {
						nic_conf[portid].txmode.offloads |= RTE_ETH_TX_OFFLOAD_TCP_TSO;
						printf("ok\n");
					} else printf("no\n");
				}
				{
					printf("TX UDP checksum: ");
					if (dev_info.tx_offload_capa & RTE_ETH_TX_OFFLOAD_UDP_CKSUM) {
						nic_conf[portid].txmode.offloads |= RTE_ETH_TX_OFFLOAD_UDP_CKSUM;
						printf("ok\n");
					} else printf("no\n");
				}
				{
					printf("TX UDP TSO: ");
					if (dev_info.tx_offload_capa & RTE_ETH_TX_OFFLOAD_UDP_TSO) {
						nic_conf[portid].txmode.offloads |= RTE_ETH_TX_OFFLOAD_UDP_TSO;
						printf("ok\n");
					} else printf("no\n");
				}

				assert(rte_eth_dev_configure(portid, num_queue, num_queue, &nic_conf[portid]) >= 0);
				assert(rte_eth_dev_adjust_nb_rx_tx_desc(portid, &nb_rxd, &nb_txd) >= 0);

				printf("configuring port %u with %d queues (tx %u rx %u)\n", portid, num_queue, nb_txd, nb_rxd);
				{
					uint16_t i = 0, core_id;
					RTE_LCORE_FOREACH(core_id) {
						assert(rte_eth_rx_queue_setup(portid, i, nb_rxd,
									rte_eth_dev_socket_id(portid),
									&dev_info.default_rxconf,
									pktmbuf_pool[rte_socket_id_by_idx(rte_lcore_to_socket_id(core_id))]) >= 0);
						assert(rte_eth_tx_queue_setup(portid, i, nb_txd,
									rte_eth_dev_socket_id(portid),
									&dev_info.default_txconf) >= 0);
						i++;
					}
				}
				/* start interface */
				assert(rte_eth_dev_start(portid) >= 0);
				if (rte_eth_promiscuous_enable(portid) < 0)
					printf("[WARNING] promiscuous mode is not activated, but we continue to run\n");

				{ /* Drivers without queue queries report the configured values. */
					struct rte_eth_rxq_info rxq = { .nb_desc = nb_rxd, .conf.offloads = nic_conf[portid].rxmode.offloads, };
					struct rte_eth_txq_info txq = { .nb_desc = nb_txd, };
					struct rte_mempool *pool = pktmbuf_pool[rte_lcore_to_socket_id(rte_get_next_lcore(-1, 0, 0))];
					int ret = rte_eth_rx_queue_info_get(portid, 0, &rxq);
					assert(!ret || ret == -ENOTSUP);
					ret = rte_eth_tx_queue_info_get(portid, 0, &txq);
					assert(!ret || ret == -ENOTSUP);
					fprintf(stderr, "iip: port %u: RX ring %u, TX ring %u, %u mbufs of %u bytes, LRO %s\n",
							portid, rxq.nb_desc, txq.nb_desc, pool->size, rte_pktmbuf_data_room_size(pool),
							rxq.conf.offloads & RTE_ETH_RX_OFFLOAD_TCP_LRO ? "on" : "off");
					if (rxq.nb_desc != NUM_RX_DESC || txq.nb_desc != NUM_TX_DESC) {
						fprintf(stderr, "iip: port %u: the rings must hold %u and %u descriptors\n", portid, NUM_RX_DESC, NUM_TX_DESC);
						abort();
					}
				}

				/* obtain mac addr */
				assert(rte_eth_macaddr_get(portid, &ports_eth_addr[portid]) >= 0);
			}
		}
	}

	*argcp = argc;
	*argvp = argv;
}

static int __iosub_main(int argc, char *const *argv)
{
	iip_dpdk_init(&argc, &argv);
	{
		void *app_global_opaque = __app_init(argc, argv);
		rte_eal_mp_remote_launch(lcore_thread_fn, app_global_opaque, CALL_MAIN); /* start worker threads */
		{ /* wait for threads */
			unsigned lcore_id;
			RTE_LCORE_FOREACH_WORKER(lcore_id)
				assert(!rte_eal_wait_lcore(lcore_id));
		}
		__app_exit(app_global_opaque);
	}

	{ /* stop */
		uint16_t portid;
		RTE_ETH_FOREACH_DEV(portid) {
			printf("Stopping port %u ... ", portid); fflush(stdout);
			assert(!rte_eth_dev_stop(portid));
			rte_eth_dev_close(portid);
			printf("OK\n");
		}
	}

	rte_eal_cleanup();

	return 0;
}

static bool dpdk_iip_ops_nic_feature_offload_tx_scatter_gather(void *opaque)
{
	void **opaque_array = (void **) opaque;
	struct io_opaque *iop = (struct io_opaque *) opaque_array[0];
	return (nic_conf[iop->portid].txmode.offloads & RTE_ETH_TX_OFFLOAD_MULTI_SEGS ? true : false);
}

static bool dpdk_iip_ops_nic_feature_offload_rx_checksum(void *opaque, uint64_t feature)
{
	void **opaque_array = (void **) opaque;
	struct io_opaque *iop = (struct io_opaque *) opaque_array[0];
	return (nic_conf[iop->portid].rxmode.offloads & feature ? true : false);
}

static uint8_t dpdk_iip_ops_nic_feature_offload_ipv4_rx_checksum(void *opaque)
{
	return dpdk_iip_ops_nic_feature_offload_rx_checksum(opaque, RTE_ETH_RX_OFFLOAD_IPV4_CKSUM);
}

static bool dpdk_iip_ops_nic_feature_offload_ipv4_tx_checksum(void *opaque)
{
	void **opaque_array = (void **) opaque;
	struct io_opaque *iop = (struct io_opaque *) opaque_array[0];
	return (nic_conf[iop->portid].txmode.offloads & RTE_ETH_TX_OFFLOAD_IPV4_CKSUM ? true : false);
}

static bool dpdk_iip_ops_nic_offload_ipv4_rx_checksum(struct rte_mbuf *m)
{
	return ((m->ol_flags & RTE_MBUF_F_RX_IP_CKSUM_GOOD) ? true : false);
}

static bool dpdk_iip_ops_nic_offload_tcp_rx_checksum(struct rte_mbuf *m)
{
	return ((m->ol_flags & RTE_MBUF_F_RX_L4_CKSUM_GOOD) ? true : false);
}

static uint8_t dpdk_iip_ops_nic_offload_udp_rx_checksum(struct rte_mbuf *m)
{
	return dpdk_iip_ops_nic_offload_tcp_rx_checksum(m);
}

static void dpdk_iip_ops_nic_offload_ipv4_tx_checksum_mark(uint8_t l2_len, uint8_t l3_len, struct rte_mbuf *m)
{
	((struct rte_mbuf *) m)->ol_flags |= RTE_MBUF_F_TX_IP_CKSUM | RTE_MBUF_F_TX_IPV4;
	((struct rte_mbuf *) m)->l2_len = l2_len;
	((struct rte_mbuf *) m)->l3_len = l3_len;
}

static uint8_t dpdk_iip_ops_nic_feature_offload_tcp_rx_checksum(void *opaque)
{
	return dpdk_iip_ops_nic_feature_offload_rx_checksum(opaque, RTE_ETH_RX_OFFLOAD_TCP_CKSUM);
}

static bool dpdk_iip_ops_nic_feature_offload_tcp_tx_checksum(void *opaque)
{
	void **opaque_array = (void **) opaque;
	struct io_opaque *iop = (struct io_opaque *) opaque_array[0];
	return (nic_conf[iop->portid].txmode.offloads & RTE_ETH_TX_OFFLOAD_TCP_CKSUM ? true : false);
}

static bool dpdk_iip_ops_nic_feature_offload_tcp_tx_tso(void *opaque)
{
	void **opaque_array = (void **) opaque;
	struct io_opaque *iop = (struct io_opaque *) opaque_array[0];
	return (nic_conf[iop->portid].txmode.offloads & RTE_ETH_TX_OFFLOAD_TCP_TSO ? true : false);
}

/* L4 offload also needs the IPv4 layout when the IP checksum is in software.
 * The copy hook runs before header construction. Neither mux adds IP options. */
static void dpdk_iip_ops_nic_offload_tcp_tx_checksum_mark(struct rte_mbuf *m)
{
	m->ol_flags |= RTE_MBUF_F_TX_TCP_CKSUM | RTE_MBUF_F_TX_IPV4;
	m->l2_len = II_ETH_HDR_LEN;
	m->l3_len = II_IPV4_HDR_LEN_MINIMAL;
}

static void dpdk_iip_ops_nic_offload_tcp_tx_tso_mark(uint8_t l3_hdr_len, uint8_t l4_hdr_len, uint16_t payload_len, struct rte_mbuf *m)
{
	if (iip_dpdk_mtu - l3_hdr_len - l4_hdr_len < payload_len) {
		m->ol_flags |= RTE_MBUF_F_TX_TCP_SEG;
		m->l4_len = l4_hdr_len;
		assert(m->ol_flags == (RTE_MBUF_F_TX_TCP_SEG | RTE_MBUF_F_TX_TCP_CKSUM | RTE_MBUF_F_TX_IP_CKSUM | RTE_MBUF_F_TX_IPV4));
		assert(m->l2_len == sizeof(struct rte_ether_hdr));
		assert(m->l3_len == l3_hdr_len);
		((struct rte_mbuf *) m)->tso_segsz = iip_dpdk_mtu - l3_hdr_len - l4_hdr_len;
	}
}

static uint8_t dpdk_iip_ops_nic_feature_offload_udp_rx_checksum(void *opaque)
{
	return dpdk_iip_ops_nic_feature_offload_rx_checksum(opaque, RTE_ETH_RX_OFFLOAD_UDP_CKSUM);
}

static bool dpdk_iip_ops_nic_feature_offload_udp_tx_checksum(void *opaque)
{
	void **opaque_array = (void **) opaque;
	struct io_opaque *iop = (struct io_opaque *) opaque_array[0];
	return (nic_conf[iop->portid].txmode.offloads & RTE_ETH_TX_OFFLOAD_UDP_CKSUM ? true : false);
}

static bool dpdk_iip_ops_nic_feature_offload_udp_tx_tso(void *opaque)
{
	void **opaque_array = (void **) opaque;
	struct io_opaque *iop = (struct io_opaque *) opaque_array[0];
	return (nic_conf[iop->portid].txmode.offloads & RTE_ETH_TX_OFFLOAD_UDP_TSO ? true : false);
}

static void dpdk_iip_ops_nic_offload_udp_tx_checksum_mark(struct rte_mbuf *m)
{
	m->ol_flags |= RTE_MBUF_F_TX_UDP_CKSUM | RTE_MBUF_F_TX_IPV4;
	m->l2_len = II_ETH_HDR_LEN;
	m->l3_len = II_IPV4_HDR_LEN_MINIMAL;
}

static void dpdk_iip_ops_nic_offload_udp_tx_tso_mark(uint8_t l3_hdr_len, uint8_t l4_hdr_len, uint16_t payload_len, struct rte_mbuf *m)
{
	if (iip_dpdk_mtu - l3_hdr_len - l4_hdr_len < payload_len) {
		((struct rte_mbuf *) m)->ol_flags |= RTE_MBUF_F_TX_UDP_SEG;
		((struct rte_mbuf *) m)->l4_len = l4_hdr_len;
		((struct rte_mbuf *) m)->tso_segsz = iip_dpdk_mtu - l3_hdr_len - l4_hdr_len;
	}
}

static long dpdk_iip_ops_pkt_data_read(IIP_PKT_P pkt_ref, uint8_t *buf, IIP_PKT_LEN_T len, IIP_PKT_LEN_T off, IIP_OPAQUE_P opaque)
{
	memcpy(buf, rte_pktmbuf_mtod(pkt_ref, uint8_t *) + off, len);
	return len;
	{ /* unused */
		(void) opaque;
	}
}

static long dpdk_iip_ops_pkt_data_write(IIP_PKT_P pkt_ref, const uint8_t *buf, IIP_PKT_LEN_T len, IIP_PKT_LEN_T off, IIP_OPAQUE_P opaque)
{
	memcpy(rte_pktmbuf_mtod(pkt_ref, uint8_t *) + off, buf, len);
	return len;
	{ /* unused */
		(void) opaque;
	}
}

/* iip counts the Ethernet header in packet lengths, the port MTU excludes it. */
#define IIP_OPS_PKT_GET_CAPACITY() do { iip_ret_len = iip_dpdk_mtu + RTE_ETHER_HDR_LEN; } while (0)
#define IIP_OPS_PKT_ALLOC() do { *pkt = dpdk_iip_ops_pkt_alloc(opaque); iip_ret_int = (*pkt ? 0 : -1); } while (0)
#define IIP_OPS_PKT_FREE() do { rte_pktmbuf_free((struct rte_mbuf *) pkt); iip_ret_int = 0; } while (0)
#define IIP_OPS_PKT_DATA_READ() do { iip_ret_long = dpdk_iip_ops_pkt_data_read(pkt, buf, len, off, opaque); } while (0)
#define IIP_OPS_PKT_DATA_WRITE() do { iip_ret_long = dpdk_iip_ops_pkt_data_write(pkt, buf, len, off, opaque); } while (0)
#define IIP_OPS_PKT_GET_LEN() do { iip_ret_len = rte_pktmbuf_data_len((struct rte_mbuf *) pkt); } while (0)
#define IIP_OPS_PKT_SET_LEN() do { rte_pktmbuf_data_len((struct rte_mbuf *) pkt) = len; iip_ret_int = 0; } while (0)
#define IIP_OPS_PKT_CLONE() do { *cloned_pkt = dpdk_iip_ops_pkt_clone(pkt, opaque); iip_ret_int = (*cloned_pkt ? 0 : -1); } while (0)
#define IIP_OPS_PKT_SCATTER_GATHER_APPEND() do { rte_pktmbuf_chain((struct rte_mbuf *) head_pkt, (struct rte_mbuf *) tail_pkt); iip_ret_int = 0; } while (0)
#define IIP_OPS_ETHERNET_FLUSH() do { dpdk_iip_ops_ethernet_flush(opaque); iip_ret_int = 0; } while (0)
#define IIP_OPS_ETHERNET_PUSH() do { dpdk_iip_ops_ethernet_push(pkt, opaque); iip_ret_int = 0; } while (0)
#define IIP_OPS_ETHERNET_HDR_CRAFT() do { iip_ret_int = dpdk_iip_ops_ethernet_hdr_craft(buf, dst_addr, proto_be, opaque); } while (0)
#define IIP_OPS_ETHERNET_ADDR_MATCH() do { iip_ret_bool = dpdk_iip_ops_ethernet_addr_match(buf, opaque); } while (0)
#define IIP_OPS_IPV4_ADDR_MATCH() do { iip_ret_bool = dpdk_iip_ops_ipv4_addr_match(ipv4_addr_be, opaque); } while (0)
#define IIP_OPS_NIC_FEATURE_OFFLOAD_TX_SCATTER_GATHER() do { iip_ret_bool = dpdk_iip_ops_nic_feature_offload_tx_scatter_gather(opaque); } while (0)
#define IIP_OPS_IPV4_RX_CHECKSUM() do { if (dpdk_iip_ops_nic_feature_offload_ipv4_rx_checksum(opaque)) { return dpdk_iip_ops_nic_offload_ipv4_rx_checksum(II_PB(pb_id).part_pkt[0].p) ? IIP_ERR_OK : IIP_ERR_INVALID_RX; } } while (0)
#define IIP_OPS_IPV4_TX_CHECKSUM() do { if (dpdk_iip_ops_nic_feature_offload_ipv4_tx_checksum(opaque)) { dpdk_iip_ops_nic_offload_ipv4_tx_checksum_mark(off, len, tx_pkt); return IIP_ERR_OK; } } while (0)
#define IIP_OPS_TCP_RX_CHECKSUM() do { if (dpdk_iip_ops_nic_feature_offload_tcp_rx_checksum(opaque)) { return dpdk_iip_ops_nic_offload_tcp_rx_checksum(II_PB(pb_id).part_pkt[0].p) ? IIP_ERR_OK : IIP_ERR_INVALID_RX; } } while (0)
#define IIP_OPS_UDP_RX_CHECKSUM() do { if (dpdk_iip_ops_nic_feature_offload_udp_rx_checksum(opaque)) { return dpdk_iip_ops_nic_offload_udp_rx_checksum(II_PB(pb_id).part_pkt[0].p) ? IIP_ERR_OK : IIP_ERR_INVALID_RX; } } while (0)
#define IIP_OPS_TCP_TX_SKIP_SW_CHECKSUM() do { iip_ret_bool = dpdk_iip_ops_nic_feature_offload_tcp_tx_checksum(opaque); } while (0)
#define IIP_OPS_UDP_TX_SKIP_SW_CHECKSUM() do { iip_ret_bool = dpdk_iip_ops_nic_feature_offload_udp_tx_checksum(opaque); } while (0)
#define II_HOOK_TX_IPV4_ETHERNET() \
	do { \
		if (proto == 6) { \
			if (dpdk_iip_ops_nic_feature_offload_tcp_tx_checksum(opaque)) \
				dpdk_iip_ops_nic_offload_tcp_tx_checksum_mark(tx_pkt); \
		} else if (proto == 17) { \
			if (dpdk_iip_ops_nic_feature_offload_udp_tx_checksum(opaque)) \
				dpdk_iip_ops_nic_offload_udp_tx_checksum_mark(tx_pkt); \
		} \
	} while (0)
#define II_HOOK_TX_IPV4_ETHERNET_ZERO_COPY() \
	do { \
		if (proto == 6) { \
			if (dpdk_iip_ops_nic_feature_offload_tcp_tx_checksum(opaque)) \
				dpdk_iip_ops_nic_offload_tcp_tx_checksum_mark(head_pkt); \
			if (dpdk_iip_ops_nic_feature_offload_tcp_tx_tso(opaque)) \
				dpdk_iip_ops_nic_offload_tcp_tx_tso_mark(II_IPV4_HDR_LEN_MINIMAL, hdr_len, payload_len, head_pkt); \
		} else if (proto == 17) { \
			if (dpdk_iip_ops_nic_feature_offload_udp_tx_checksum(opaque)) \
				dpdk_iip_ops_nic_offload_udp_tx_checksum_mark(head_pkt); \
			if (dpdk_iip_ops_nic_feature_offload_udp_tx_tso(opaque)) \
				dpdk_iip_ops_nic_offload_udp_tx_tso_mark(II_IPV4_HDR_LEN_MINIMAL, hdr_len, payload_len, head_pkt); \
		} \
	} while (0)

#endif
