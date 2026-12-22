/*
 * Copyright 2013-16 Board of Trustees of Stanford University
 * Copyright 2013-16 Ecole Polytechnique Federale Lausanne (EPFL)
 *
 * Permission is hereby granted, free of charge, to any person obtaining a copy
 * of this software and associated documentation files (the "Software"), to deal
 * in the Software without restriction, including without limitation the rights
 * to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
 * copies of the Software, and to permit persons to whom the Software is
 * furnished to do so, subject to the following conditions:
 *
 * The above copyright notice and this permission notice shall be included in
 * all copies or substantial portions of the Software.
 *
 * THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
 * IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
 * FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
 * AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
 * LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
 * OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN
 * THE SOFTWARE.
 */

/* For memmove and size_t */
#include <stdint.h>
#include <stdio.h>
#include <string.h>

/* For optind */
#include <unistd.h>

/* For struct sockaddr */
#include <sys/socket.h>

/* General DPDK includes */
#include <rte_config.h>
#include <rte_ethdev.h>
#include <rte_flow.h>
#include <rte_mbuf.h>
#include <rte_memory.h>
#include <rte_memzone.h>

/* Defines from IX override DPDK */
#undef likely
#undef unlikely

/* IX includes */
#include <ix/log.h>
#include <ix/dpdk.h>
#include <ix/cfg.h>
#include <ix/mem.h>
#include <ix/vm.h>
#include <ix/cpu.h>

struct rte_mempool *dpdk_pool;
uint64_t dpdk_tx_offloads[RTE_MAX_ETHPORTS];

#if !defined (NO_DUNE)
uint64_t dpdk_pool_iomap_offset;
uint64_t iomap_addr;
#endif

int rx_timestamp_offset;

// Global RSS key queried from hardware (up to 52 bytes for i40e)
#define RSS_KEY_MAX_LEN 52
uint8_t dpdk_rss_key[RSS_KEY_MAX_LEN];
uint32_t dpdk_rss_key_len = 0;

enum {
	DEV_DETACHED = 0,
	DEV_ATTACHED
};

/* The MTU the port is set up for, for datagrams of @mtu. */
#define DPDK_PORT_MTU(mtu) (RTE_ETHER_HDR_LEN + RTE_ETHER_CRC_LEN + (mtu))
/* Leave room for PMD header overhead without requiring scattered RX. */
#define DPDK_MBUF_SIZE(mtu) RTE_ALIGN_CEIL(DPDK_PORT_MTU(mtu) + 18 + RTE_PKTMBUF_HEADROOM, 1024)

// Default RSS key for initial configuration (MLX5 key)
// Actual key will be queried from hardware after device start
static uint8_t mlx5_rss_hash_default_key[] = {
	0x2c, 0xc6, 0x81, 0xd1,
	0x5b, 0xdb, 0xf4, 0xf7,
	0xfc, 0xa2, 0x83, 0x19,
	0xdb, 0x1a, 0x3e, 0x94,
	0x6b, 0x9e, 0x38, 0xd9,
	0x2c, 0x9c, 0x03, 0xd1,
	0xad, 0x99, 0x44, 0xa7,
	0xd9, 0x56, 0x3d, 0x59,
	0x06, 0x3c, 0x25, 0xf3,
	0xfc, 0x1f, 0xdc, 0x2a,
};


static struct rte_eth_conf port_conf = {
	.link_speeds    =   RTE_ETH_LINK_SPEED_AUTONEG,
	.rxmode = {
		.mq_mode	=	RTE_ETH_MQ_RX_RSS,
      		.mtu 		= 	DPDK_PORT_MTU(9000),
		.offloads	=	RTE_ETH_RX_OFFLOAD_CHECKSUM | RTE_ETH_RX_OFFLOAD_RSS_HASH,
	},
	.rx_adv_conf = {
		.rss_conf = {
			.rss_hf = 	RTE_ETH_RSS_IP | RTE_ETH_RSS_TCP |
                            RTE_ETH_RSS_UDP | RTE_ETH_RSS_L2_PAYLOAD,
			.rss_key_len = sizeof(mlx5_rss_hash_default_key),
			.rss_key = mlx5_rss_hash_default_key,
		},
	},
	.txmode = {
		.mq_mode = 		RTE_ETH_MQ_TX_NONE,
		.offloads	=	(RTE_ETH_TX_OFFLOAD_IPV4_CKSUM |
					 RTE_ETH_TX_OFFLOAD_UDP_CKSUM |
					 RTE_ETH_TX_OFFLOAD_TCP_CKSUM)
	},
};


/* Ends IX unless the queues of @port hold as many descriptors as configured, a
 * driver may round them, and the port merges no received segments (LRO). */
void dpdk_check_queues(int port, int rx_queue, int tx_queue)
{
	struct rte_eth_rxq_info rx;
	struct rte_eth_txq_info tx;
	int ret;

	if ((ret = rte_eth_rx_queue_info_get(port, rx_queue, &rx)) || (ret = rte_eth_tx_queue_info_get(port, tx_queue, &tx))) {
		if (ret != -ENOTSUP)
			panic("device %d: no ring information: %s (%d)\n", port, rte_strerror(-ret), ret);
		log_warn("device %d's driver does not report its rings: they are as configured, unchecked\n", port);
		return;
	}
	if (rx.nb_desc != CFG.rx_descriptor || tx.nb_desc != CFG.tx_descriptor)
		panic("device %d has rings of %d RX and %d TX descriptors, not %d and %d\n", port, rx.nb_desc, tx.nb_desc,
		      CFG.rx_descriptor, CFG.tx_descriptor);
	if (rx.conf.offloads & RTE_ETH_RX_OFFLOAD_TCP_LRO)
		panic("device %d merges received segments (LRO)\n", port);
}

int dpdk_init(void)
{
	int ret;
	uint16_t port_id;
	struct rte_eth_dev_info dev_info;
	/* -m stands for memory in MBs that DPDK will allocate. Must be enough
	 * to accommodate the pool_size defined below. */
	char cpu_id_str[128];
	char ether_id_str[128];
	int off = 0;

	char *argv[] = { "./ix", "-l", cpu_id_str, "-a", ether_id_str, "--iova-mode=pa" };

	/* pool_size sets an implicit limit on cores * NICs that DPDK allows */
	const long pool_size = CFG.packet_buffers;
	const int buffer_mtu = CFG.packet_buffers_given ? CFG.mtu : 9000;

	port_conf.rxmode.mtu = DPDK_PORT_MTU(buffer_mtu);
	CFG.packet_buffer_size = DPDK_MBUF_SIZE(buffer_mtu);

	/* We want to place DPDK in the desired NUMA node. Otherwise, its memory
	 * allocations will fail. */
	off += sprintf(cpu_id_str, "%d", CFG.cpu[0]);
	for (int i = 1; i < CFG.num_cpus; i++) {
		off += sprintf(cpu_id_str + off, ",%d", CFG.cpu[i]);
	}
	sprintf(ether_id_str, "%s", CFG.ethdev[0]);

	log_info("dpdk: given cores %s, given devices %s\n", cpu_id_str, CFG.ethdev[0]);

	optind = 0;
	ret = rte_eal_init(sizeof(argv) / sizeof(argv[0]), argv);
	if (ret < 0)
		return ret;

	eth_dev_count = rte_eth_dev_count_avail();

	if (eth_dev_count == 0) {
		panic("no available ethernet device\n");
	}


	RTE_ETH_FOREACH_DEV(port_id) {
		if ((ret = rte_eth_dev_info_get(port_id, &dev_info)) < 0) {
			panic("dpdk: fail to query device info of port %d due to %s (%d)", port_id, rte_strerror(-ret), -ret);
		}

		rte_eth_macaddr_get(0, (struct rte_ether_addr*) &CFG.mac);

		log_info("use device %02X:%02X:%02X:%02X:%02X:%02X (driver: %s), max MTU: %d, max RX queues: %d, max TX queues: %d\n", CFG.mac.addr[0], CFG.mac.addr[1], CFG.mac.addr[2], CFG.mac.addr[3], CFG.mac.addr[4], CFG.mac.addr[5], dev_info.driver_name, dev_info.max_mtu, dev_info.max_rx_queues, dev_info.max_tx_queues);

		port_conf.rx_adv_conf.rss_conf.rss_hf &= dev_info.flow_type_rss_offloads;
		port_conf.rxmode.offloads &= dev_info.rx_offload_capa;
		port_conf.txmode.offloads &= dev_info.tx_offload_capa;

		// Adjust RSS key length to match what the NIC expects.
		// MLX5 expects 40 bytes (matches our default key), but other drivers
		// (e.g. ICE) may require a different length. Let those drivers use
		// their own default key by passing NULL.
		if (dev_info.hash_key_size > 0 &&
		    dev_info.hash_key_size != sizeof(mlx5_rss_hash_default_key)) {
			port_conf.rx_adv_conf.rss_conf.rss_key = NULL;
			port_conf.rx_adv_conf.rss_conf.rss_key_len = 0;
		} else {
			port_conf.rx_adv_conf.rss_conf.rss_key = mlx5_rss_hash_default_key;
			port_conf.rx_adv_conf.rss_conf.rss_key_len = sizeof(mlx5_rss_hash_default_key);
		}

		if (strcmp("net_ena", dev_info.driver_name) == 0) {
			port_conf.rx_adv_conf.rss_conf.rss_hf = 0;
		}

		if ((ret = rte_eth_dev_configure(port_id, CFG.num_cpus,  CFG.num_cpus, &port_conf)) < 0) {
			panic("dpdk: fail to configure ethernet device %d (driver: %s), rx queue: %d, tx_queue: %d due to %s (%d)", port_id, dev_info.driver_name, CFG.num_cpus, CFG.num_cpus, rte_strerror(-ret), -ret);
		}
		dpdk_tx_offloads[port_id] = port_conf.txmode.offloads;
	}

	if ((runners_mempool = rte_mempool_create("cpu_runners", MAX_RUNNERS, sizeof(struct cpu_runner), 32, 0, NULL, NULL, NULL, NULL, -1, 0)) == NULL) {
		panic("fail to create cpu_runners mempool due to %s", rte_strerror(rte_errno));
	}

	rte_mbuf_dyn_rx_timestamp_register(&rx_timestamp_offset, NULL);

	size_t num_pages = (CFG.packet_buffer_size * pool_size + PGSIZE_2MB - 1) / PGSIZE_2MB;

	log_info("require %.3lf GB memory for packet buffers\n", (double) num_pages * PGSIZE_2MB / (1024 * 1024 * 1024));

	const struct rte_memzone* zone = rte_memzone_reserve_aligned("pktmbuf_zone_reserved", num_pages * PGSIZE_2MB, rte_socket_id(), RTE_MEMZONE_1GB | RTE_MEMZONE_SIZE_HINT_ONLY | RTE_MEMZONE_IOVA_CONTIG, 1 << 21);

	if (zone == NULL) {
		panic("dpdk: no %zu contiguous bytes for %ld packet buffers of %d bytes: %s\n", num_pages * PGSIZE_2MB,
		      pool_size, CFG.packet_buffer_size, rte_strerror(rte_errno));
	}

	log_warn("dpdk: create a zone start from %lx to %lx (length: %ld [%lx]), require %ld\n", zone->addr, (uint64_t) zone->addr + zone->len, zone->len, zone->len,  CFG.packet_buffer_size * pool_size);
	log_warn("dpdk: create a zone addr: %lx, iova: %lx\n", zone->addr, zone->iova);

#if !defined (NO_DUNE)
	iomap_addr = (uint64_t) vm_map_to_user(zone->addr, num_pages, PGSIZE_2MB, VM_PERM_R);
	dpdk_pool_iomap_offset = (uintptr_t) iomap_addr - (uintptr_t) zone->addr;

	log_info("map buffer %lx to userspace %lx, offset: %lx\n", zone->addr, iomap_addr, dpdk_pool_iomap_offset);
#endif

	struct rte_pktmbuf_extmem extmem;
	extmem.buf_ptr = zone->addr;
	extmem.buf_len = zone->len;
	extmem.buf_iova = zone->iova;
	extmem.elt_size = CFG.packet_buffer_size;

	dpdk_pool = rte_pktmbuf_pool_create_extbuf("mempool", pool_size, 512, sizeof(struct mbuf_priv), CFG.packet_buffer_size, rte_socket_id(), &extmem, 1);

	if (dpdk_pool == NULL)
		panic("Cannot create DPDK pool\n");

	return 0;
}
