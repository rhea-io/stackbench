/*
 * Copyright (c) 2025-2026 Minhu Wang
 * SPDX-License-Identifier: MIT
 *
 * For LD_PRELOAD: a stack that starts DPDK gets one port on a TAP device
 * instead of the server's card, and the kernel is its peer, 10.0.0.2/24. No
 * PCI device is looked at and no hugepage taken. DPDK's own TAP driver takes
 * real-time signals for its receive queue: they would wake threads that wait,
 * which is what seastar_stop.py checks.
 */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <dlfcn.h>
#include <fcntl.h>
#include <linux/if.h>
#include <linux/if_tun.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <unistd.h>

#include <ethdev_driver.h>
#include <rte_ether.h>
#include <rte_mbuf.h>

static int tap, queue; /* ethdev needs the queue's address alone */
static struct rte_eth_dev *eth;
static struct rte_mempool *rx_pool;
static struct rte_driver driver = { .name = "net_stop" };
static struct rte_device device = { .name = "stop0", .driver = &driver, .numa_node = SOCKET_ID_ANY };
static struct rte_ether_addr mac = { .addr_bytes = { 2, 0, 0, 0, 0, 1 } };

static int nothing(struct rte_eth_dev *dev)
{
	(void)dev;
	return 0;
}

static int infos_get(struct rte_eth_dev *dev, struct rte_eth_dev_info *info)
{
	(void)dev;
	info->max_rx_queues = info->max_tx_queues = info->max_mac_addrs = 1;
	info->min_mtu = RTE_ETHER_MIN_MTU;
	info->max_mtu = RTE_ETHER_MTU;
	info->max_rx_pktlen = RTE_ETHER_MAX_LEN;
	return 0;
}

static int link_update(struct rte_eth_dev *dev, int wait)
{
	(void)wait;
	dev->data->dev_link.link_speed = RTE_ETH_SPEED_NUM_100G;
	dev->data->dev_link.link_duplex = RTE_ETH_LINK_FULL_DUPLEX;
	dev->data->dev_link.link_status = RTE_ETH_LINK_UP;
	return 0;
}

static int stats_get(struct rte_eth_dev *dev, struct rte_eth_stats *stats, struct eth_queue_stats *queues)
{
	(void)dev, (void)stats, (void)queues;
	return 0;
}

static int rx_queue_setup(struct rte_eth_dev *dev, uint16_t id, uint16_t descriptors, unsigned int socket,
			  const struct rte_eth_rxconf *conf, struct rte_mempool *pool)
{
	(void)descriptors, (void)socket, (void)conf;
	rx_pool = pool;
	dev->data->rx_queues[id] = &queue;
	return 0;
}

static int tx_queue_setup(struct rte_eth_dev *dev, uint16_t id, uint16_t descriptors, unsigned int socket,
			  const struct rte_eth_txconf *conf)
{
	(void)descriptors, (void)socket, (void)conf;
	dev->data->tx_queues[id] = &queue;
	return 0;
}

static const struct eth_dev_ops ops = {
	.dev_configure = nothing, .dev_start = nothing, .dev_stop = nothing, .dev_close = nothing,
	.dev_infos_get = infos_get, .link_update = link_update, .stats_get = stats_get,
	.rx_queue_setup = rx_queue_setup, .tx_queue_setup = tx_queue_setup,
};

static uint16_t transmit(void *unused, struct rte_mbuf **packets, uint16_t n)
{
	static uint8_t frame[RTE_ETHER_MAX_LEN];

	(void)unused;
	for (uint16_t i = 0; i < n; i++) {
		const uint32_t len = rte_pktmbuf_pkt_len(packets[i]);
		const void *data = len <= sizeof(frame) ? rte_pktmbuf_read(packets[i], 0, len, frame) : NULL;

		/* a full TAP device drops, as a wire does */
		if (!data || (write(tap, data, len) < 0 && errno != EAGAIN))
			perror("tap_port: transmit");
		rte_pktmbuf_free(packets[i]);
	}
	return n;
}

static uint16_t receive(void *unused, struct rte_mbuf **packets, uint16_t n)
{
	uint16_t got = 0;

	(void)unused;
	while (got < n) {
		struct rte_mbuf *m = rte_pktmbuf_alloc(rx_pool);
		ssize_t len = m ? read(tap, rte_pktmbuf_mtod(m, void *), rte_pktmbuf_tailroom(m)) : -1;

		if (len <= 0) {
			rte_pktmbuf_free(m);
			break;
		}
		rte_pktmbuf_append(m, (uint16_t)len);
		m->port = eth->data->port_id;
		packets[got++] = m;
	}
	return got;
}

static int tap_open(void)
{
	struct ifreq r = { .ifr_flags = IFF_TAP | IFF_NO_PI };
	struct sockaddr_in *address = (struct sockaddr_in *)&r.ifr_addr;
	int s = socket(AF_INET, SOCK_DGRAM, 0);

	strcpy(r.ifr_name, "tap0");
	tap = open("/dev/net/tun", O_RDWR | O_NONBLOCK | O_CLOEXEC);
	if (tap < 0 || s < 0 || ioctl(tap, TUNSETIFF, &r))
		return -1;
	address->sin_family = AF_INET;
	address->sin_addr.s_addr = inet_addr("10.0.0.2");
	if (ioctl(s, SIOCSIFADDR, &r))
		return -1;
	address->sin_addr.s_addr = inet_addr("255.255.255.0");
	if (ioctl(s, SIOCSIFNETMASK, &r))
		return -1;
	r.ifr_flags = IFF_UP | IFF_RUNNING;
	if (ioctl(s, SIOCSIFFLAGS, &r))
		return -1;
	return close(s);
}

int rte_eal_init(int argc, char **argv)
{
	static char *more[] = { "--no-pci", "--no-huge", "-m", "256", "--no-shconf", "--no-telemetry" };
	const int extra = sizeof(more) / sizeof(*more);
	int (*real)(int, char **) = (int (*)(int, char **))dlsym(RTLD_NEXT, "rte_eal_init");
	char **all = calloc((size_t)(argc + extra + 1), sizeof(*all));
	int ret;

	if (!real || !all)
		return -1;
	memcpy(all, argv, (size_t)argc * sizeof(*all));
	memcpy(all + argc, more, sizeof(more));
	ret = real(argc + extra, all);
	if (ret < 0)
		return ret;
	if (tap_open()) {
		perror("tap_port: tap0");
		return -1;
	}
	eth = rte_eth_dev_allocate(device.name);
	if (!eth || eth->data->port_id)
		return -1;
	eth->data->mac_addrs = &mac;
	eth->data->numa_node = SOCKET_ID_ANY;
	eth->device = &device;
	eth->dev_ops = &ops;
	eth->rx_pkt_burst = receive;
	eth->tx_pkt_burst = transmit;
	rte_eth_dev_probing_finish(eth);
	return ret;
}
