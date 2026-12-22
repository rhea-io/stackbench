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

/*
 * cfg.h - configuration parameters
 */

#pragma once

#include <ix/types.h>
#include <net/ethernet.h>


#define CFG_MAX_PORTS    			16
#define CFG_MAX_CPU     			256
#define CFG_MAX_ETHDEV   			16
#define CFG_DEFAULT_SEND_BUFFER 	262144
#define CFG_DEFAULT_RECV_BUFFER 	262144
#define CFG_DEFAULT_MTU				1500
#define CFG_DEFAULT_RX_DESCRIPTOR	1024
#define CFG_DEFAULT_TX_DESCRIPTOR	1024
#define CFG_DEFAULT_MAXIMUM_FLOW	2048
#define CFG_DEFAULT_PACKET_BUFFERS	(92 * 1024)
#define CFG_DEFAULT_PBUFS		(256 * 1024)
#define CFG_DEFAULT_TCP_SEGS		(256 * 1024)
#define CFG_DEFAULT_SOCK_BUFS		(128 * 1024)

struct cfg_ip_addr {
	uint32_t addr;
};
struct cfg_arp_entry {
	struct cfg_ip_addr addr;
	struct eth_addr mac;
};

struct cfg_parameters {
	struct cfg_ip_addr host_addr;
	struct cfg_ip_addr broadcast_addr;
	struct cfg_ip_addr gateway_addr;
	uint32_t mask;

	struct eth_addr mac;

	int num_cpus;
	int cpu[CFG_MAX_CPU];

	int num_ethdev;
	char ethdev[CFG_MAX_ETHDEV][128];

	char loader_path[256];

	int send_buffer;
	int recv_buffer;

	int mtu;
	int rx_descriptor;
	int tx_descriptor;

	int maximum_flow;

	/* The packet pool and the pools behind it (dp/core/cfg.c check_pools()).
	 * Where the configuration names packet_buffers, a buffer holds a frame of
	 * mtu and the batched events one of each; else one of 9000 bytes. */
	int packet_buffers;
	bool packet_buffers_given;
	int packet_buffer_size;	/* set by dpdk_init() */
	int pbufs;
	int tcp_segs;
	int sock_bufs;

	int timestamp;

	struct cfg_arp_entry arp_config_table[16];
	int static_arp_entries;

	struct cfg_ip_addr target_hint_addr;
	int target_hint_port;
	int target_hint_core;
	int target_hint_flow;
	char target_hint_rss[16];
};

extern struct cfg_parameters CFG;

extern int eth_dev_count;


extern int cfg_init(int argc, char *argv[], int *args_parsed);
