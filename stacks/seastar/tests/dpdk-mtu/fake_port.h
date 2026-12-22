/*
 * An in-process ethdev port for dpdk_mtu_test.cc and its users: what it
 * transmits loops back to its receive queue, so the native stack on top of it
 * talks to itself.
 */
#pragma once

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* TCP segments with payload the port transmitted, in order, up to this many. */
#define FAKE_PORT_TX_SEGMENTS 4096

struct fake_port_segment {
    uint16_t dst_port;
    uint32_t payload;
    uint16_t mbufs; /* the transmitted mbuf chain's nb_segs */
};

struct fake_port_record {
    /* rte_eth_dev_configure(): ethdev's rxmode.mtu (0 resolved) and offloads. */
    uint32_t configured_mtu;
    int scatter;
    /* rte_eth_rx_queue_setup(): ring size and the pool's mbuf data room. */
    uint16_t rx_desc;
    uint16_t rx_data_room;
    /* rte_eth_tx_queue_setup(): ring size. */
    uint16_t tx_desc;
    /* Wire: TCP segments sent and the mbuf chains handed to receive. */
    uint32_t syn_count;
    uint32_t syn_mss_min;
    uint32_t syn_mss_max;
    /* SYNs' window scale options: count, smallest and largest shift. */
    uint32_t syn_wscale_count;
    uint8_t syn_wscale_min;
    uint8_t syn_wscale_max;
    /* Non-SYN segments: the largest window field and those advertising 0. */
    uint16_t max_window;
    uint64_t zero_windows;
    /* Payload bytes past the highest sequence sent so far, so without
     * retransmissions: what a single sending connection delivered. */
    uint64_t new_payload;
    uint32_t payload_end;
    uint32_t max_tcp_payload;
    uint16_t max_rx_segs;
    uint32_t tx_segment_count; /* past FAKE_PORT_TX_SEGMENTS: not logged */
    struct fake_port_segment tx_segments[FAKE_PORT_TX_SEGMENTS];
    /* Drops; each one is a failure. */
    uint64_t tx_over_mtu;    /* frame longer than the port's MTU */
    uint64_t rx_over_buffer; /* frame longer than one mbuf without RX scatter */
    uint64_t rx_no_mbuf;
    uint64_t loop_full;
    uint64_t filtered; /* by fake_port_set_filter()'s filter */
};

/* Allocates the port after rte_eal_init(); returns its port id or -1. Its
 * driver is named <driver>: Seastar takes the mlx5 receive path for a name
 * containing "mlx5" (fake_mlx5.c stubs the calls that need the device). */
int fake_port_create(const char* driver);
const struct fake_port_record* fake_port_record(void);

/* Before rte_eal_init(): the port offers TCP segmentation (TSO) and the
 * checksums it needs, and does them as a NIC would. */
void fake_port_enable_tso(void);

/* A lossy wire: every transmitted frame passes the filter after it was
 * recorded and before it loops back. The filter may rewrite the frame, and
 * returns nonzero to drop it. NULL (the default) passes everything. */
typedef int (*fake_port_filter)(uint8_t* frame, uint32_t len);
void fake_port_set_filter(fake_port_filter filter);

/* The port receives this frame from the wire. */
void fake_port_receive(const void* frame, uint32_t len);

#ifdef __cplusplus
}
#endif
