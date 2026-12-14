/*
 * SIMULATION: hardware-free regression test for 32 MiB per-connection
 * buffers. It drives the real tas/slow/nicif.c (nicif_init,
 * nicif_connection_add) and tas/slow/packetmem.c against an in-memory
 * flextcp_pl_mem and a small backing buffer for the admin queues. The
 * connection buffers are only packet-memory offsets and are never touched.
 * No DPDK EAL, NIC, fast path or running TAS daemon is involved.
 *
 * A 32 MiB (2^25) buffer length must read back unchanged from the flow
 * state the slow path writes for the fast path; a 24-bit rx_len/tx_len
 * stores it as 0. The real tas/config.c must refuse a buffer length that
 * does not fit the flow state's 28-bit fields.
 */

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include <tas.h>
#include <tas_memif.h>
#include <utils.h>
#include "../../tas/slow/internal.h"
#include "../testutils.h"

#define BUF_LEN   (32u * 1024 * 1024)
#define NUM_CONNS 64
#define ADMIN_LEN (1024 * 1024)

struct configuration config;
void *tas_shm;
struct flextcp_pl_mem *fp_state;
struct flexnic_info *tas_info;

/* Referenced by nicif_tx_send() and nicif_connection_retransmit(), which
 * this test never runs. */
void notify_fastpath_core(unsigned core)
{
  test_error("notify_fastpath_core called");
}

/* Packet handlers referenced by nicif_poll(), which this test never runs. */
void arp_packet(const void *pkt, uint16_t len)
{
  test_error("arp_packet called");
}

int tcp_packet(const void *pkt, uint16_t len, uint32_t fn_core,
    uint16_t flow_group)
{
  test_error("tcp_packet called");
}

void kni_packet(const void *pkt, uint16_t len)
{
  test_error("kni_packet called");
}

/* config_parse() (tas/config.c) on one option; 0 if accepted */
static int parse_opt(const char *opt, struct configuration *c)
{
  char *argv[] = { "tas", (char *) opt, NULL };

  optind = 0;
  return config_parse(c, 2, argv);
}

static void test_config(void)
{
  static struct configuration c;

  test_assert("32 MiB rx buffer accepted",
      parse_opt("--tcp-rxbuf-len=33554432", &c) == 0 &&
      c.tcp_rxbuf_len == BUF_LEN);
  test_assert("32 MiB tx buffer accepted",
      parse_opt("--tcp-txbuf-len=33554432", &c) == 0 &&
      c.tcp_txbuf_len == BUF_LEN);
  test_assert("2^28 - 1 rx buffer accepted",
      parse_opt("--tcp-rxbuf-len=268435455", &c) == 0);
  test_assert("2^28 - 1 tx buffer accepted",
      parse_opt("--tcp-txbuf-len=268435455", &c) == 0);
  test_assert("2^28 rx buffer refused",
      parse_opt("--tcp-rxbuf-len=268435456", &c) != 0);
  test_assert("2^28 tx buffer refused",
      parse_opt("--tcp-txbuf-len=268435456", &c) != 0);
}

int main(void)
{
  static struct flexnic_info info;
  struct flextcp_pl_flowst *fs;
  uintptr_t off_rx[NUM_CONNS], off_tx[NUM_CONNS], off_extra;
  struct packetmem_handle *h_rx, *h_tx, *h_extra;
  uint32_t f_id, i;

  test_config();

  test_assert("flow state memory fits the internal memory",
      sizeof(struct flextcp_pl_mem) <= FLEXNIC_INTERNAL_MEM_SIZE);

  config.nic_rx_len = 4;
  config.nic_tx_len = 4;
  config.tcp_rxbuf_len = BUF_LEN;
  config.tcp_txbuf_len = BUF_LEN;

  /* the admin queues come first, then exactly NUM_CONNS rx/tx pairs */
  info.flags = FLEXNIC_FLAG_READY;
  info.cores_num = 1;
  info.dma_mem_size = ADMIN_LEN + 2ULL * NUM_CONNS * BUF_LEN;
  tas_info = &info;
  tas_shm = test_zalloc(ADMIN_LEN);
  fp_state = test_zalloc(sizeof(*fp_state));

  test_assert("nicif_init", nicif_init() == 0);

  for (i = 0; i < NUM_CONNS; i++) {
    /* as conn_alloc (tas/slow/tcp.c) */
    test_assert("rx buffer alloc",
        packetmem_alloc(config.tcp_rxbuf_len, &off_rx[i], &h_rx) == 0);
    test_assert("tx buffer alloc",
        packetmem_alloc(config.tcp_txbuf_len, &off_tx[i], &h_tx) == 0);
    test_assert("rx buffer 64-byte aligned (flag bits)",
        (off_rx[i] & ~FLEXNIC_PL_FLOWST_RX_MASK) == 0);
    test_assert("rx buffer inside dma memory",
        off_rx[i] + BUF_LEN <= info.dma_mem_size);
    test_assert("tx buffer inside dma memory",
        off_tx[i] + BUF_LEN <= info.dma_mem_size);
    test_assert("rx/tx buffers disjoint",
        off_rx[i] + BUF_LEN <= off_tx[i] || off_tx[i] + BUF_LEN <= off_rx[i]);
    if (i > 0) {
      test_assert("buffers disjoint from the previous connection's",
          off_rx[i] >= off_tx[i - 1] + BUF_LEN);
    }

    /* rx scale 10: the smallest shift with 32 MiB >> shift <= 0xFFFF */
    test_assert("nicif_connection_add",
        nicif_connection_add(0, 0x020000000001ULL, 0x0a000001, 9000 + i,
          0x0a000002, 40000, off_rx[i], config.tcp_rxbuf_len, 10,
          off_tx[i], config.tcp_txbuf_len, 9, 1000, 2000, i, 0, 0, 0, 0,
          &f_id) == 0);

    fs = &fp_state->flowst[f_id];
    test_assert("rx_len round-trips", fs->rx_len == BUF_LEN);
    test_assert("tx_len round-trips", fs->tx_len == BUF_LEN);
    test_assert("rx_avail is the whole buffer", fs->rx_avail == BUF_LEN);
    test_assert("rx_scale round-trips", fs->rx_scale == 10);
    test_assert("tx_scale round-trips", fs->tx_scale == 9);
    test_assert("rx base round-trips",
        (fs->rx_base_sp & FLEXNIC_PL_FLOWST_RX_MASK) == off_rx[i]);
    test_assert("tx base round-trips", fs->tx_base == off_tx[i]);

    /* the advertised window (fast_flows.c flow_tx_segment, flow_tx_ack) is
     * not clamped and scales back to the whole buffer */
    test_assert("advertised window unclamped",
        MIN(0xFFFF, fs->rx_avail >> fs->rx_scale) == BUF_LEN >> 10);
    test_assert("advertised window covers the buffer",
        ((fs->rx_avail >> fs->rx_scale) << fs->rx_scale) == BUF_LEN);
  }

  test_assert("dma memory exhausted after NUM_CONNS pairs",
      packetmem_alloc(config.tcp_rxbuf_len, &off_extra, &h_extra) != 0);

  printf("flowst_len: %u connections with %u-byte rx/tx buffers\n",
      NUM_CONNS, BUF_LEN);
  return 0;
}
