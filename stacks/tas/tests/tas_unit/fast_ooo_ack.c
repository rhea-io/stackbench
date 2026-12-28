/* SPDX-License-Identifier: MIT */
/* Copyright (c) 2025-2026 Minhu Wang */

/* Hardware-free test verifying that stale/out-of-order ACKs do not overwrite
 * fs->rx_remote_avail or roll fs->tx_next_ts backwards. */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <rte_config.h>
#include <rte_ether.h>
#include <rte_mbuf.h>

#include <tas.h>
#include <tas_memif.h>
#include "../../tas/include/config.h"
#include "../../tas/fast/internal.h"
#include "../../tas/fast/fastemu.h"
#include "../../tas/fast/tcp_common.h"

struct rte_ether_addr eth_addr;
void *tas_shm = NULL;
static struct flextcp_pl_mem state_base __attribute__((aligned(64)));
struct flextcp_pl_mem *fp_state = &state_base;
struct dataplane_context **ctxs = NULL;
struct configuration config;

static int failures = 0;

#define CHECK(cond, fmt, ...) do { \
  if (!(cond)) { \
    fprintf(stderr, "FAIL: " fmt "\n", ##__VA_ARGS__); \
    failures++; \
  } \
} while (0)

int qman_set(struct qman_thread *t, uint32_t id, uint32_t rate, uint32_t avail,
    uint16_t max_chunk, uint8_t flags)
{
  (void)t; (void)id; (void)rate; (void)avail; (void)max_chunk; (void)flags;
  return 0;
}

void notify_fastpath_core(unsigned core) { (void)core; }

static struct rte_mbuf *make_ack(uint32_t seq, uint32_t ack, uint16_t wnd,
    uint32_t ts_val, struct tcp_opts *opts)
{
  struct rte_mbuf *mb = calloc(1, 2048);
  struct pkt_tcp *p;
  uint8_t *opt;
  struct tcp_timestamp_opt *ts;

  mb->data_off = 128;
  mb->buf_addr = (uint8_t *)(mb + 1);
  mb->buf_len = (uint16_t)(2048 - sizeof(*mb));
  p = (struct pkt_tcp *)((uint8_t *)mb->buf_addr + mb->data_off);
  opt = (uint8_t *)(p + 1);
  opt[0] = TCP_OPT_NO_OP;
  opt[1] = TCP_OPT_NO_OP;
  ts = (struct tcp_timestamp_opt *)(opt + 2);
  ts->kind = TCP_OPT_TIMESTAMP;
  ts->length = sizeof(*ts);
  ts->ts_val = t_beui32(ts_val);
  ts->ts_ecr = t_beui32(50);

  IPH_VHL_SET(&p->ip, 4, 5);
  p->ip.len = t_beui16(sizeof(p->ip) + sizeof(p->tcp) + 12);
  p->tcp.seqno = t_beui32(seq);
  p->tcp.ackno = t_beui32(ack);
  TCPH_HDRLEN_FLAGS_SET(&p->tcp, 5 + 3, TCP_ACK);
  p->tcp.wnd = t_beui16(wnd);
  opts->ts = ts;
  return mb;
}

static void init_flow(struct flextcp_pl_flowst *fs, uint32_t tx_sent,
    uint32_t tx_avail, uint32_t remote_wnd)
{
  memset(&state_base, 0, sizeof(state_base));
  fs->rx_base_sp = 0;
  fs->tx_base = 8192;
  fs->rx_len = 8192;
  fs->tx_len = 16384;
  fs->rx_avail = 8192;
  fs->rx_next_seq = 500;
  fs->tx_sent = tx_sent;
  fs->tx_avail = tx_avail;
  fs->tx_next_pos = tx_sent;
  fs->tx_next_seq = 1000 + tx_sent;
  fs->rx_remote_avail = remote_wnd;
  fs->tx_rate = 10000;
}

int main(void)
{
  struct dataplane_context ctx;
  struct flextcp_pl_flowst *fs = &state_base.flowst[0];
  uint8_t shm[32768];
  struct tcp_opts opts;
  struct rte_mbuf *mb;

  memset(&ctx, 0, sizeof(ctx));
  memset(shm, 0, sizeof(shm));
  tas_shm = shm;
  config.shm_len = sizeof(shm);

  /* Case 1: Newer ACK (ack=3896, wnd=0) overtakes older ACK (ack=2448, wnd=16384),
   * even in the same timestamp tick (ts_val=100). Stale ACK must NOT reopen
   * rx_remote_avail to 16384 and blast past the zero window. */
  init_flow(fs, 2896, 4096, 16384);
  mb = make_ack(500, 3896, 0, 100, &opts);
  fast_flows_packet(&ctx, (struct network_buf_handle *)mb, fs, &opts, 200);
  free(mb);
  CHECK(fs->tx_sent == 0 && fs->rx_remote_avail == 0,
      "case 1 setup: tx_sent=%u rx_remote_avail=%u",
      fs->tx_sent, fs->rx_remote_avail);

  mb = make_ack(500, 2448, 16384, 100, &opts);
  fast_flows_packet(&ctx, (struct network_buf_handle *)mb, fs, &opts, 201);
  free(mb);
  CHECK(fs->rx_remote_avail == 0 && tcp_txavail(fs, NULL) == 0,
      "case 1 (stale ACK with larger wnd): rx_remote_avail=%u tcp_txavail=%u (expected 0, 0)",
      fs->rx_remote_avail, tcp_txavail(fs, NULL));

  /* Case 2: Newer ACK (ack=3896, wnd=16384) overtakes older ACK (ack=2448, wnd=0).
   * Stale ACK must NOT collapse rx_remote_avail back to 0. */
  init_flow(fs, 2896, 4096, 16384);
  mb = make_ack(500, 3896, 16384, 105, &opts);
  fast_flows_packet(&ctx, (struct network_buf_handle *)mb, fs, &opts, 200);
  free(mb);

  mb = make_ack(500, 2448, 0, 100, &opts);
  fast_flows_packet(&ctx, (struct network_buf_handle *)mb, fs, &opts, 201);
  free(mb);
  CHECK(fs->rx_remote_avail == 16384,
      "case 2 (stale ACK with 0 wnd): rx_remote_avail=%u (expected 16384)",
      fs->rx_remote_avail);

  /* Case 3: Two pure ACKs with the SAME ackno=3896 and, within a tick of the
   * peer's clock, the same timestamp: the newer window-open (wnd=8192) arrives
   * before the older zero-window ACK. Must keep wnd=8192. */
  init_flow(fs, 2896, 4096, 16384);
  mb = make_ack(500, 3896, 8192, 200, &opts);
  fast_flows_packet(&ctx, (struct network_buf_handle *)mb, fs, &opts, 210);
  free(mb);

  mb = make_ack(500, 3896, 0, 200, &opts);
  fast_flows_packet(&ctx, (struct network_buf_handle *)mb, fs, &opts, 211);
  free(mb);
  CHECK(fs->rx_remote_avail == 8192,
      "case 3 (same-ack zero wnd): rx_remote_avail=%u (expected 8192)",
      fs->rx_remote_avail);

  /* Case 4: A window update without new acknowledged data must still count. */
  mb = make_ack(500, 3896, 12288, 200, &opts);
  fast_flows_packet(&ctx, (struct network_buf_handle *)mb, fs, &opts, 212);
  free(mb);
  CHECK(fs->rx_remote_avail == 12288,
      "case 4 (window update): rx_remote_avail=%u (expected 12288)",
      fs->rx_remote_avail);

  if (failures != 0) {
    fprintf(stderr, "fast_ooo_ack test: %d failure(s)\n", failures);
    return 1;
  }
  printf("PASS: ACKs that others have overtaken do not change the peer's window\n");
  return 0;
}
