/* SPDX-License-Identifier: MIT */
/* Copyright (c) 2025-2026 Minhu Wang */

/* Hardware-free test verifying that flow_reset_retransmit() does not add
 * tx_sent to rx_remote_avail (which inflated the peer window and defeated F1).
 * Links the real fast_flows.c and cc.c. */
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
#include "../../tas/slow/internal.h"
#undef INTERNAL_H_
#include "../../tas/fast/internal.h"
#include "../../tas/fast/fastemu.h"
#include "../../tas/fast/tcp_common.h"

struct rte_ether_addr eth_addr;
void *tas_shm = NULL;
static struct flextcp_pl_mem state_base __attribute__((aligned(64)));
struct flextcp_pl_mem *fp_state = &state_base;
struct dataplane_context **ctxs = NULL;
struct configuration config;
struct kernel_statistics kstats;
uint32_t cur_ts = 1000;
#ifdef STACKBENCH_USEFUL_CPU
unsigned slow_handled;
#endif

static struct dataplane_context g_ctx;
static uint32_t qman_add_total = 0;
static int cc_rexmit_triggers = 0;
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
  (void)t; (void)id; (void)rate; (void)max_chunk;
  if (flags & QMAN_ADD_AVAIL) {
    qman_add_total += avail;
  }
  return 0;
}

void notify_fastpath_core(unsigned core) { (void)core; }

int nicif_connection_stats(uint32_t f_id, struct nicif_connection_stats *s)
{
  struct flextcp_pl_flowst *fs = &state_base.flowst[f_id];
  s->c_drops = fs->cnt_tx_drops;
  s->c_acks = fs->cnt_rx_acks;
  s->c_ackb = fs->cnt_rx_ack_bytes;
  s->c_ecnb = fs->cnt_rx_ecn_bytes;
  s->txp = fs->tx_sent != 0;
  s->rtt = fs->rtt_est;
  return 0;
}

int nicif_connection_setrate(uint32_t f_id, uint32_t rate)
{
  state_base.flowst[f_id].tx_rate = rate;
  return 0;
}

static void retransmit(uint32_t f_id)
{
#ifdef NETSTACKBENCH_FIXED
  static struct {
    struct rte_mbuf mb;
    uint8_t data[2048];
  } probe;
  probe.mb.buf_addr = probe.data;
  fast_flows_retransmit(&g_ctx, f_id, (struct network_buf_handle *)&probe.mb,
      cur_ts);
#else
  fast_flows_retransmit(&g_ctx, f_id);
#endif
}

int nicif_connection_retransmit(uint32_t f_id, uint16_t flow_group)
{
  (void)flow_group;
  cc_rexmit_triggers++;
  retransmit(f_id);
  return 0;
}

static struct rte_mbuf *make_mbuf(void)
{
  struct rte_mbuf *mb = calloc(1, 2048);
  mb->data_off = 0;
  mb->buf_addr = (uint8_t *)(mb + 1);
  mb->buf_len = (uint16_t)(2048 - sizeof(*mb));
  return mb;
}

static struct rte_mbuf *make_ack(uint32_t seq, uint32_t ack, uint16_t wnd,
    struct tcp_opts *opts)
{
  struct rte_mbuf *mb = make_mbuf();
  struct pkt_tcp *p = (struct pkt_tcp *)mb->buf_addr;
  uint8_t *opt = (uint8_t *)(p + 1);
  struct tcp_timestamp_opt *ts = (struct tcp_timestamp_opt *)(opt + 2);

  opt[0] = TCP_OPT_NO_OP;
  opt[1] = TCP_OPT_NO_OP;
  ts->kind = TCP_OPT_TIMESTAMP;
  ts->length = sizeof(*ts);
  ts->ts_val = t_beui32(100);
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

static void init_flow(struct flextcp_pl_flowst *fs, uint32_t tx_avail,
    uint32_t tx_sent, uint32_t rx_remote_avail)
{
  memset(&state_base, 0, sizeof(state_base));
  memset(&g_ctx, 0, sizeof(g_ctx));
  qman_add_total = 0;
  fs->rx_base_sp = 0;
  fs->tx_base = 8192;
  fs->rx_len = 8192;
  fs->tx_len = 16384;
  fs->rx_avail = 8192;
  fs->rx_next_seq = 500;
  fs->tx_avail = tx_avail;
  fs->tx_sent = tx_sent;
  fs->tx_next_pos = tx_sent;
  fs->tx_next_seq = 1000 + tx_sent;
  fs->rx_remote_avail = rx_remote_avail;
  fs->tx_rate = 10000;
  fs->rtt_est = 50;
}

int main(void)
{
  struct flextcp_pl_flowst *fs = &state_base.flowst[0];
  struct connection conn;
  uint8_t shm[32768];
  struct rte_mbuf *mb_tx = make_mbuf();

  memset(shm, 0, sizeof(shm));
  tas_shm = shm;
  memset(&config, 0, sizeof(config));
  config.shm_len = sizeof(shm);
  config.tcp_rtt_init = 50;
  config.tcp_link_bw = 25;
  config.cc_algorithm = CONFIG_CC_DCTCP_RATE;
  config.cc_control_granularity = 50;
  config.cc_control_interval = 2;
  config.cc_rexmit_ints = 4;
  config.cc_dctcp_init = 10000;
  config.cc_dctcp_minpkts = 1;
  cc_init();

  /* Case 1: Peer shrank window to 0 while 1448 B in flight; CC timeout
   * triggers fast_flows_retransmit(). Must NOT inflate rx_remote_avail or
   * send any byte into the 0 window. */
  init_flow(fs, 4096, 1448, 0);
  memset(&conn, 0, sizeof(conn));
  conn.status = CONN_OPEN;
  conn.flow_id = 0;
  conn.tx_len = fs->tx_len;
  cur_ts = 1000;
  cc_conn_init(&conn);
  cc_rexmit_triggers = 0;
  for (int i = 0; i < 10 && cc_rexmit_triggers == 0; i++) {
    cur_ts += 60000;
    cc_poll(cur_ts);
  }
  cc_conn_remove(&conn);

  CHECK(cc_rexmit_triggers == 1,
      "case 1: cc_poll did not trigger retransmit (triggers=%d)",
      cc_rexmit_triggers);
  CHECK(fs->rx_remote_avail == 0 && tcp_txavail(fs, NULL) == 0 &&
      qman_add_total == 0,
      "case 1 (0 window): flow_reset_retransmit inflated peer window: "
      "rx_remote_avail=%u tcp_txavail=%u qman_add=%u (expected 0, 0, 0)",
      fs->rx_remote_avail, tcp_txavail(fs, NULL), qman_add_total);
  g_ctx.tx_num = 0;
  int qret = fast_flows_qman(&g_ctx, 0, (struct network_buf_handle *)mb_tx, 2000);
  CHECK(qret == -1 && g_ctx.tx_num == 0,
      "case 1 (0 window): fast_flows_qman sent segment into 0 window (ret=%d tx_num=%u)",
      qret, g_ctx.tx_num);

  /* Case 2: Peer shrank window to 500 B while 1448 B in flight; retransmit
   * must keep rx_remote_avail=500 and transmit at most 500 B. */
  init_flow(fs, 4096, 1448, 500);
  retransmit(0);
  CHECK(fs->rx_remote_avail == 500 && tcp_txavail(fs, NULL) == 500 &&
      qman_add_total == 500,
      "case 2 (500 B shrunk window): rx_remote_avail=%u tcp_txavail=%u qman_add=%u "
      "(expected 500, 500, 500)",
      fs->rx_remote_avail, tcp_txavail(fs, NULL), qman_add_total);
  g_ctx.tx_num = 0;
  qret = fast_flows_qman(&g_ctx, 0, (struct network_buf_handle *)mb_tx, 2100);
  CHECK(qret == 0 && fs->tx_sent == 500 && tcp_txavail(fs, NULL) == 0,
      "case 2 (500 B shrunk window): sent %u bytes, remaining avail=%u (expected 500, 0)",
      fs->tx_sent, tcp_txavail(fs, NULL));

  /* Case 3: Normal 4096 B window full (tx_sent=4096, rx_remote_avail=4096,
   * tx_avail=4096 queued), 3 dup-ACKs trigger flow_reset_retransmit(). Must
   * keep rx_remote_avail=4096 and send at most 4096 B (not 8192 B). */
  init_flow(fs, 4096, 4096, 4096);
  for (int i = 0; i < 3; i++) {
    struct tcp_opts opts;
    struct rte_mbuf *ack = make_ack(500, 1000, 4096, &opts);
    fast_flows_packet(&g_ctx, (struct network_buf_handle *)ack, fs, &opts, 2200);
    free(ack);
  }
  CHECK(fs->tx_sent == 0 && fs->rx_remote_avail == 4096 &&
      tcp_txavail(fs, NULL) == 4096 && qman_add_total == 4096,
      "case 3 (3 dup-ACKs, 4096 B window): tx_sent=%u rx_remote_avail=%u "
      "tcp_txavail=%u qman_add=%u (expected 0, 4096, 4096, 4096)",
      fs->tx_sent, fs->rx_remote_avail, tcp_txavail(fs, NULL), qman_add_total);

  uint32_t sent_total = 0;
  for (int i = 0; i < 16; i++) {
    g_ctx.tx_num = 0;
    uint32_t before = fs->tx_sent;
    if (fast_flows_qman(&g_ctx, 0, (struct network_buf_handle *)mb_tx, 2300) != 0)
      break;
    sent_total += fs->tx_sent - before;
  }
  CHECK(sent_total == 4096 && fs->tx_next_seq == 1000 + 4096,
      "case 3: retransmitted %u bytes (expected exactly 4096)", sent_total);

  free(mb_tx);
  if (failures != 0) {
    fprintf(stderr, "fast_rexmit_wnd test: %d failure(s)\n", failures);
    return 1;
  }
  printf("PASS: flow_reset_retransmit respects peer window on timeout and dup-ACK\n");
  return 0;
}
