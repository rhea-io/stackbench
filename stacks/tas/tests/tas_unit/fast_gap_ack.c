/*
 * Copyright (c) 2025-2026 Minhu Wang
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
 * OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
 * SOFTWARE.
 */

/* Hardware-free test of the peer's window around a gap: the peer's segment A is
 * lost, B arrives from beyond the gap, then A is sent again. Both acknowledge
 * data and offer a window, and TAS must not send beyond the furthest edge that
 * has reached it, nor wait for room that it has been offered. */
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

#define SEG     1448U
#define TX_BUF  (32U * 1024U * 1024U)
#define RX_BUF  65536U
#define FIRST   1000U /* TAS's first byte */
#define PEER    500U  /* the peer's */

struct rte_ether_addr eth_addr;
void *tas_shm = NULL;
static struct flextcp_pl_mem state_base;
struct flextcp_pl_mem *fp_state = &state_base;
struct dataplane_context **ctxs = NULL;
struct configuration config;

static struct flextcp_pl_flowst *const fs = &state_base.flowst[0];
static struct dataplane_context ctx;
static struct rte_mbuf *rx, *tx;
static uint8_t scale;
static uint32_t to_send;        /* bytes the queue manager lets leave */
static uint32_t sent, edge;     /* end of what TAS sent, and of the window */
static int failures;

#define CHECK(cond, ...) do { \
  if (!(cond)) { \
    fprintf(stderr, "FAIL: " __VA_ARGS__); \
    fputc('\n', stderr); \
    failures++; \
  } \
} while (0)

int qman_set(struct qman_thread *t, uint32_t id, uint32_t rate, uint32_t avail,
    uint16_t max_chunk, uint8_t flags)
{
  (void) t; (void) id; (void) rate; (void) max_chunk;
  if (flags & QMAN_SET_AVAIL) {
    to_send = avail;
  } else if (flags & QMAN_ADD_AVAIL) {
    to_send = (to_send + avail < to_send ? UINT32_MAX : to_send + avail);
  }
  return 0;
}

void notify_fastpath_core(unsigned core) { (void) core; }

static struct rte_mbuf *mbuf(void)
{
  struct rte_mbuf *mb = calloc(1, 4096);
  if (mb == NULL) abort();
  mb->buf_addr = mb + 1;
  mb->buf_len = (uint16_t) (4096 - sizeof(*mb));
  return mb;
}

/* Everything TAS may send leaves at once. */
static void leave(void)
{
  unsigned i;

  for (;;) {
    for (i = 0; i < ctx.tx_num; i++) {
      struct pkt_tcp *p = network_buf_buf(ctx.tx_handles[i]);
      uint32_t len = f_beui16(p->ip.len) - sizeof(p->ip) -
          TCPH_HDRLEN(&p->tcp) * 4;
      if (len != 0) {
        sent = MAX(sent, f_beui32(p->tcp.seqno) + len - FIRST);
      }
    }
    ctx.tx_num = ctx.arx_num = 0;
    if (to_send == 0) {
      return;
    }
    to_send -= MIN(to_send, SEG);
    tx->data_off = 0;
    fast_flows_qman(&ctx, 0, (struct network_buf_handle *) tx, 200);
  }
}

static void app_writes(uint32_t n)
{
  tx->data_off = 0;
  fast_flows_bump(&ctx, 0, fs->bump_seq + 1, 0, n, 0,
      (struct network_buf_handle *) tx, 200);
  leave();
}

static void peer_sends(uint32_t seq, uint16_t len, uint32_t ack, uint32_t wnd)
{
  struct pkt_tcp *p = rx->buf_addr;
  struct tcp_timestamp_opt *ts = (struct tcp_timestamp_opt *) (p + 1);
  struct tcp_opts opts = { .ts = ts };

  memset(p, 0, sizeof(*p) + 12 + len);
  ts->kind = TCP_OPT_TIMESTAMP;
  ts->length = sizeof(*ts);
  ts->ts_val = t_beui32(100);
  ts->ts_ecr = t_beui32(100);
  IPH_VHL_SET(&p->ip, 4, 5);
  p->ip.len = t_beui16(sizeof(p->ip) + sizeof(p->tcp) + 12 + len);
  p->tcp.seqno = t_beui32(PEER + seq);
  p->tcp.ackno = t_beui32(FIRST + ack);
  TCPH_HDRLEN_FLAGS_SET(&p->tcp, 5 + 3, TCP_ACK);
  p->tcp.wnd = t_beui16(wnd >> scale);
  rx->data_off = 0;
  edge = MAX(edge, ack + wnd);
  fast_flows_packet(&ctx, (struct network_buf_handle *) rx, fs, &opts, 200);
  leave();
}

static void connection(uint8_t tx_scale, uint32_t wnd)
{
  memset(&state_base, 0, sizeof(state_base));
  memset(&ctx, 0, sizeof(ctx));
  scale = tx_scale;
  to_send = sent = 0;
  edge = wnd;
  fs->tx_base = RX_BUF;
  fs->tx_len = TX_BUF;
  fs->rx_len = fs->rx_avail = RX_BUF;
  fs->rx_next_seq = PEER;
  fs->tx_next_seq = FIRST;
  fs->tx_rate = 10000;
  fs->rx_remote_avail = wnd;
#ifdef NETSTACKBENCH_FIXED
  fs->tx_scale = tx_scale;
#endif
}

/* The server has sent <before>; what it still has to send is written before B,
 * or, because it answers A, when A has arrived. */
static const struct {
  const char *what;
  uint32_t wnd, before, early, ack_b, wnd_b, ack_a, wnd_a;
} cases[] = {
  { "A acknowledges more", 64000, 40000, 1, 10000, 54000, 40000, 24000 },
  { "A acknowledges more", 64000, 40000, 0, 10000, 54000, 40000, 24000 },
  { "A acknowledges as much", 64000, 40000, 1, 40000, 24000, 40000, 24000 },
  { "A acknowledges as much", 64000, 40000, 0, 40000, 24000, 40000, 24000 },
  { "the peer has read before A", 64000, 40000, 0, 40000, 24000, 40000, 64000 },
  { "the window is closed", 64000, 64000, 0, 64000, 0, 64000, 0 },
  { "the window has grown", 32000, 32000, 0, 32000, 0, 32000, 65000 },
};

static void gap(unsigned i, uint16_t len_b, uint8_t s, uint32_t unit)
{
  connection(s, cases[i].wnd * unit);
  app_writes((cases[i].before + (cases[i].early ? 150000 : 0)) * unit);
  peer_sends(100, len_b, cases[i].ack_b * unit, cases[i].wnd_b * unit);
  CHECK(sent <= edge, "%s, B with %u bytes, unit %u: after B TAS has sent %u "
      "bytes beyond the window", cases[i].what, len_b, unit, sent - edge);
  peer_sends(0, 100, cases[i].ack_a * unit, cases[i].wnd_a * unit);
  if (!cases[i].early) {
    app_writes(150000 * unit);
  }
  CHECK(sent <= edge, "%s, B with %u bytes, unit %u: after A TAS has sent %u "
      "bytes beyond the window", cases[i].what, len_b, unit, sent - edge);
  CHECK(sent >= edge, "%s, B with %u bytes, unit %u: TAS waits although there "
      "is room for %u bytes", cases[i].what, len_b, unit, edge - sent);
}

int main(void)
{
  unsigned i;
  uint16_t len;

  tas_shm = calloc(1, RX_BUF + TX_BUF);
  if (tas_shm == NULL) abort();
  config.shm_len = RX_BUF + TX_BUF;
  rx = mbuf();
  tx = mbuf();

  for (i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
    for (len = 0; len <= 100; len += 100) {
      gap(i, len, 0, 1);
#ifdef NETSTACKBENCH_FIXED
      gap(i, len, 10, 128); /* up to 8 MiB, in steps of 1,024 bytes */
#endif
    }
  }

  /* B opens a closed window: TAS doesn't wait for A. */
  connection(0, 20000);
  app_writes(60000);
  peer_sends(0, 0, 20000, 0);
  peer_sends(100, 0, 20000, 30000);
  CHECK(sent == 50000, "B opened the window: TAS has sent %u bytes (expected "
      "50000)", sent);

  /* A second copy of A arrives late: TAS reads the ACK of old data as well. */
  connection(0, 64000);
  app_writes(190000);
  peer_sends(0, 100, 0, 64000);
  peer_sends(100, 100, 0, 64000);
  peer_sends(0, 100, 40000, 24000);
  CHECK(sent == 64000, "old data acknowledged 40000 bytes: TAS has sent %u "
      "bytes (expected 64000)", sent);

  /* An ACK from before A arrives after it: its window is old. */
  connection(0, 64000);
  app_writes(190000);
  peer_sends(0, 100, 64000, 0);
  peer_sends(200, 0, 10000, 54000);
  CHECK(sent == 64000, "an overtaken ACK opened a closed window: TAS has sent "
      "%u bytes (expected 64000)", sent);
  peer_sends(100, 0, 64000, 20000);
  peer_sends(100, 0, 10000, 0);
  app_writes(1);
  CHECK(fs->rx_remote_avail == 20000, "an overtaken ACK left a window of %u "
      "bytes (expected 20000)", fs->rx_remote_avail);

  /* The third ACK in a row for the same byte opens the window. */
  connection(0, 20000);
  app_writes(60000);
  peer_sends(0, 0, 20000, 0);
  peer_sends(0, 0, 20000, 0);
  peer_sends(0, 0, 20000, 0);
  peer_sends(0, 0, 20000, 30000);
  CHECK(sent == 50000, "the third repeated ACK opened the window: TAS has sent "
      "%u bytes (expected 50000)", sent);

#ifdef NETSTACKBENCH_FIXED
  /* Scaled windows from beyond a gap: 32 MiB, and the largest there is. */
  connection(10, 65536);
  peer_sends(100, 0, 0, 32U * 1024U * 1024U);
  CHECK(fs->rx_remote_avail == 33554432, "32 MiB count as %u bytes",
      fs->rx_remote_avail);
  connection(14, 65536);
  peer_sends(100, 0, 0, 65535U << 14);
  CHECK(fs->rx_remote_avail == 1073725440, "1,073,725,440 bytes count as %u",
      fs->rx_remote_avail);
#endif

  if (failures != 0) {
    fprintf(stderr, "%d failure(s)\n", failures);
    return 1;
  }
  puts("PASS: the window comes with its ACK, also from beyond a gap");
  return 0;
}
