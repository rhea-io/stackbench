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

/* Hardware-free test of when fast_flows_bump() tells the peer that the receive
 * window has opened again (RFC 1122, 4.2.3.3): by a full segment or half of
 * the buffer beyond what the peer was last told, or from 0. */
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

#define BUF 65536U
#define SEG 1448U /* TCP_MSS in fast_flows.c */
#define WRITE (128U * 1024U)
#define WRITES 1000U

struct rte_ether_addr eth_addr;
void *tas_shm = NULL;
static struct flextcp_pl_mem state_base;
struct flextcp_pl_mem *fp_state = &state_base;
struct dataplane_context **ctxs = NULL;
struct configuration config;

static struct flextcp_pl_flowst *const fs = &state_base.flowst[0];
static struct dataplane_context ctx;
static struct rte_mbuf *mb;
static uint8_t shm[32U * 1024U * 1024U + BUF];
/* Window the peer read from the last segment that TAS sent. */
static uint32_t told;
static uint8_t scale;
static int failures;

#define CHECK(cond, ...) \
  do { \
    if (!(cond)) { \
      fprintf(stderr, "FAIL: " __VA_ARGS__); \
      fputc('\n', stderr); \
      failures++; \
    } \
  } while (0)

int qman_set(struct qman_thread *t, uint32_t id, uint32_t rate, uint32_t avail,
    uint16_t max_chunk, uint8_t flags)
{
  (void)t; (void)id; (void)rate; (void)avail; (void)max_chunk; (void)flags;
  return 0;
}

void notify_fastpath_core(unsigned core)
{
  (void)core;
}

static struct pkt_tcp *packet(void)
{
  return (struct pkt_tcp *)mb->buf_addr;
}

static void connection(uint32_t rx_len, uint8_t rx_scale)
{
  memset(fs, 0, sizeof(*fs));
  fs->tx_base = rx_len;
  fs->rx_len = rx_len;
  fs->tx_len = rx_len;
  fs->rx_avail = rx_len;
  fs->rx_remote_avail = 65535;
  fs->rx_next_seq = 500;
  fs->tx_next_seq = 1000;
  fs->tx_rate = 10000;
  scale = rx_scale;
#ifdef NETSTACKBENCH_FIXED
  fs->rx_scale = rx_scale;
#endif
  told = 65535;
}

/* The next <len> bytes arrive in one segment, and TAS acknowledges them. */
static void arrive(uint16_t len)
{
  struct pkt_tcp *p = packet();
  uint8_t *opt = (uint8_t *)(p + 1);
  struct tcp_timestamp_opt *ts = (struct tcp_timestamp_opt *)(opt + 2);
  struct tcp_opts opts = { .ts = ts };

  memset(p, 0, sizeof(*p) + 12);
  opt[0] = opt[1] = TCP_OPT_NO_OP;
  ts->kind = TCP_OPT_TIMESTAMP;
  ts->length = sizeof(*ts);
  ts->ts_val = t_beui32(100);
  ts->ts_ecr = t_beui32(50);
  IPH_VHL_SET(&p->ip, 4, 5);
  p->ip.len = t_beui16(sizeof(p->ip) + sizeof(p->tcp) + 12 + len);
  p->tcp.seqno = t_beui32(fs->rx_next_seq);
  p->tcp.ackno = t_beui32(fs->tx_next_seq);
  TCPH_HDRLEN_FLAGS_SET(&p->tcp, 5 + 3, TCP_ACK);
  p->tcp.wnd = t_beui16(65535);

  mb->data_off = 0;
  ctx.tx_num = ctx.arx_num = 0;
  if (fast_flows_packet(&ctx, (struct network_buf_handle *)mb, fs, &opts,
        200) != 1) {
    fprintf(stderr, "segment of %u bytes was not acknowledged\n", len);
    abort();
  }
  told = (uint32_t)f_beui16(p->tcp.wnd) << scale;
}

/* The library reports <rx> freed bytes and <tx> bytes to send. Returns the
 * number of window updates that leave at once. */
static unsigned release(uint32_t rx, uint32_t tx)
{
  uint32_t before = fs->rx_avail;

  mb->data_off = 0;
  ctx.tx_num = 0;
  fast_flows_bump(&ctx, 0, fs->bump_seq + 1, rx, tx, 0,
      (struct network_buf_handle *)mb, 300);
  if (fs->rx_avail != before + rx) {
    fprintf(stderr, "release of %u bytes was refused\n", rx);
    abort();
  }
  if (ctx.tx_num != 0) {
    told = (uint32_t)f_beui16(packet()->tcp.wnd) << scale;
  }
  return ctx.tx_num;
}

/* The queue manager lets the waiting data leave in one segment. */
static void send_data(void)
{
  mb->data_off = 0;
  ctx.tx_num = 0;
  if (fast_flows_qman(&ctx, 0, (struct network_buf_handle *)mb, 300) != 0) {
    fprintf(stderr, "waiting data did not leave\n");
    abort();
  }
  told = (uint32_t)f_beui16(packet()->tcp.wnd) << scale;
}

/* <n> writes of 128 KiB through a buffer of 64 KiB. The sender only sends full
 * segments, except for a write's last. The application reads all there is after
 * every <every> segments and when the sender has stopped, and ends each write
 * with an answer of 24 bytes. As in lib/tas/conn.c, TAS hears of freed bytes
 * once they are more than a quarter of the buffer, or with the answer.
 * Counts the writes with a sender that stopped and was not told of the room;
 * its timer then sends what fits. Returns the number of window updates. */
static unsigned writes(unsigned n, unsigned every, unsigned *untold)
{
  unsigned i, segs, stopped, missed, updates = 0;
  uint32_t left, len, freed, unread;

  *untold = 0;
  connection(BUF, 0);
  for (i = 0; i < n; i++) {
    left = WRITE;
    segs = missed = freed = unread = 0;
    while (left > 0) {
      len = MIN(left, SEG);
      stopped = len > told;
      if (!stopped) {
        arrive(len);
        left -= len;
        unread += len;
        if (++segs % every != 0) {
          continue;
        }
      }
      freed += unread;
      unread = 0;
      if (freed > BUF / 4) {
        updates += release(freed, 0);
        freed = 0;
      }
      if (stopped && len > told) {
        if (told == 0) {
          fprintf(stderr, "the sender stands still at a window of 0\n");
          abort();
        }
        missed = 1;
        len = told;
        arrive(len);
        left -= len;
        unread += len;
      }
    }
    *untold += missed;
    updates += release(freed + unread, 24);
    send_data();
  }
  return updates;
}

int main(void)
{
  unsigned i, n, untold, most, most_every, first_untold;

  mb = calloc(1, sizeof(*mb) + 4096);
  if (mb == NULL) {
    abort();
  }
  mb->buf_addr = (uint8_t *)(mb + 1);
  mb->buf_len = 4096;
  tas_shm = shm;
  config.shm_len = sizeof(shm);

  /* The fault: a burst leaves less than a segment, then all is freed. */
  connection(BUF, 0);
  for (i = 0; i < 45; i++) {
    arrive(SEG);
  }
  n = release(45 * SEG, 0);
  CHECK(n == 1 && told == 65535,
      "45 full segments left a window of 376 bytes, the application freed all "
      "65160: %u window updates (expected 1), the sender still knows of %u bytes",
      n, told);

  /* From 0 any room is told, as in the original. */
  connection(BUF, 0);
  for (i = 0; i < 45; i++) {
    arrive(SEG);
  }
  arrive(376);
  n = release(100, 0);
  CHECK(n == 1 && told == 100,
      "100 bytes freed at a window of 0: %u window updates (expected 1), the "
      "sender knows of %u bytes", n, told);

  /* Small reads add up to one update per segment, counted from the last one. */
  connection(BUF, 0);
  for (i = 0; i < 10; i++) {
    arrive(SEG);
  }
  for (i = 0; i < 2; i++) {
    unsigned j;
    for (j = n = 0; j < 22; j++) {
      n += release(64, 0);
    }
    n += release(39, 0);
    CHECK(n == 0, "1447 bytes freed in small reads: %u window updates "
        "(expected 0)", n);
    n = release(1, 0);
    CHECK(n == 1, "1448 bytes freed in small reads: %u window updates "
        "(expected 1)", n);
  }

  /* In a buffer below two segments half of it is enough. */
  connection(1400, 0);
  arrive(1300);
  n = release(699, 0);
  CHECK(n == 0, "699 of 1400 bytes freed: %u window updates (expected 0)", n);
  n = release(1, 0);
  CHECK(n == 1, "half of a buffer of 1400 bytes freed: %u window updates "
      "(expected 1)", n);

  /* Data that leaves anyway carries the window, and counts as told. */
  connection(BUF, 0);
  for (i = 0; i < 45; i++) {
    arrive(SEG);
  }
  n = release(40000, 64);
  CHECK(n == 0, "data was waiting: %u window updates (expected 0)", n);
  send_data();
  CHECK(told == 40376, "data carried a window of %u bytes (expected 40376)",
      told);
  n = release(1000, 0);
  CHECK(n == 0, "1000 bytes freed after data had told the window: %u window "
      "updates (expected 0)", n);

#ifdef NETSTACKBENCH_FIXED
  /* The peer reads a scaled window: one step of 1024 bytes is no segment. */
  connection(32U * 1024U * 1024U, 10);
  arrive(SEG);
  arrive(SEG);
  n = release(1000, 0);
  CHECK(n == 0, "scaled window opened by 1024 bytes: %u window updates "
      "(expected 0)", n);
  n = release(1000, 0);
  CHECK(n == 1, "scaled window opened by 2048 bytes: %u window updates "
      "(expected 1)", n);
#endif

  /* What it costs: small requests, answered one by one. */
  connection(BUF, 0);
  for (i = n = 0; i < WRITES; i++) {
    arrive(64);
    n += release(64, 64);
    send_data();
  }
  CHECK(n == 0, "%u requests of 64 bytes: %u window updates (expected 0)",
      WRITES, n);
  printf("%u requests of 64 bytes, answered one by one: %u window updates\n",
      WRITES, n);

  /* What it costs and cures: large writes. */
  n = writes(WRITES, UINT32_MAX, &untold);
  CHECK(untold == 0, "%u of %u writes of 128 KiB left a sender that was not "
      "told of the room", untold, WRITES);
  printf("%u writes of 128 KiB, read when the sender has stopped: %u senders "
      "not told, %u window updates\n", WRITES, untold, n);
  most = most_every = first_untold = 0;
  for (i = 1; i <= 100; i++) {
    n = writes(10, i, &untold);
    if (n > most) {
      most = n;
      most_every = i;
    }
    if (untold != 0 && first_untold == 0) {
      first_untold = i;
    }
  }
  printf("10 writes, read after every 1 to 100 segments: at most %u window "
      "updates (every %u), senders not told from every %u (0: never)\n",
      most, most_every, first_untold);

  free(mb);
  if (failures != 0) {
    return 1;
  }
  printf("PASS: the peer is told of an opened window\n");
  return 0;
}
