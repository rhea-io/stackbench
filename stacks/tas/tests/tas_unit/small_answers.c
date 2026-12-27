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

/* Hardware-free simulation of a server with small answers: 256 connections, a
 * request each 0.8 ms on average on every one of them, at random, and an answer
 * of 200 bytes. Nothing is lost. The client acknowledges as ntcp does: with its
 * next request, every second answer at once, a single one after 40 ms, or at once
 * after a pause. It echoes the time stamp of the first answer it acknowledges, so
 * what it holds back is in TAS's round-trip time, but not once TAS has sent that
 * answer again: then it echoes the second one's. While it is silent, TAS must not
 * take the missing ACK for a loss.
 *
 * TAS's real slow path (tcp.c, nicif.c, cc.c), kernel queue (fast_kernel.c) and
 * fast path (fast_flows.c) run; the queue manager lets everything leave at once. */
#include <inttypes.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>

#include <rte_config.h>
#include <rte_ether.h>
#include <rte_hash_crc.h>
#include <rte_mbuf.h>

#include <tas.h>
#include <tas_memif.h>
#include <packet_defs.h>
#include <config.h>
#include "../../tas/slow/internal.h"
#include "../../tas/slow/appif.h"
#undef INTERNAL_H_
#include "../../tas/fast/internal.h"
#include "../../tas/fast/fastemu.h"

#define CONNS      256U
#define REQUEST    64U
#define ANSWER     200U
#define GAP        800U         /* us between two requests, on average */
#define LOAD       300000U      /* us */
#define DELAYED    40000U       /* us until an ACK leaves by itself, at least */
#define LONGEST    200000U      /* us, the longest a client holds one back */
#define OWD        10U          /* us one way */
#define SERVER     5U           /* us until the answer is written */
#define BUF        65536U
#define SHM_SIZE   (64ULL * 1024ULL * 1024ULL)
#define QUEUE      (1U << 16)

struct configuration config;
struct flexnic_info *tas_info;
struct flextcp_pl_mem *fp_state;
void *tas_shm;
struct rte_ether_addr eth_addr = {
  .addr_bytes = {0x02, 0x00, 0x00, 0x00, 0x00, 0x01}
};
struct timeout_manager timeout_mgr;
struct kernel_statistics kstats;
uint32_t cur_ts = 10000;
int kernel_notifyfd = -1;
struct dataplane_context **ctxs;
uint16_t rss_reta_size = 1;
#ifdef STACKBENCH_USEFUL_CPU
unsigned slow_handled;
#endif
uint8_t rte_hash_crc32_alg = CRC32_SSE42;

/* Memory that somebody has used before, as malloc() returns it. */
static int used_memory;
void *__real_malloc(size_t size);
void *__wrap_malloc(size_t size)
{
  void *p = __real_malloc(size);
  if (p != NULL && used_memory) memset(p, 0x5a, size);
  return p;
}

static struct connection *accepted;
static unsigned to_send[CONNS];

int routing_resolve(struct nicif_completion *comp, uint32_t ip, uint64_t *mac)
{ (void) comp; (void) ip; *mac = 0x665544332211ULL; return 0; }
int arp_request(struct nicif_completion *comp, uint32_t ip, uint64_t *mac)
{ (void) comp; (void) ip; *mac = 0x665544332211ULL; return 0; }
void arp_packet(const void *pkt, uint16_t len) { (void) pkt; (void) len; }
void kni_packet(const void *pkt, uint16_t len) { (void) pkt; (void) len; }
void appif_conn_opened(struct connection *c, int status)
{ (void) c; (void) status; }
void appif_conn_closed(struct connection *c, int status)
{ (void) c; (void) status; }
void appif_accept_conn(struct connection *c, int status)
{ if (status == 0) accepted = c; }
void appif_listen_newconn(struct listener *l, uint32_t rip, uint16_t rport)
{ (void) l; (void) rip; (void) rport; }
void notify_fastpath_core(unsigned core) { (void) core; }
void notify_slowpath_core(void) { }
void notify_appctx(struct flextcp_pl_appctx *ctx, uint64_t cur_tsc)
{ (void) ctx; (void) cur_tsc; }
void fast_actx_rxq_pf(struct dataplane_context *ctx,
    struct flextcp_pl_appctx *actx)
{ (void) ctx; (void) actx; }
int fast_actx_rxq_alloc(struct dataplane_context *ctx,
    struct flextcp_pl_appctx *actx, struct flextcp_pl_arx **arx)
{ (void) ctx; (void) actx; (void) arx; abort(); }

int qman_set(struct qman_thread *t, uint32_t id, uint32_t rate, uint32_t avail,
    uint16_t max_chunk, uint8_t flags)
{
  (void) t; (void) rate; (void) max_chunk;
  if (flags & (QMAN_SET_AVAIL | QMAN_ADD_AVAIL)) {
    to_send[id] = (avail != 0);
  }
  return 0;
}

static void timeout_cb(struct timeout *to, uint8_t type, void *opaque)
{ (void) opaque; tcp_timeout(to, type); }

/* Requests and ACKs to TAS, answers for it to send, segments to the client. */
struct item {
  uint32_t at, conn, seq, ack, ts, len;
};
static struct item up[QUEUE], work[QUEUE], down[QUEUE];
static unsigned up_h, up_t, work_h, work_t, down_h, down_t;

static struct client {
  uint32_t flow, snd, rcv, acked, ack_at, echo, next, got, delay, unacked, quick;
  int replies;
  struct connection *conn;
} cl[CONNS];
static struct dataplane_context dctx;
static struct rte_mbuf *mb_rx, *mb_tx;
static unsigned answers, resent, wrong, lose;
static int peak, failures;

#define CHECK(cond, ...) do { \
  if (!(cond)) { \
    fprintf(stderr, "FAIL: " __VA_ARGS__); \
    fputc('\n', stderr); \
    failures++; \
  } \
} while (0)

static uint32_t rnd(void)
{
  static uint32_t x = 1;
  x ^= x << 13; x ^= x >> 17; x ^= x << 5;
  return x;
}

/* The gap to the next request: exponential, by halving a random interval. */
static uint32_t gap(void)
{
  double u = (rnd() % 1000000 + 1) / 1000000.0, x = 0;
  while (u < 0.5) {
    u *= 2;
    x += 0.693147;
  }
  /* -ln(u) for 0.5 <= u <= 1 */
  u = (1 - u) / (1 + u);
  return (uint32_t) (GAP * (x + 2 * u * (1 + u * u / 3 + u * u * u * u / 5)));
}

static struct rte_mbuf *mbuf(void)
{
  struct rte_mbuf *mb = calloc(1, 4096);
  if (mb == NULL) abort();
  mb->buf_addr = mb + 1;
  mb->buf_len = (uint16_t) (4096 - sizeof(*mb));
  return mb;
}

static void packet(uint32_t c, uint32_t seq, uint32_t ack, uint32_t echo,
    uint16_t flags, uint16_t len)
{
  struct pkt_tcp *p = mb_rx->buf_addr;
  struct tcp_timestamp_opt *ts = (struct tcp_timestamp_opt *) (p + 1);

  memset(p, 0, sizeof(*p) + 12 + len);
  p->eth.src.addr[0] = 0x66;
  memcpy(&p->eth.dest, &eth_addr, ETH_ADDR_LEN);
  p->eth.type = t_beui16(ETH_TYPE_IP);
  ts->kind = TCP_OPT_TIMESTAMP;
  ts->length = sizeof(*ts);
  ts->ts_val = t_beui32(500 + cur_ts / 1000);
  ts->ts_ecr = t_beui32(echo);
  IPH_VHL_SET(&p->ip, 4, 5);
  p->ip.len = t_beui16(sizeof(p->ip) + sizeof(p->tcp) + 12 + len);
  p->ip.proto = IP_PROTO_TCP;
  p->ip.src = t_beui32(0x0a000002U);
  p->ip.dest = t_beui32(0x0a000001U);
  p->tcp.src = t_beui16(20000 + c);
  p->tcp.dest = t_beui16(11211);
  p->tcp.seqno = t_beui32(seq);
  p->tcp.ackno = t_beui32(ack);
  TCPH_HDRLEN_FLAGS_SET(&p->tcp, 5 + 3, flags);
  p->tcp.wnd = t_beui16(65535);
  mb_rx->data_off = 0;
  mb_rx->data_len = mb_rx->pkt_len = sizeof(*p) + 12 + len;
}

static void leave(void)
{
  unsigned i, j;

  for (i = 0; i < dctx.tx_num; i++) {
    struct pkt_tcp *p = network_buf_buf(dctx.tx_handles[i]);
    uint16_t hdr = sizeof(p->ip) + TCPH_HDRLEN(&p->tcp) * 4;
    const uint8_t *pay = (const uint8_t *) &p->ip + hdr;
    struct tcp_opts opts;
    struct item *s = &down[down_t % QUEUE];

    if (tcp_parse_options(p, f_beui16(p->ip.len) + 14, &opts) != 0 ||
        opts.ts == NULL) abort();
    s->at = cur_ts + OWD;
    s->conn = f_beui16(p->tcp.dest) - 20000;
    s->seq = f_beui32(p->tcp.seqno);
    s->len = f_beui16(p->ip.len) - hdr;
    s->ts = f_beui32(opts.ts->ts_val);
    if (s->len == 0) continue;
    for (j = 0; j < s->len; j++) {
      wrong += pay[j] != (uint8_t) (s->seq + j);
    }
    if (lose != 0) {
      lose--;
      continue;
    }
    down_t++;
  }
  dctx.tx_num = 0;
}

static void client_sends(uint32_t c, uint32_t len)
{
  up[up_t++ % QUEUE] = (struct item) { cur_ts + OWD, c, cl[c].snd, cl[c].rcv,
    cl[c].echo, len };
  cl[c].snd += len;
  cl[c].quick -= cl[c].unacked != 0 && cl[c].quick != 0;
  cl[c].replies |= len != 0 && cl[c].got != 0 &&
      cur_ts - cl[c].got < cl[c].delay;
  cl[c].unacked = cl[c].ack_at = 0;
  cl[c].acked = cl[c].rcv;
}

/* ntcp: adaptive_receive() and what follows it */
static void client_gets(uint32_t i, uint32_t ts)
{
  struct client *c = &cl[i];
  uint32_t pause = cur_ts - c->got;

  if (c->got == 0 || pause > LONGEST) {
    c->quick = 16;
    c->replies = 0;
  } else if (pause <= DELAYED / 2) {
    c->delay = c->delay / 2 + DELAYED / 2;
  } else if (pause < c->delay) {
    c->delay = c->delay / 2 + pause;
  }
  c->delay = MIN(MAX(c->delay, DELAYED), LONGEST);
  c->got = cur_ts;
  if (c->unacked++ == 0) {
    c->echo = ts;
  }
  if (peak) {
    client_sends(i, REQUEST);
  } else if (c->unacked == 2 || (c->quick != 0 && !c->replies)) {
    client_sends(i, 0);
  } else {
    c->ack_at = cur_ts + c->delay;
  }
}

static void step(void)
{
  uint32_t i;
  int more;

  for (; up_h != up_t && up[up_h % QUEUE].at <= cur_ts; up_h++) {
    struct item *u = &up[up_h % QUEUE];
    struct tcp_opts opts;

    packet(u->conn, u->seq, u->ack, u->ts, TCP_ACK, u->len);
    if (tcp_parse_options(mb_rx->buf_addr, mb_rx->data_len, &opts) != 0) abort();
    fast_flows_packet(&dctx, (struct network_buf_handle *) mb_rx,
        &fp_state->flowst[cl[u->conn].flow], &opts, cur_ts);
    dctx.arx_num = 0;
    leave();
    if (u->len != 0) {
      work[work_t++ % QUEUE] = (struct item) { cur_ts + SERVER, u->conn };
    }
  }
  for (; work_h != work_t && work[work_h % QUEUE].at <= cur_ts; work_h++) {
    uint32_t c = work[work_h % QUEUE].conn;
    struct flextcp_pl_flowst *fs = &fp_state->flowst[cl[c].flow];
    uint32_t pos = fs->tx_next_pos + fs->tx_avail;
    uint32_t seq = fs->tx_next_seq + fs->tx_avail;

    for (i = 0; i < ANSWER; i++) {
      ((uint8_t *) tas_shm)[fs->tx_base + (pos + i) % BUF] = seq + i;
    }
    mb_tx->data_off = 0;
    fast_flows_bump(&dctx, cl[c].flow, fs->bump_seq + 1, REQUEST, ANSWER, 0,
        (struct network_buf_handle *) mb_tx, cur_ts);
    leave();
  }
  for (i = 0; i < CONNS; i++) {
    while (to_send[i]) {
      mb_tx->data_off = 0;
      to_send[i] = fast_flows_qman(&dctx, i, (struct network_buf_handle *) mb_tx,
          cur_ts) == 0;
      leave();
    }
  }
  cc_poll(cur_ts);
  do {
    mb_tx->data_off = 0;
    more = fast_kernel_poll(&dctx, (struct network_buf_handle *) mb_tx, cur_ts);
    leave();
  } while (more >= 0);

  for (; down_h != down_t && down[down_h % QUEUE].at <= cur_ts; down_h++) {
    struct item *s = &down[down_h % QUEUE];
    struct client *c = &cl[s->conn];

    if ((int32_t) (s->seq + s->len - c->rcv) <= 0) {
      resent++;
      if ((int32_t) (s->seq + s->len - c->acked) >= 0) {
        c->echo = s->ts;
      }
      client_sends(s->conn, 0);
      continue;
    }
    answers += (s->seq + s->len - c->rcv) / ANSWER;
    c->rcv = s->seq + s->len;
    client_gets(s->conn, s->ts);
  }
  for (i = 0; i < CONNS; i++) {
    if (cl[i].next != 0 && cl[i].next <= cur_ts) {
      client_sends(i, REQUEST);
      cl[i].next += gap() + 1;
    } else if (cl[i].ack_at != 0 && cl[i].ack_at <= cur_ts) {
      cl[i].quick = 16;
      cl[i].replies = 0;
      client_sends(i, 0);
    }
  }
  cur_ts++;
}

int main(void)
{
  struct flexnic_info info;
  struct app_context actx;
  struct app_doorbell db;
  struct listener *l;
  struct dataplane_context *ctx_arr[1] = { &dctx };
  uint32_t i, end, rate, low = UINT32_MAX;
  uint64_t before;
  unsigned sum, early;

  config.ip = 0x0a000001U;
  config.shm_len = SHM_SIZE;
  config.tcp_rxbuf_len = config.tcp_txbuf_len = BUF;
  config.tcp_handshake_to = 100000;
  config.tcp_handshake_retries = 3;
  config.nic_rx_len = config.nic_tx_len = 1024;
  /* config_defaults() and the launcher */
  config.tcp_rtt_init = 50;
  config.tcp_link_bw = 25;
  config.cc_algorithm = CONFIG_CC_DCTCP_RATE;
  config.cc_control_granularity = 50;
  config.cc_control_interval = 2;
  config.cc_rexmit_ints = 4;
  config.cc_dctcp_weight = UINT32_MAX / 16;
  config.cc_dctcp_init = 10000;
  config.cc_dctcp_step = 10000;
  config.cc_dctcp_min = 0;
  config.cc_dctcp_minpkts = 50;
  memset(&info, 0, sizeof(info));
  info.flags = FLEXNIC_FLAG_READY;
  info.cores_num = 1;
  info.dma_mem_size = SHM_SIZE;
  tas_info = &info;
  ctxs = ctx_arr;
  tas_shm = mmap(NULL, SHM_SIZE, PROT_READ | PROT_WRITE,
      MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  fp_state = mmap(NULL, sizeof(*fp_state), PROT_READ | PROT_WRITE,
      MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  if (tas_shm == MAP_FAILED || fp_state == MAP_FAILED) abort();
  mb_rx = mbuf();
  mb_tx = mbuf();
  memset(&db, 0, sizeof(db));
  memset(&actx, 0, sizeof(actx));
  actx.doorbell = &db;
  util_timeout_init(&timeout_mgr, timeout_cb, NULL);
  if (packetmem_init() != 0 || nicif_init() != 0 || tcp_init() != 0 ||
      cc_init() != 0 || tcp_listen(&actx, 1, 11211, 8, 0, &l) != 0) abort();

  /* The connections before these have left their counts as well. */
  for (i = 0; i < CONNS; i++) {
    fp_state->flowst[i].cnt_tx_drops = 3;
    fp_state->flowst[i].cnt_rx_ecn_bytes = 1000000;
  }
  used_memory = 1;
  for (i = 0; i < CONNS; i++) {
    accepted = NULL;
    if (tcp_accept(&actx, 2 + i, l, 0) != 0) abort();
    packet(i, 999, 0, 0, TCP_SYN, 0);
    if (tcp_packet(mb_rx->buf_addr, mb_rx->data_len, 0, 0) != 0) abort();
    tcp_poll();
    if (accepted == NULL || accepted->flow_id >= CONNS) abort();
    cl[i].conn = accepted;
    cl[i].flow = accepted->flow_id;
    cl[i].snd = 1000;
    cl[i].rcv = cl[i].acked = fp_state->flowst[cl[i].flow].tx_next_seq;
    cl[i].next = cur_ts + 1 + gap();
    mb_tx->data_off = 0;
    fast_kernel_poll(&dctx, (struct network_buf_handle *) mb_tx, cur_ts);
    dctx.tx_num = 0;
  }
  used_memory = 0;

  /* The load. TAS's round-trip time has followed the pauses in the second half. */
  for (end = cur_ts + LOAD; cur_ts != end;) {
    step();
  }
  early = answers;
  sum = resent;
  for (end = cur_ts + LOAD; cur_ts != end;) {
    step();
  }
  for (i = 0; i < CONNS; i++) {
    rate = cl[i].conn->cc_rate;
    low = MIN(low, rate);
  }
  printf("load: %u answers, %u of them sent again (%.2f of 100 in the second "
      "half), lowest rate at the end %.2f Mbit/s\n", answers, resent,
      100.0 * (resent - sum) / (answers - early), low / 1000.0);
  CHECK(answers > 500 * CONNS && wrong == 0, "%u answers, %u wrong bytes",
      answers, wrong);
  printf("losses counted: %" PRIu64 ", bytes marked as congested: %" PRIu64 "\n",
      kstats.drops, kstats.ecn_marked);
  CHECK(kstats.drops <= resent && kstats.ecn_marked == 0, "%" PRIu64 " losses "
      "and %" PRIu64 " bytes marked as congested were counted, although the "
      "network lost and marked nothing", kstats.drops, kstats.ecn_marked);
  CHECK(resent == 0, "%u of %u answers were sent again although nothing was "
      "lost", resent, answers);

  /* The load stops, and no request takes the last ACKs along. */
  for (i = 0; i < CONNS; i++) {
    cl[i].next = 0;
  }
  before = kstats.kernel_rexmit;
  for (end = cur_ts + 2 * LONGEST; cur_ts != end;) {
    step();
  }
  sum = kstats.kernel_rexmit - before;
  printf("the load stops: %.1f resends per connection\n", 1.0 * sum / CONNS);
  CHECK(sum == 0, "%u resends on %u connections after the load stopped", sum,
      CONNS);

  /* Every client asks again at once after each answer, then all stop and hold
   * back the last ACK as long as any does. */
  for (i = 0, peak = 1; i < CONNS; i++) {
    client_sends(i, REQUEST);
  }
  for (end = cur_ts + 20000; cur_ts != end;) {
    step();
  }
  before = kstats.kernel_rexmit;
  for (peak = 0, end = cur_ts + 2 * OWD + SERVER + 1; cur_ts != end;) {
    step();
  }
  for (i = 0; i < CONNS; i++) {
    cl[i].ack_at = cl[i].got + LONGEST;
  }
  for (end = cur_ts + 2 * LONGEST; cur_ts != end;) {
    step();
  }
  sum = kstats.kernel_rexmit - before;
  printf("a peak without pauses stops, last ACKs after 200 ms: %.1f resends per "
      "connection\n", 1.0 * sum / CONNS);
  CHECK(sum == 0, "%u resends on %u connections while their client held back "
      "an ACK for 200 ms", sum, CONNS);

  /* One answer that is really lost, once. */
  answers = 0;
  lose = 1;
  client_sends(0, REQUEST);
  for (i = cur_ts, end = cur_ts + 10 * LONGEST; answers == 0 && cur_ts != end;) {
    step();
  }
  printf("one answer lost: it arrives after %.1f ms\n", (cur_ts - i) / 1000.0);
  CHECK(answers == 1 && wrong == 0 && cur_ts - i < 2 * LONGEST,
      "a lost answer: %u arrived after %.1f ms, %u wrong bytes", answers,
      (cur_ts - i) / 1000.0, wrong);

  if (failures != 0) {
    return 1;
  }
  puts("PASS: an ACK that comes late is no loss");
  return 0;
}
