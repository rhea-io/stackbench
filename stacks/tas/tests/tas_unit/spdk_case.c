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

/* Hardware-free simulation of "the SPDK case": the storage server answers a read
 * of 128 KiB to a client whose receive window is 64 KiB at first. TAS's real slow
 * path (tcp.c, nicif.c, cc.c), kernel queue (fast_kernel.c) and fast path
 * (fast_flows.c) send; the queue manager lets everything leave at once. Only for
 * many reads in a row TAS's own (qman.c) keeps to the connection's rate.
 *
 * The client follows the rules by which ntcp offers its window, before it has
 * grown: steps of 1,024 bytes (scale 10), so that 45 full segments leave 376
 * bytes; an ACK for a round of arrivals, then the read; an ACK only to announce
 * room if a read at least doubles it; no such ACK is ever repeated; an answer to
 * all old data and to every empty segment before the byte it expects. TAS
 * without window scaling gets the same window in steps of one byte. It drops a
 * segment whose time stamp is older than the last one it noted (RFC 7323).
 *
 * Each run is a process of its own, so that the slow path's tables are fresh. */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <unistd.h>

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
#include "../../tas/fast/tcp_common.h"

#define REPLY      (128U * 1024U)
#define READS      32U          /* answers in a row at TAS's own rate */
#define MANY       600U         /* answers, enough to fill 32 MiB twice */
#define SEG        1448U
#define BUF_64K    (64U * 1024U)
#define BUF_32M    (32U * 1024U * 1024U)
#define SHM_SIZE   (80ULL * 1024ULL * 1024ULL)
#define CLIENT_BUF (64U * 1024U)
#define OWD        10U          /* us one way */
#define ROUND      5U           /* us between two rounds of the client */
#define AWAY       5000U        /* us the client's thread is away */
#define LIMIT      10000000U    /* us, then the connection stands still */
#define QUEUE      32768U

struct configuration config;
struct flexnic_info *tas_info;
struct flextcp_pl_mem *fp_state;
void *tas_shm;
struct rte_ether_addr eth_addr = {
  .addr_bytes = {0x02, 0x00, 0x00, 0x00, 0x00, 0x01}
};
struct timeout_manager timeout_mgr;
struct kernel_statistics kstats;
uint32_t cur_ts;
int kernel_notifyfd = -1;
struct dataplane_context **ctxs;
uint16_t rss_reta_size = 1;
#ifdef STACKBENCH_USEFUL_CPU
unsigned slow_handled;
#endif
uint8_t rte_hash_crc32_alg = CRC32_SSE42;

/* ---- What TAS's parts need around them ---- */
static uint32_t to_send;        /* bytes the queue manager lets leave */
static struct connection *accepted;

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

/* TAS's queue manager, by the simulation's clock */
#define rte_get_tsc_cycles() (cur_ts * 1000ULL)
#define rte_get_tsc_hz()     1000000000ULL
#define qman_set             paced_qman_set
#include "../../tas/fast/qman.c"
#undef qman_set
static int paced;

int qman_set(struct qman_thread *t, uint32_t id, uint32_t rate, uint32_t avail,
    uint16_t max_chunk, uint8_t flags)
{
  if (paced) {
    return paced_qman_set(t, id, rate, avail, max_chunk, flags);
  }
  if (flags & QMAN_SET_AVAIL) {
    to_send = avail;
  } else if (flags & QMAN_ADD_AVAIL) {
    /* no more than the queue manager's 32 bits */
    to_send = (to_send + avail < to_send ? UINT32_MAX : to_send + avail);
  }
  return 0;
}

static void timeout_cb(struct timeout *to, uint8_t type, void *opaque)
{ (void) opaque; tcp_timeout(to, type); }

/* ---- The run ---- */
enum scenario {
  CLEAN,        /* nothing is lost, the client reads in every round */
  CLOSED,       /* its thread is away: the window closes, then opens at once */
  OVERTAKEN,    /* the same, and some ACKs arrive <arg> us after the next one */
  LOST_OPENING, /* it is away for 50 us << <arg>, and the ACK that opens the
                   window is lost, once */
  LOSS_1,       /* segment <arg> is lost, counted from 0 */
  LOSS_4,       /* the last segment and three others, by chance from <arg> */
  PACED,        /* nothing is lost, READS answers at the connection's rate; the
                   client asks for the next one with each it has */
  REQUEST_LOST, /* four requests at a time; one of READS is lost, and its copy
                   comes from before what has arrived since */
  GROWN,        /* the same with MANY, while the client's window doubles with
                   each answer up to 32 MiB, and requests enough to fill it */
  FOUR_OPEN,    /* the same, but with four requests at a time, as our client has;
                   one of the first five after the first is lost */
};
static const char *const names[] = {
  "nothing lost", "window closed", "ACKs overtaken", "opening ACK lost",
  "one segment lost", "four segments lost", "many reads", "a request lost",
  "a request lost, growing window", "a request lost, growing window, four open"
};

struct result {
  uint32_t got, wrong, beyond, resends, resets, waited, took, buffers, stale;
};

struct segment {
  uint32_t at, seq, ts;
  uint16_t len;
  uint8_t data[SEG];
};
struct ack {
  uint32_t at, ack, echo;
  uint16_t wnd;
  uint32_t seq, len;            /* a request has 72 bytes */
};

static enum scenario scenario;
static uint32_t arg;
static struct result res;
static struct dataplane_context dctx;
static struct flextcp_pl_flowst *fs;
static struct rte_mbuf *mb_rx, *mb_tx;
static uint32_t base;           /* sequence number of the answer's first byte */
static uint32_t sent;           /* segments with data that TAS has sent */
static uint32_t told;           /* highest edge that has reached TAS */
static uint32_t lost[4];

static struct segment *down;    /* to the client */
static unsigned down_h, down_t;
static struct ack up[QUEUE];    /* to TAS */
static struct ack late;
static unsigned up_h, up_t;

/* the client */
static uint8_t scale;
static uint32_t nxt, edge, held, unread, unread_frames, unacked, ack_at, acks;
static uint32_t last_new, away_until;
static uint32_t acked, stamp;   /* the last ACK, and the time stamp it echoes */
static unsigned quick = 16;     /* ACKs that also leave for a single segment */
static uint16_t last_field = 1;
static uint32_t wanted = REPLY; /* bytes the client has asked for */
static uint8_t *data, *have;
static uint32_t room = CLIENT_BUF; /* its buffer */
static uint32_t asked = 72;     /* bytes of its requests, the first one's too */
static uint32_t resend_at, again; /* when it sends the lost request again */

/* How the lost request comes again; the wide search sets these. */
static uint32_t lost_request, delay, period = ROUND;
static enum { BEFORE_READ, AFTER_ACK, AFTER_READ } copy;

/* the server */
static uint32_t written, used, head, received = 72, unfreed;

static uint8_t reply(uint32_t off)
{
  return (uint8_t) ((off * 131U) ^ (off >> 8) ^ (off >> 16));
}

static struct rte_mbuf *mbuf(void)
{
  struct rte_mbuf *mb = calloc(1, 4096);
  if (mb == NULL) abort();
  mb->buf_addr = mb + 1;
  mb->buf_len = (uint16_t) (4096 - sizeof(*mb));
  return mb;
}

static uint16_t client_packet(uint32_t seq, uint32_t ack, uint32_t echo,
    uint16_t flags, uint16_t wnd, int with_scale, uint16_t payload)
{
  struct pkt_tcp *p = mb_rx->buf_addr;
  uint8_t *opt = (uint8_t *) (p + 1);
  struct tcp_timestamp_opt *ts = (struct tcp_timestamp_opt *) opt;
  uint16_t optlen = with_scale ? 16 : 12;

  memset(p, 0, sizeof(*p) + optlen + payload);
  p->eth.src.addr[0] = 0x66;
  memcpy(&p->eth.dest, &eth_addr, ETH_ADDR_LEN);
  p->eth.type = t_beui16(ETH_TYPE_IP);
  ts->kind = TCP_OPT_TIMESTAMP;
  ts->length = sizeof(*ts);
  ts->ts_val = t_beui32(500 + cur_ts / 1000); /* a tick is 1 ms */
  ts->ts_ecr = t_beui32(echo);
  if (with_scale) {
    opt[10] = 3;
    opt[11] = 3;
    opt[12] = 10;
  }
  IPH_VHL_SET(&p->ip, 4, 5);
  p->ip.len = t_beui16(sizeof(p->ip) + sizeof(p->tcp) + optlen + payload);
  p->ip.proto = IP_PROTO_TCP;
  p->ip.src = t_beui32(0x0a000002U);
  p->ip.dest = t_beui32(0x0a000001U);
  p->tcp.src = t_beui16(50001);
  p->tcp.dest = t_beui16(4420);
  p->tcp.seqno = t_beui32(seq);
  p->tcp.ackno = t_beui32(ack);
  TCPH_HDRLEN_FLAGS_SET(&p->tcp, 5 + optlen / 4, flags);
  p->tcp.wnd = t_beui16(wnd);
  mb_rx->data_off = 0;
  mb_rx->data_len = mb_rx->pkt_len = sizeof(*p) + optlen + payload;
  return mb_rx->data_len;
}

/* Everything TAS has put into its send buffer goes on the wire. */
static void leave(void)
{
  unsigned i, k;
  uint16_t j;

  for (i = 0; i < dctx.tx_num; i++) {
    struct pkt_tcp *p = network_buf_buf(dctx.tx_handles[i]);
    uint16_t hdr = sizeof(p->ip) + TCPH_HDRLEN(&p->tcp) * 4;
    uint16_t len = f_beui16(p->ip.len) - hdr;
    const uint8_t *pay = (const uint8_t *) &p->ip + hdr;
    struct segment *s = &down[down_t % QUEUE];
    struct tcp_opts opts;
    int gone = 0;

    if (down_t - down_h == QUEUE || len > SEG ||
        tcp_parse_options(p, sizeof(p->eth) + hdr, &opts) != 0 ||
        opts.ts == NULL) abort();
    s->ts = f_beui32(opts.ts->ts_val);
    s->at = cur_ts + OWD;
    s->seq = f_beui32(p->tcp.seqno) - base;
    s->len = len;
    for (j = 0; j < len; j++) {
      s->data[j] = pay[j];
    }
    if (len != 0) {
      sent++;
      if ((int32_t) (s->seq + len - told) > 0) {
        res.beyond = MAX(res.beyond, s->seq + len - told);
      }
      for (k = 0; k < 4; k++) {
        if (lost[k] == sent) {
          gone = 1;
        }
      }
      if (scenario == LOSS_4 && lost[3] == 0 && s->seq + len == wanted) {
        lost[3] = sent;
        gone = 1;
      }
    }
    down_t += !gone;
  }
  dctx.tx_num = 0;
}

static uint16_t field(void)
{
  uint32_t unit = 1U << scale, old = edge - nxt;
  uint32_t left = held < room ? room - held : 0;
  uint32_t keep = MIN(old >> scale, 65535U), f = MIN(left >> scale, 65535U);

  if (f <= keep) {
    return keep;
  }
  return (f << scale) - old >= SEG ? f : (old + unit - 1) >> scale;
}

/* An ACK, or a request with the ACK in it. */
static void client_sends(uint32_t seq, uint32_t len)
{
  uint16_t f = field();
  struct ack a;

  if ((int32_t) (nxt + ((uint32_t) f << scale) - edge) > 0) {
    edge = nxt + ((uint32_t) f << scale);
  }
  a = (struct ack) { cur_ts + OWD, nxt, stamp, f, seq, len };
  acked = nxt;
  quick -= unacked != 0 && quick != 0;
  unacked = ack_at = 0;
  if (scenario == LOST_OPENING && last_field == 0 && f != 0) {
    scenario = CLOSED;
  } else if (scenario == OVERTAKEN && late.at == 0 &&
      (f == 0 || (++acks % 3 == 0 && down_h != down_t))) {
    late = a;
  } else {
    up[up_t++ % QUEUE] = a;
    if (late.at != 0) {
      late.at = a.at + arg;
      up[up_t++ % QUEUE] = late;
      late.at = 0;
    }
  }
  last_field = f;
}

static void client_acks(void)
{
  client_sends(asked, 0);
}

static void send_again(void)
{
  if (resend_at != 0 && resend_at <= cur_ts) {
    resend_at = 0;
    client_sends(again, 72);
  }
}

/* The next requests, as many as are to be open. */
static void ask(void)
{
  uint32_t open = scenario == GROWN ? 2 * room / REPLY + 3 : 4;

  while (asked < wanted / REPLY * 72 &&
      asked / 72 < (nxt - unread) / REPLY + open) {
    if (asked / 72 == lost_request) {
      again = asked;
      resend_at = cur_ts + delay;
    } else {
      client_sends(asked, 72);
    }
    asked += 72;
  }
}

/* Up to 64 frames, the ACK for them, then a read of up to 64 KiB. */
static void client_round(void)
{
  unsigned n;
  uint32_t i, from, to, old, freed, gain;
  int now = 0;

  for (n = 0; n < 64 && down_h != down_t && down[down_h % QUEUE].at <= cur_ts;
      n++, down_h++) {
    struct segment *s = &down[down_h % QUEUE];

    from = s->seq;
    to = s->seq + s->len;
    if ((int32_t) (s->ts - stamp) < 0) {
      res.stale++;
      now = 1;
      continue;
    }
    if (s->len == 0) {
      now |= (int32_t) (from - nxt) < 0;
      continue;
    }
    if ((int32_t) (to - nxt) <= 0 || (int32_t) (from - nxt) > 0 || nxt == edge) {
      now = 1;
    }
    /* also of old data, but not of what a closed window refuses (RFC 7323) */
    if ((int32_t) (from - acked) <= 0 && (int32_t) (to - acked) >= 0 &&
        (nxt != edge || (int32_t) (from - nxt) < 0)) {
      stamp = s->ts;
    }
    if ((int32_t) (from - nxt) < 0) from = nxt;
    if ((int32_t) (to - edge) > 0) to = edge;
    if ((int32_t) (to - from) <= 0) {
      continue;
    }
    held += SEG;
    for (i = from; i != to && i < wanted; i++) {
      data[i] = s->data[i - s->seq];
      have[i] = 1;
    }
    if (from == nxt) {
      while (nxt < wanted && have[nxt]) {
        nxt++;
      }
      unread += nxt - from;
      unacked++;
      if (paced && nxt / REPLY != from / REPLY) {
        now = 1;
        quick = 0; /* ntcp: it answers in time, so a single segment can wait */
      }
      if (scenario >= GROWN && nxt / REPLY != from / REPLY) {
        room = MIN(2 * room, BUF_32M);
      }
      res.waited = MAX(res.waited, cur_ts - last_new);
      last_new = cur_ts;
    }
  }
  if (copy == BEFORE_READ) {
    send_again();
  }
  if (now || unacked >= 2 || (unacked != 0 && (quick != 0 || nxt == edge))) {
    client_acks();
  } else if (unacked != 0 && ack_at == 0) {
    ack_at = cur_ts + 40000;
  }
  if (ack_at != 0 && ack_at <= cur_ts) {
    quick = 16;
    client_acks();
  }
  if (copy == AFTER_ACK) {
    send_again();
  }
  if (unread == 0) {
    return;
  }
  /* A read frees the frames it has emptied; out-of-order ones stay. */
  freed = MIN(unread, 65536U);
  unread -= freed;
  held -= MIN(held, unread == 0 ? (freed + SEG - 1) / SEG * SEG : freed);
  old = edge - nxt;
  if (old <= MAX(room / 2, 1023U)) {
    gain = ((uint32_t) field() << scale) - MIN(old, (uint32_t) field() << scale);
    if (gain >= (old < 1024 ? SEG : old)) {
      client_acks();
    }
  }
}

/* SPDK writes what the send buffer takes of the answers to what it has read. */
static void server(uint32_t buf)
{
  uint32_t n, i, due = wanted;

  if (scenario >= REQUEST_LOST) {
    due = received / 72 * REPLY;
  }
  n = MIN(due - written, buf - used);
  if (n == 0 && unfreed == 0) {
    return;
  }
  for (i = 0; i < n; i++) {
    ((uint8_t *) tas_shm)[fs->tx_base + head] = reply(written + i);
    head = (head + 1) % buf;
  }
  written += n;
  used += n;
  mb_tx->data_off = 0;
  if (fast_flows_bump(&dctx, accepted->flow_id, fs->bump_seq + 1, unfreed, n, 0,
        (struct network_buf_handle *) mb_tx, cur_ts) == 0) {
    leave();
  }
  unfreed = 0;
}

static void run(uint32_t buf)
{
  struct flexnic_info info;
  struct app_context actx;
  struct app_doorbell db;
  struct listener *l;
  struct dataplane_context *ctx_arr[1] = { &dctx };
  struct tcp_opts opts;
  const struct pkt_tcp *p;
  const uint8_t *o;
  uint32_t n, i, start;
  unsigned k, ids[2];
  uint16_t bytes[2];
  int polled;

  memset(&config, 0, sizeof(config));
  config.ip = 0x0a000001U;
  config.shm_len = SHM_SIZE;
  config.tcp_rxbuf_len = config.tcp_txbuf_len = buf;
  config.tcp_handshake_to = 100000;
  config.tcp_handshake_retries = 3;
  config.nic_rx_len = config.nic_tx_len = 64;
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
  cur_ts = 10000;

  tas_shm = mmap(NULL, SHM_SIZE, PROT_READ | PROT_WRITE,
      MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  fp_state = mmap(NULL, sizeof(*fp_state), PROT_READ | PROT_WRITE,
      MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  down = calloc(QUEUE, sizeof(*down));
  data = calloc(1, wanted);
  have = calloc(1, wanted);
  if (tas_shm == MAP_FAILED || fp_state == MAP_FAILED || down == NULL ||
      data == NULL || have == NULL) abort();
  mb_rx = mbuf();
  mb_tx = mbuf();
  memset(&db, 0, sizeof(db));
  memset(&actx, 0, sizeof(actx));
  actx.doorbell = &db;
  util_timeout_init(&timeout_mgr, timeout_cb, NULL);
  if (qman_thread_init(&dctx) != 0 || packetmem_init() != 0 ||
      nicif_init() != 0 || tcp_init() != 0 || cc_init() != 0 ||
      tcp_listen(&actx, 1, 4420, 8, 0, &l) != 0 ||
      tcp_accept(&actx, 2, l, 0) != 0) abort();

  /* The handshake: 65,535 bytes, unscaled, and a scale of 10. */
  n = client_packet(99999, 0, 0, TCP_SYN, 65535, 1, 0);
  if (tcp_packet(mb_rx->buf_addr, n, 0, 0) != 0) abort();
  tcp_poll();
  if (accepted == NULL) abort();
  fs = fp_state->flowst + accepted->flow_id;
  if (fast_kernel_poll(&dctx, (struct network_buf_handle *) mb_tx, cur_ts) != 0 ||
      dctx.tx_num != 1) abort();
  p = network_buf_buf(dctx.tx_handles[0]);
  o = (const uint8_t *) (p + 1);
  for (i = 0; i + 20 < TCPH_HDRLEN(&p->tcp) * 4U && o[i] != 0; i += o[i + 1]) {
    if (o[i] == 3) {
      scale = 10;
    }
  }
  base = f_beui32(p->tcp.seqno) + 1;
  dctx.tx_num = 0;

  /* The read request of 72 bytes, which carries the window as well. */
  edge = 65535;
  told = edge = (uint32_t) field() << scale;
  client_packet(100000, base, 0, TCP_ACK | TCP_PSH, told >> scale, 0, 72);
  if (tcp_parse_options(mb_rx->buf_addr, mb_rx->data_len, &opts) != 0) abort();
  fast_flows_packet(&dctx, (struct network_buf_handle *) mb_rx, fs, &opts,
      cur_ts);
  dctx.tx_num = dctx.arx_num = 0;
  if (scenario == CLOSED || scenario == OVERTAKEN) {
    away_until = cur_ts + AWAY;
  } else if (scenario == LOST_OPENING) {
    away_until = cur_ts + (50U << arg);
  }

  start = last_new = cur_ts;
  while (nxt < wanted && cur_ts - start < LIMIT) {
    server(buf);
    /* Two segments per us, as 25 Gbit/s allow. */
    for (k = 0; k < 2 && to_send != 0; k++) {
      to_send -= MIN(to_send, SEG);
      mb_tx->data_off = 0;
      fast_flows_qman(&dctx, accepted->flow_id,
          (struct network_buf_handle *) mb_tx, cur_ts);
      leave();
    }
    for (k = paced ? qman_poll(&dctx.qman, 2, ids, bytes) : 0; k > 0; k--) {
      mb_tx->data_off = 0;
      fast_flows_qman(&dctx, accepted->flow_id,
          (struct network_buf_handle *) mb_tx, cur_ts);
      leave();
    }
    /* The slow path looks for what is late, the fast path does what it asks. */
    cc_poll(cur_ts);
    do {
      mb_tx->data_off = 0;
      polled = fast_kernel_poll(&dctx, (struct network_buf_handle *) mb_tx,
          cur_ts);
      /* 0 says that the buffer has left, and only then may it have */
      res.buffers += (polled == 0) != (dctx.tx_num != 0);
      leave();
    } while (polled >= 0);
    /* ACKs reach TAS in the order of their times. */
    for (i = up_h; i != up_t; i++) {
      struct ack *a = &up[i % QUEUE];
      if (a->at == 0 || a->at > cur_ts) {
        up_h += (a->at == 0 && i == up_h);
        continue;
      }
      if (a->ack + ((uint32_t) a->wnd << scale) > told) {
        told = a->ack + ((uint32_t) a->wnd << scale);
      }
      client_packet(100000 + a->seq, base + a->ack, a->echo, TCP_ACK, a->wnd, 0,
          a->len);
      a->at = 0;
      if (tcp_parse_options(mb_rx->buf_addr, mb_rx->data_len, &opts) != 0) abort();
      fast_flows_packet(&dctx, (struct network_buf_handle *) mb_rx, fs, &opts,
          cur_ts);
      for (k = 0; k < dctx.arx_num; k++) {
        used -= dctx.arx_cache[k].msg.connupdate.tx_bump;
        received += dctx.arx_cache[k].msg.connupdate.rx_bump;
        unfreed += dctx.arx_cache[k].msg.connupdate.rx_bump;
      }
      dctx.arx_num = 0;
      leave();
      /* With requests, SPDK answers each before the next packet, and all leaves
       * at once: no later window hides a wrong one. */
      while (asked != 72) {
        server(buf);
        if (to_send == 0) {
          break;
        }
        to_send -= MIN(to_send, SEG);
        mb_tx->data_off = 0;
        fast_flows_qman(&dctx, accepted->flow_id,
            (struct network_buf_handle *) mb_tx, cur_ts);
        leave();
      }
    }
    if (cur_ts % period == 0 && cur_ts >= away_until) {
      client_round();
      if (scenario >= REQUEST_LOST) {
        send_again();
        ask();
      }
    }
    /* Nothing on its way: on to the next 50 us. */
    cur_ts += (to_send == 0 && down_h == down_t && up_h == up_t ? 50 : 1);
  }

  res.got = nxt;
  for (i = 0; i < nxt; i++) {
    res.wrong += data[i] != reply(i);
  }
  res.took = cur_ts - start;
  res.waited = MAX(res.waited, cur_ts - last_new);
  res.resends = kstats.kernel_rexmit;
  res.resets = fs->cnt_tx_drops;
}

static int failures;

static uint32_t whole(enum scenario s)
{
  return s == GROWN ? MANY * REPLY :
      s == PACED || s >= REQUEST_LOST ? READS * REPLY : REPLY;
}

static struct result result(uint32_t buf, enum scenario s, uint32_t a)
{
  struct result r;
  int pfd[2], st;
  pid_t pid;
  uint32_t x = a * 2654435761U + 1;
  int late = s == CLEAN || s == CLOSED || s == OVERTAKEN || s == PACED;
  const char *size = buf == BUF_64K ? "64 KiB" : "32 MiB";

  fflush(stdout);
  if (pipe(pfd) != 0 || (pid = fork()) < 0) abort();
  if (pid == 0) {
    scenario = s;
    arg = a;
    paced = s == PACED;
    wanted = whole(s);
    if (s >= REQUEST_LOST) {
      static const uint32_t delays[] = { 50, 300, 2000, 200000 };
      static const uint32_t grown[] = { 2, 5, 9, 20, 300, 400 };
      lost_request = s == GROWN ? grown[a % 6] : 1 + (s == FOUR_OPEN ? a / 12 : a);
      delay = delays[a % 4];
      copy = a % 3;
      period = 50;
    }
    if (s == LOSS_1) {
      lost[0] = a + 1;
    } else if (s == LOSS_4) {
      lost[0] = 1 + x % 30;
      lost[1] = 1 + (x >> 8) % 60;
      lost[2] = 1 + (x >> 16) % 90;
    }
    run(buf);
    _exit(write(pfd[1], &res, sizeof(res)) != sizeof(res));
  }
  close(pfd[1]);
  st = read(pfd[0], &r, sizeof(r)) != sizeof(r);
  close(pfd[0]);
  if (st != 0 || waitpid(pid, &st, 0) < 0 || st != 0) {
    fprintf(stderr, "FAIL: %s, %s (%u): the simulation ended early\n", size,
        names[s], a);
    exit(1);
  }
  if (r.got != whole(s)) {
    fprintf(stderr, "FAIL: %s, %s (%u): the connection stands still: "
        "%u of %u bytes after %u ms\n", size, names[s], a, r.got, whole(s),
        r.took / 1000);
    failures++;
  }
  if (r.wrong != 0) {
    fprintf(stderr, "FAIL: %s, %s (%u): %u wrong bytes\n", size, names[s], a,
        r.wrong);
    failures++;
  }
  if (r.stale != 0) {
    fprintf(stderr, "FAIL: %s, %s (%u): the client dropped %u segments with an "
        "old time stamp\n", size, names[s], a, r.stale);
    failures++;
  }
  if (r.buffers != 0) {
    fprintf(stderr, "FAIL: %s, %s (%u): %u buffers left and were free as well, "
        "or neither\n", size, names[s], a, r.buffers);
    failures++;
  }
  if (r.beyond != 0) {
    fprintf(stderr, "FAIL: %s, %s (%u): TAS sent %u bytes beyond the client's "
        "window\n", size, names[s], a, r.beyond);
    failures++;
  }
  if (late && r.got == whole(s) && (r.resends != 0 || r.resets != 0 ||
        r.took > (s == PACED ? 1000000 : AWAY + 1000))) {
    fprintf(stderr, "FAIL: %s, %s (%u): TAS waited for a timer or sent again "
        "although nothing was lost: %u us, %u resends, %u resets\n", size,
        names[s], a, r.took, r.resends, r.resets);
    failures++;
  }
  return r;
}

/* The worst of <n> runs. */
static void sweep(uint32_t buf, enum scenario s, unsigned n)
{
  struct result r, w;
  unsigned i, complete = 0;

  memset(&w, 0, sizeof(w));
  for (i = 0; i < n; i++) {
    r = result(buf, s, i);
    complete += r.got == whole(s) && r.wrong == 0;
    w.wrong += r.wrong;
    w.beyond = MAX(w.beyond, r.beyond);
    w.waited = MAX(w.waited, r.waited);
    w.took = MAX(w.took, r.took);
    w.resends = MAX(w.resends, r.resends);
  }
  printf("%s, %s: %u of %u answers whole, at most %u bytes beyond the window, "
      "%u resends by the timer, %.1f ms without a new byte, %.1f ms in all\n",
      buf == BUF_64K ? "64 KiB" : "32 MiB", names[s], complete, n, w.beyond,
      w.resends, w.waited / 1000.0, w.took / 1000.0);
}

int main(void)
{
  static const uint32_t bufs[2] = { BUF_64K, BUF_32M };
  unsigned i;

  for (i = 0; i < 2; i++) {
    sweep(bufs[i], CLEAN, 1);
    sweep(bufs[i], CLOSED, 1);
    sweep(bufs[i], OVERTAKEN, 40);
    sweep(bufs[i], LOST_OPENING, 7);
    sweep(bufs[i], LOSS_1, 92);
    sweep(bufs[i], LOSS_4, 30);
    sweep(bufs[i], PACED, 1);
    sweep(bufs[i], REQUEST_LOST, 24);
  }
  sweep(BUF_32M, GROWN, 12);
  sweep(BUF_32M, FOUR_OPEN, 60);
  if (failures != 0) {
    fprintf(stderr, "%d failure(s)\n", failures);
    return 1;
  }
  puts("PASS: 128 KiB reach a client with a window of 64 KiB");
  return 0;
}
