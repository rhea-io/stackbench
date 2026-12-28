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

/* Hardware-free test exercising 32 MiB per-direction TCP window scaling,
 * >64 KiB out-of-order receive trimming, initial peer window adherence,
 * and 64-bit congestion-control rate math
 * across the real packetmem.c, nicif.c, tcp.c, cc.c, and fast_flows.c. No DPDK
 * EAL, hugepages, or NIC is used. */
#include <limits.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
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

#define BUF_32M (32U * 1024U * 1024U)
#define SHM_SIZE (512ULL * 1024ULL * 1024ULL)
#define TEST_LOCAL_IP  0x0a000001U
#define TEST_REMOTE_IP 0x0a000002U
#define TEST_WSCALE_KIND 3

/* Globals required by slow/fast path units. */
struct configuration config;
struct flexnic_info *tas_info;
struct flextcp_pl_mem *fp_state;
void *tas_shm;
struct rte_ether_addr eth_addr = {
  .addr_bytes = {0x02, 0x00, 0x00, 0x00, 0x00, 0x01}
};
struct timeout_manager timeout_mgr;
struct kernel_statistics kstats;
uint32_t cur_ts = 1000;
int kernel_notifyfd = -1;
struct dataplane_context **ctxs;
#ifdef STACKBENCH_USEFUL_CPU
unsigned slow_handled;
#endif

static int failures;
static uint32_t ktx_read_pos;

#define CHECK(cond, fmt, ...) do { \
  if (!(cond)) { \
    fprintf(stderr, "FAIL: " fmt "\n", ##__VA_ARGS__); \
    failures++; \
  } \
} while (0)

/* ---- Stubs for slow path dependencies ---- */
int routing_resolve(struct nicif_completion *comp, uint32_t ip, uint64_t *mac)
{
  (void) comp; (void) ip;
  *mac = 0x665544332211ULL;
  return 0;
}

int arp_request(struct nicif_completion *comp, uint32_t ip, uint64_t *mac)
{
  (void) comp; (void) ip;
  *mac = 0x665544332211ULL;
  return 0;
}

void arp_packet(const void *pkt, uint16_t len) { (void) pkt; (void) len; }
void kni_packet(const void *pkt, uint16_t len) { (void) pkt; (void) len; }
uint8_t rte_hash_crc32_alg = CRC32_SSE42;

void appif_conn_opened(struct connection *c, int status)
{ (void) c; (void) status; }
void appif_conn_closed(struct connection *c, int status)
{ (void) c; (void) status; }
void appif_accept_conn(struct connection *c, int status)
{ (void) c; (void) status; }
void appif_listen_newconn(struct listener *l, uint32_t rip, uint16_t rport)
{ (void) l; (void) rip; (void) rport; }
void notify_fastpath_core(unsigned core) { (void) core; }
void notify_appctx(struct flextcp_pl_appctx *ctx, uint64_t cur_tsc)
{ (void) ctx; (void) cur_tsc; }

/* ---- Stubs for fast path dependencies ---- */
int qman_set(struct qman_thread *t, uint32_t id, uint32_t rate,
    uint32_t avail, uint16_t max_chunk, uint8_t flags)
{
  (void) t; (void) id; (void) rate; (void) avail;
  (void) max_chunk; (void) flags;
  return 0;
}

void fast_actx_rxq_pf(struct dataplane_context *ctx,
    struct flextcp_pl_appctx *actx)
{ (void) ctx; (void) actx; }

int fast_actx_rxq_alloc(struct dataplane_context *ctx,
    struct flextcp_pl_appctx *actx, struct flextcp_pl_arx **arx)
{
  static struct flextcp_pl_arx dummy;
  (void) ctx; (void) actx;
  *arx = &dummy;
  return 0;
}

/* ---- Packet construction & option inspection helpers ---- */
static struct rte_mbuf *mbuf_alloc(void)
{
  struct rte_mbuf *mb = calloc(1, 4096);
  if (mb == NULL)
    abort();
  mb->data_off = 0;
  mb->buf_addr = (uint8_t *) (mb + 1);
  mb->buf_len = (uint16_t) (4096 - sizeof(*mb));
  return mb;
}

static int find_wscale_opt(const struct pkt_tcp *p, uint16_t pkt_len,
    uint8_t *shift_out)
{
  uint16_t opts_len = TCPH_HDRLEN(&p->tcp) * 4 - 20;
  const uint8_t *opt = (const uint8_t *) (p + 1);
  uint16_t off = 0;

  if (TCPH_HDRLEN(&p->tcp) < 5 || sizeof(*p) + opts_len > pkt_len)
    return 0;
  while (off < opts_len) {
    uint8_t kind = opt[off];
    if (kind == TCP_OPT_END_OF_OPTIONS)
      break;
    if (kind == TCP_OPT_NO_OP) {
      off++;
      continue;
    }
    if (off + 2 > opts_len)
      break;
    uint8_t olen = opt[off + 1];
    if (olen < 2 || off + olen > opts_len)
      break;
    if (kind == TEST_WSCALE_KIND && olen == 3) {
      *shift_out = opt[off + 2];
      return 1;
    }
    off += olen;
  }
  return 0;
}

static const struct pkt_tcp *pull_ktx_pkt(uint16_t *len_out)
{
  volatile struct flextcp_pl_ktx *ring =
      (volatile struct flextcp_pl_ktx *)
      ((uint8_t *) tas_shm + fp_state->kctx[0].tx_base);
  volatile struct flextcp_pl_ktx *ktx = &ring[ktx_read_pos];
  if (ktx->type != FLEXTCP_PL_KTX_PACKET)
    return NULL;
  *len_out = ktx->msg.packet.len;
  const struct pkt_tcp *p =
      (const struct pkt_tcp *) ((uint8_t *) tas_shm + ktx->msg.packet.addr);
  ktx->type = FLEXTCP_PL_KTX_INVALID;
  ktx_read_pos = (ktx_read_pos + 1) % config.nic_tx_len;
  return p;
}

static uint16_t build_ctrl_pkt_ts(uint8_t *buf, uint32_t src_ip,
    uint16_t src_port, uint32_t dst_ip, uint16_t dst_port, uint32_t seq,
    uint32_t ack, uint16_t flags, uint16_t wnd, int with_wscale,
    uint8_t wscale_shift, uint32_t ts_val)
{
  struct pkt_tcp *p = (struct pkt_tcp *) buf;
  uint8_t *opt = (uint8_t *) (p + 1);
  uint16_t off = 0, optlen, total;

  memset(buf, 0, 128);
  p->eth.src.addr[0] = 0x66;
  memcpy(&p->eth.dest, &eth_addr, ETH_ADDR_LEN);
  p->eth.type = t_beui16(ETH_TYPE_IP);

  /* Timestamp option (10 bytes) */
  struct tcp_timestamp_opt *ts = (struct tcp_timestamp_opt *) (opt + off);
  ts->kind = TCP_OPT_TIMESTAMP;
  ts->length = sizeof(*ts);
  ts->ts_val = t_beui32(ts_val);
  ts->ts_ecr = t_beui32(500);
  off += sizeof(*ts);

  if (with_wscale) {
    opt[off] = TEST_WSCALE_KIND;
    opt[off + 1] = 3;
    opt[off + 2] = wscale_shift;
    off += 3;
  }

  optlen = (off + 3) & ~3;
  total = (uint16_t) (sizeof(*p) + optlen);

  IPH_VHL_SET(&p->ip, 4, 5);
  p->ip.len = t_beui16(total - offsetof(struct pkt_tcp, ip));
  p->ip.ttl = 64;
  p->ip.proto = IP_PROTO_TCP;
  p->ip.src = t_beui32(src_ip);
  p->ip.dest = t_beui32(dst_ip);

  p->tcp.src = t_beui16(src_port);
  p->tcp.dest = t_beui16(dst_port);
  p->tcp.seqno = t_beui32(seq);
  p->tcp.ackno = t_beui32(ack);
  TCPH_HDRLEN_FLAGS_SET(&p->tcp, 5 + optlen / 4, flags);
  p->tcp.wnd = t_beui16(wnd);
  return total;
}

static uint16_t build_ctrl_pkt(uint8_t *buf, uint32_t src_ip, uint16_t src_port,
    uint32_t dst_ip, uint16_t dst_port, uint32_t seq, uint32_t ack,
    uint16_t flags, uint16_t wnd, int with_wscale, uint8_t wscale_shift)
{
  return build_ctrl_pkt_ts(buf, src_ip, src_port, dst_ip, dst_port, seq, ack,
      flags, wnd, with_wscale, wscale_shift, 1000);
}

static void feed_data_seg(struct dataplane_context *dctx, struct rte_mbuf *mb,
    struct flextcp_pl_flowst *fs, uint16_t rport, uint16_t lport,
    uint32_t seq, uint32_t ack, uint16_t wnd, uint16_t pay_len, uint32_t ts_val)
{
  uint8_t *buf = (uint8_t *) mb->buf_addr;
  uint16_t hdr_len = build_ctrl_pkt_ts(buf, TEST_REMOTE_IP, rport,
      TEST_LOCAL_IP, lport, seq, ack, TCP_ACK, wnd, 0, 0, ts_val);
  struct pkt_tcp *dp = (struct pkt_tcp *) buf;
  struct tcp_opts fopts;

  memset(buf + hdr_len, 0x5A, pay_len);
  dp->ip.len = t_beui16(f_beui16(dp->ip.len) + pay_len);
  mb->data_off = 0;
  mb->data_len = (uint16_t) (hdr_len + pay_len);
  mb->pkt_len = (uint16_t) (hdr_len + pay_len);
  CHECK(tcp_parse_options(dp, (uint16_t) (hdr_len + pay_len), &fopts) == 0,
      "fast tcp_parse_options failed on data seg");
  dctx->tx_num = 0;
  fast_flows_packet(dctx, (struct network_buf_handle *) mb, fs, &fopts, ts_val);
}

static void timeout_cb(struct timeout *to, uint8_t type, void *opaque)
{
  (void) opaque;
  tcp_timeout(to, type);
}

int main(void)
{
  struct flexnic_info info;
  struct dataplane_context dctx;
  struct dataplane_context *dctx_arr[1] = { &dctx };
  struct app_context actx;
  struct app_doorbell db;
  struct connection *c_active = NULL, *c_active_nows = NULL;
  struct listener *lst = NULL;
  const struct pkt_tcp *pkt;
  uint16_t pkt_len;
  uint8_t shift = 0;
  struct rte_mbuf *mb_rx, *mb_tx;
  uint8_t *rxbuf;

  /* Prepare simulated shared memory & slow/fast path state. */
  memset(&config, 0, sizeof(config));
  config.ip = TEST_LOCAL_IP;
  config.shm_len = SHM_SIZE;
  config.tcp_rxbuf_len = BUF_32M;
  config.tcp_txbuf_len = BUF_32M;
  config.tcp_handshake_to = 100000;
  config.tcp_handshake_retries = 3;
  config.nic_rx_len = 16;
  config.nic_tx_len = 16;
  config.fp_xsumoffload = 0;
  config.tcp_rtt_init = 50;
  config.tcp_link_bw = 10;
  config.cc_algorithm = CONFIG_CC_DCTCP_RATE;
  config.cc_dctcp_init = 25000000;
  config.cc_dctcp_min = 10000;
  config.cc_dctcp_minpkts = 1;
  config.cc_dctcp_step = 10000;
  config.cc_dctcp_weight = UINT32_MAX / 16;
  config.cc_control_interval = 2;
  config.cc_control_granularity = 50;
  config.cc_rexmit_ints = 4;

  memset(&info, 0, sizeof(info));
  info.flags = FLEXNIC_FLAG_READY;
  info.cores_num = 1;
  info.dma_mem_size = SHM_SIZE;
  tas_info = &info;

  tas_shm = mmap(NULL, SHM_SIZE, PROT_READ | PROT_WRITE,
      MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  if (tas_shm == MAP_FAILED) {
    fprintf(stderr, "FAIL: mmap tas_shm failed\n");
    return 1;
  }
  fp_state = calloc(1, sizeof(*fp_state));
  if (fp_state == NULL) {
    fprintf(stderr, "FAIL: calloc fp_state failed\n");
    return 1;
  }

  mb_rx = mbuf_alloc();
  mb_tx = mbuf_alloc();
  rxbuf = (uint8_t *) mb_rx->buf_addr;

  memset(&dctx, 0, sizeof(dctx));
  dctx.id = 0;
  ctxs = dctx_arr;
  memset(&db, 0, sizeof(db));
  memset(&actx, 0, sizeof(actx));
  actx.doorbell = &db;

  util_timeout_init(&timeout_mgr, timeout_cb, NULL);
  CHECK(packetmem_init() == 0, "packetmem_init failed");
  CHECK(nicif_init() == 0, "nicif_init failed");
  CHECK(tcp_init() == 0, "tcp_init failed");
  CHECK(cc_init() == 0, "cc_init failed");

  /* 1. Active open with 32 MiB rx/tx buffers:
   *    - SYN must carry WScale shift=10 AND unscaled wire wnd=65535 (RFC 7323 §2.2).
   *    - Peer SYN-ACK carries WScale shift=10 and unscaled wnd=4096 -> flowst
   *      gets 32 MiB lengths AND rx_remote_avail == 4096 (not 32 MiB!).
   *    - 3rd handshake ACK advertises scaled window 32768 (32 MiB). */
  CHECK(tcp_open(&actx, 0x101, TEST_REMOTE_IP, 8080, 0, &c_active) == 0,
      "tcp_open failed");
  pkt = pull_ktx_pkt(&pkt_len);
  CHECK(pkt != NULL && (TCPH_FLAGS(&pkt->tcp) & TCP_SYN) != 0,
      "active open did not emit SYN");
  if (pkt != NULL) {
    int has_ws = find_wscale_opt(pkt, pkt_len, &shift);
    uint16_t syn_wnd = f_beui16(pkt->tcp.wnd);
    CHECK(has_ws && shift == 10,
        "active SYN window scale missing or wrong (present=%d shift=%u, expected shift=10)",
        has_ws, shift);
    CHECK(syn_wnd == 65535U,
        "active SYN wire wnd=%u (expected unscaled 65535 per RFC 7323 §2.2)",
        syn_wnd);
  }

  /* Feed peer SYN-ACK with WScale shift=10 and initial window 4096. */
  uint16_t synack_len = build_ctrl_pkt(rxbuf, TEST_REMOTE_IP, 8080,
      TEST_LOCAL_IP, c_active->local_port, 5000, c_active->local_seq + 1,
      TCP_SYN | TCP_ACK, 4096, 1, 10);
  CHECK(tcp_packet(rxbuf, synack_len, 0, 0) == 0, "SYN-ACK tcp_packet failed");

  struct flextcp_pl_flowst *fs = fp_state->flowst + c_active->flow_id;
  CHECK(fs->rx_len == BUF_32M && fs->tx_len == BUF_32M,
      "flowst lengths wrong: rx_len=%u tx_len=%u (expected %u)",
      fs->rx_len, fs->tx_len, BUF_32M);
  CHECK(fs->rx_remote_avail == 4096U,
      "initial active rx_remote_avail=%u (expected SYN-ACK wnd 4096, not 32 MiB)",
      fs->rx_remote_avail);

  /* Pull 3rd handshake ACK: should advertise scaled window 32768 (32 MiB). */
  pkt = pull_ktx_pkt(&pkt_len);
  CHECK(pkt != NULL && (TCPH_FLAGS(&pkt->tcp) & TCP_ACK) != 0,
      "active open did not emit 3rd-handshake ACK");
  if (pkt != NULL) {
    uint16_t wire_wnd = f_beui16(pkt->tcp.wnd);
    CHECK(((uint32_t) wire_wnd << 10) == BUF_32M,
        "3rd handshake ACK wire wnd=%u (scaled=%u, expected 32768 -> %u)",
        wire_wnd, (uint32_t) wire_wnd << 10, BUF_32M);
  }

  /* 1b. Active open to peer WITHOUT WScale option -> must fall back to scale 0. */
  CHECK(tcp_open(&actx, 0x102, TEST_REMOTE_IP, 8081, 0, &c_active_nows) == 0,
      "tcp_open (no-wscale) failed");
  pkt = pull_ktx_pkt(&pkt_len);
  CHECK(pkt != NULL && (TCPH_FLAGS(&pkt->tcp) & TCP_SYN) != 0,
      "active no-wscale open did not emit SYN");
  synack_len = build_ctrl_pkt(rxbuf, TEST_REMOTE_IP, 8081,
      TEST_LOCAL_IP, c_active_nows->local_port, 6000,
      c_active_nows->local_seq + 1, TCP_SYN | TCP_ACK, 8192, 0, 0);
  CHECK(tcp_packet(rxbuf, synack_len, 0, 0) == 0,
      "no-wscale SYN-ACK tcp_packet failed");
  pkt = pull_ktx_pkt(&pkt_len);
  CHECK(pkt != NULL && (TCPH_FLAGS(&pkt->tcp) & TCP_ACK) != 0,
      "active no-wscale open did not emit 3rd-handshake ACK");
  if (pkt != NULL) {
    uint16_t wire_wnd = f_beui16(pkt->tcp.wnd);
    CHECK(wire_wnd == 65535U,
        "active no-wscale 3rd ACK wire wnd=%u (expected unscaled 65535)",
        wire_wnd);
  }
  {
    struct flextcp_pl_flowst *fs_an = fp_state->flowst + c_active_nows->flow_id;
    struct tcp_opts fopts;
    CHECK(fs_an->rx_remote_avail == 8192U,
        "active no-wscale initial rx_remote_avail=%u (expected 8192)",
        fs_an->rx_remote_avail);
    uint16_t ack_len = build_ctrl_pkt(rxbuf, TEST_REMOTE_IP, 8081,
        TEST_LOCAL_IP, c_active_nows->local_port, fs_an->rx_next_seq,
        fs_an->tx_next_seq, TCP_ACK, 12345, 0, 0);
    mb_rx->data_off = 0;
    mb_rx->data_len = ack_len;
    mb_rx->pkt_len = ack_len;
    CHECK(tcp_parse_options((struct pkt_tcp *) rxbuf, ack_len, &fopts) == 0,
        "parse opts failed on active no-wscale ACK");
    fast_flows_packet(&dctx, (struct network_buf_handle *) mb_rx, fs_an,
        &fopts, 1500);
    CHECK(fs_an->rx_remote_avail == 12345U,
        "active no-wscale peer rx_remote_avail=%u (expected unscaled 12345)",
        fs_an->rx_remote_avail);
  }

  /* 2. Fast path TX & RX at 32 MiB in flight on c_active:
   *    (a) Peer ACK with wire wnd=32768 -> rx_remote_avail MUST be 32 MiB.
   *    (b) With tx_avail=32 MiB, tcp_txavail MUST be 32 MiB.
   *    (c) Receiving 1024 B data triggers ACK with wire wnd == (32MiB-1024)>>10 == 32767.
   *    (d) Sending a segment via fast_flows_qman advertises wire wnd == 32767.
   *    (e) Scaled zero-window reopen in fast_flows_bump: rx_avail=512 (512>>10==0)
   *        + rx_bump=1024 -> rx_avail=1536 (1536>>10==1) MUST emit window update.
   *    (f) Out-of-order receive > 64 KiB with overlapping retransmit:
   *        tcp_trim_rxbuf must not truncate rx_ooo_len to 16 bits.
   *    (g) The field is rounded down, so the edge on the wire moves back by up to
   *        1,023 B: a byte below the highest edge ever offered MUST be accepted. */
  {
    struct tcp_opts fopts;
    /* (a) Pure ACK from peer advertising wire wnd=32768 (32 MiB scaled). */
    uint16_t ack_len = build_ctrl_pkt(rxbuf, TEST_REMOTE_IP, 8080,
        TEST_LOCAL_IP, c_active->local_port, fs->rx_next_seq, fs->tx_next_seq,
        TCP_ACK, 32768, 0, 0);
    mb_rx->data_off = 0;
    mb_rx->data_len = ack_len;
    mb_rx->pkt_len = ack_len;
    CHECK(tcp_parse_options((struct pkt_tcp *) rxbuf, ack_len, &fopts) == 0,
        "fast tcp_parse_options failed on ACK");
    fs->rx_remote_avail = 0;
    fast_flows_packet(&dctx, (struct network_buf_handle *) mb_rx, fs, &fopts, 2000);
    CHECK(fs->rx_remote_avail == BUF_32M,
        "fast_flows_packet rx_remote_avail=%u (expected %u = 32 MiB)",
        fs->rx_remote_avail, BUF_32M);

    /* (b) Full 32 MiB send window available in flight. */
    fs->tx_avail = BUF_32M;
    fs->tx_sent = 0;
    uint32_t can_send = tcp_txavail(fs, NULL);
    CHECK(can_send == BUF_32M,
        "tcp_txavail=%u (expected %u = 32 MiB in flight)", can_send, BUF_32M);

    /* (c) Receive 1024 B data -> ACK wire wnd must be (32 MiB - 1024) >> 10 = 32767. */
    feed_data_seg(&dctx, mb_rx, fs, 8080, c_active->local_port,
        fs->rx_next_seq, fs->tx_next_seq, 32768, 1024, 2100);
    CHECK(dctx.tx_num == 1,
        "data packet did not trigger fast-path ACK (tx_num=%u)", dctx.tx_num);
    if (dctx.tx_num >= 1) {
      struct pkt_tcp *ap = network_buf_bufoff(dctx.tx_handles[0]);
      uint16_t ack_wnd = f_beui16(ap->tcp.wnd);
      CHECK(ack_wnd == 32767 && ((uint32_t) ack_wnd << 10) == BUF_32M - 1024,
          "fast-path ACK wire wnd=%u (expected 32767 -> %u B)",
          ack_wnd, BUF_32M - 1024);
    }

    /* (d) fast_flows_qman data segment advertises scaled wnd == 32767. */
    mb_tx->data_off = 0;
    mb_tx->data_len = 0;
    mb_tx->pkt_len = 0;
    dctx.tx_num = 0;
    CHECK(fast_flows_qman(&dctx, c_active->flow_id,
          (struct network_buf_handle *) mb_tx, 2200) == 0 && dctx.tx_num == 1,
        "fast_flows_qman did not transmit segment");
    if (dctx.tx_num >= 1) {
      struct pkt_tcp *sp = network_buf_buf(dctx.tx_handles[0]);
      uint16_t seg_wnd = f_beui16(sp->tcp.wnd);
      CHECK(seg_wnd == 32767,
          "fast_flows_qman wire wnd=%u (expected 32767)", seg_wnd);
    }

    /* (e) Zero-window reopen when rx_avail crosses from <1024 (scaled 0) to >=1024 (scaled 1). */
    fs->tx_avail = 0;
    fs->rx_avail = 512; /* wire wnd == 512 >> 10 == 0 */
    mb_tx->data_off = 0;
    dctx.tx_num = 0;
    int bret = fast_flows_bump(&dctx, c_active->flow_id, fs->bump_seq + 1,
        1024, 0, 0, (struct network_buf_handle *) mb_tx, 2300);
    CHECK(bret == 0 && dctx.tx_num == 1,
        "scaled zero-window reopen did not emit window update (ret=%d tx_num=%u)",
        bret, dctx.tx_num);
    if (dctx.tx_num >= 1) {
      struct pkt_tcp *wp = network_buf_buf(dctx.tx_handles[0]);
      uint16_t upd_wnd = f_beui16(wp->tcp.wnd);
      CHECK(upd_wnd == 1,
          "zero-window reopen wire wnd=%u (expected 1 for rx_avail=1536 >> 10)",
          upd_wnd);
    }

    /*     No update for a window that was open, nor when data leaves anyway. */
    mb_tx->data_off = 0;
    dctx.tx_num = 0;
    fast_flows_bump(&dctx, c_active->flow_id, fs->bump_seq + 1, 4096, 0, 0,
        (struct network_buf_handle *) mb_tx, 2300);
    CHECK(fs->rx_avail == 5632 && dctx.tx_num == 0,
        "4096 bytes freed in an open window: rx_avail=%u, %u window updates "
        "(expected 5632, 0)", fs->rx_avail, dctx.tx_num);
    fs->rx_avail = 512;
    mb_tx->data_off = 0;
    dctx.tx_num = 0;
    fast_flows_bump(&dctx, c_active->flow_id, fs->bump_seq + 1, 1024, 100, 0,
        (struct network_buf_handle *) mb_tx, 2300);
    CHECK(fs->tx_avail == 100 && dctx.tx_num == 0,
        "zero-window reopen with data to send: tx_avail=%u, %u window updates "
        "(expected 100, 0)", fs->tx_avail, dctx.tx_num);
    fs->tx_avail = 0;

    /* (f) Out-of-order receive > 64 KiB with overlapping retransmit:
     *     Reset rx_avail to 32 MiB, leave a 1000 B hole at base_seq, buffer
     *     65600 B OOO (65600 & 0xFFFF == 64), then retransmit [base_seq, +1448)
     *     overlapping OOO by 448 B (> 64 B). Must merge all 66600 B! */
    fs->rx_avail = BUF_32M;
    fs->rx_next_pos = 0;
    fs->rx_ooo_start = 0;
    fs->rx_ooo_len = 0;
    uint32_t base_seq = fs->rx_next_seq;
    uint32_t ooo_seq = base_seq + 1000;
    uint32_t ooo_target = 65600; /* > 65536, low 16 bits == 64 < 448 overlap */
    uint32_t ooo_sent = 0;
    while (ooo_sent < ooo_target) {
      uint16_t chunk = (uint16_t) MIN(1448U, ooo_target - ooo_sent);
      feed_data_seg(&dctx, mb_rx, fs, 8080, c_active->local_port,
          ooo_seq + ooo_sent, fs->tx_next_seq, 32768, chunk, 2350);
      ooo_sent += chunk;
    }
    CHECK(fs->rx_ooo_start == ooo_seq && fs->rx_ooo_len == ooo_target,
        "OOO setup failed: start=%u len=%u (expected %u, %u)",
        fs->rx_ooo_start, fs->rx_ooo_len, ooo_seq, ooo_target);

    /* Retransmit missing 1000 B + 448 B overlap into the 65600 B OOO block. */
    feed_data_seg(&dctx, mb_rx, fs, 8080, c_active->local_port,
        base_seq, fs->tx_next_seq, 32768, 1448, 2360);
    CHECK(fs->rx_next_seq == base_seq + 1000 + ooo_target &&
        fs->rx_ooo_len == 0,
        "OOO > 64 KiB overlapping retransmit lost OOO data: rx_next_seq=%u "
        "(expected %u) rx_ooo_len=%u",
        fs->rx_next_seq, base_seq + 1000 + ooo_target, fs->rx_ooo_len);

    /* (g) Offer 64 KiB, then 45 segments: the field is 0 with 376 B left. */
    base_seq = fs->rx_next_seq;
    fs->rx_avail = 65536;
    for (int i = 0; i < 45; i++) {
      feed_data_seg(&dctx, mb_rx, fs, 8080, c_active->local_port,
          fs->rx_next_seq, fs->tx_next_seq, 32768, 1448, 2370);
    }
    feed_data_seg(&dctx, mb_rx, fs, 8080, c_active->local_port,
        fs->rx_next_seq, fs->tx_next_seq, 32768, 376, 2370);
    CHECK(fs->rx_next_seq == base_seq + 65536,
        "data below the highest edge offered was refused: %u of 65536 bytes "
        "taken", fs->rx_next_seq - base_seq);
  }

  /* 3. Passive accept with RFC 7323 §2.3 shift > 14 clamped to 14,
   *    unscaled SYN-ACK wire wnd == 65535, and initial rx_remote_avail == SYN wnd. */
  CHECK(tcp_listen(&actx, 0x200, 9090, 8, 0, &lst) == 0, "tcp_listen failed");
  CHECK(tcp_accept(&actx, 0x201, lst, 0) == 0, "tcp_accept 1 failed");
  uint16_t syn_len = build_ctrl_pkt(rxbuf, TEST_REMOTE_IP, 40001,
      TEST_LOCAL_IP, 9090, 7000, 0, TCP_SYN, 8192, 1, 15);
  CHECK(tcp_packet(rxbuf, syn_len, 0, 0) == 0, "passive SYN tcp_packet failed");
  tcp_poll();

  pkt = pull_ktx_pkt(&pkt_len);
  CHECK(pkt != NULL &&
      (TCPH_FLAGS(&pkt->tcp) & (TCP_SYN | TCP_ACK)) == (TCP_SYN | TCP_ACK),
      "passive accept did not emit SYN-ACK");
  if (pkt != NULL) {
    int has_ws = find_wscale_opt(pkt, pkt_len, &shift);
    uint16_t sa_wnd = f_beui16(pkt->tcp.wnd);
    CHECK(has_ws && shift == 10,
        "passive SYN-ACK window scale wrong (present=%d shift=%u, expected 10)",
        has_ws, shift);
    CHECK(sa_wnd == 65535U,
        "passive SYN-ACK wire wnd=%u (expected unscaled 65535 per RFC 7323 §2.2)",
        sa_wnd);
  }
  struct flextcp_pl_flowst *fs_p = fp_state->flowst + 2;
  CHECK(fs_p->remote_port.x == t_beui16(40001).x,
      "passive flow not at expected flow_id 2");
  CHECK(fs_p->rx_remote_avail == 8192U,
      "passive initial rx_remote_avail=%u (expected SYN wnd 8192, not 32 MiB)",
      fs_p->rx_remote_avail);
  {
    struct tcp_opts fopts;
    uint16_t ack_len = build_ctrl_pkt(rxbuf, TEST_REMOTE_IP, 40001,
        TEST_LOCAL_IP, 9090, fs_p->rx_next_seq, fs_p->tx_next_seq,
        TCP_ACK, 2048, 0, 0);
    mb_rx->data_off = 0;
    mb_rx->data_len = ack_len;
    mb_rx->pkt_len = ack_len;
    CHECK(tcp_parse_options((struct pkt_tcp *) rxbuf, ack_len, &fopts) == 0,
        "parse opts failed on passive ACK");
    fast_flows_packet(&dctx, (struct network_buf_handle *) mb_rx,
        fs_p, &fopts, 2400);
    CHECK(fs_p->rx_remote_avail == (2048U << 14),
        "peer shift 15 not clamped to 14: rx_remote_avail=%u (expected %u)",
        fs_p->rx_remote_avail, 2048U << 14);
  }

  /* 4. Peer without WScale option: SYN-ACK omits WScale and both sides stay unscaled. */
  CHECK(tcp_accept(&actx, 0x202, lst, 0) == 0, "tcp_accept 2 failed");
  syn_len = build_ctrl_pkt(rxbuf, TEST_REMOTE_IP, 40002,
      TEST_LOCAL_IP, 9090, 8000, 0, TCP_SYN, 8192, 0, 0);
  CHECK(tcp_packet(rxbuf, syn_len, 0, 0) == 0, "no-wscale SYN failed");
  tcp_poll();

  pkt = pull_ktx_pkt(&pkt_len);
  CHECK(pkt != NULL &&
      (TCPH_FLAGS(&pkt->tcp) & (TCP_SYN | TCP_ACK)) == (TCP_SYN | TCP_ACK),
      "no-wscale accept did not emit SYN-ACK");
  if (pkt != NULL) {
    int has_ws = find_wscale_opt(pkt, pkt_len, &shift);
    CHECK(!has_ws,
        "SYN-ACK included WScale when peer SYN omitted it (shift=%u)", shift);
  }
  struct flextcp_pl_flowst *fs_n = fp_state->flowst + 3;
  {
    struct tcp_opts fopts;
    uint16_t ack_len = build_ctrl_pkt(rxbuf, TEST_REMOTE_IP, 40002,
        TEST_LOCAL_IP, 9090, fs_n->rx_next_seq, fs_n->tx_next_seq,
        TCP_ACK, 16384, 0, 0);
    mb_rx->data_off = 0;
    mb_rx->data_len = ack_len;
    mb_rx->pkt_len = ack_len;
    CHECK(tcp_parse_options((struct pkt_tcp *) rxbuf, ack_len, &fopts) == 0,
        "parse opts failed on no-wscale ACK");
    fast_flows_packet(&dctx, (struct network_buf_handle *) mb_rx,
        fs_n, &fopts, 2500);
    CHECK(fs_n->rx_remote_avail == 16384U,
        "no-wscale peer rx_remote_avail=%u (expected 16384)",
        fs_n->rx_remote_avail);
  }

  /* 5. Real congestion control (cc.c) rate math with large windows:
   *    (a) dctcp-rate with 600,000 B in 200 us (24 Gb/s): must not wrap 32-bit.
   *    (b) dctcp-rate with 32 MiB in 50 us (> UINT32_MAX kbps) & EWMA > 536M kbps. */
  {
    /* (a) dctcp-rate 600 KB in 200 us */
    config.cc_algorithm = CONFIG_CC_DCTCP_RATE;
    c_active->cc_rate = 25000000U;
    c_active->cc_rtt = 50;
    c_active->cc_last_ts = 10000;
    c_active->cc_rexmits = 0;
    c_active->cc.dctcp_rate.slowstart = 0;
    c_active->cc.dctcp_rate.act_rate = 0;
    c_active->cc.dctcp_rate.ecn_rate = 0;
    c_active->cc.dctcp_rate.unproc_acks = 0;
    c_active->cc.dctcp_rate.unproc_ackb = 0;
    c_active->cc.dctcp_rate.unproc_ecnb = 0;
    c_active->cc.dctcp_rate.unproc_drops = 0;
    c_active->cc_last_drops = fs->cnt_tx_drops;
    c_active->cc_last_acks = fs->cnt_rx_acks;
    c_active->cc_last_ackb = fs->cnt_rx_ack_bytes;
    c_active->cc_last_ecnb = fs->cnt_rx_ecn_bytes;

    fs->cnt_rx_acks += 420;
    fs->cnt_rx_ack_bytes += 600000U;
    fs->rtt_est = 50;
    cur_ts = 10200;
    cc_poll(cur_ts);
    CHECK(c_active->cc_rate >= 25000000U,
        "dctcp-rate 600 KB / 200 us wrapped: cc_rate=%u kbps (expected >= 25000000)",
        c_active->cc_rate);

    /* (b) dctcp-rate 32 MiB in 50 us (> UINT32_MAX kbps) and 7*act_rate EWMA */
    c_active->cc_rate = 1000000000U;
    c_active->cc_rtt = 25;
    c_active->cc_last_ts = 10200;
    c_active->cc.dctcp_rate.act_rate = 1000000000U;
    c_active->cc_last_drops = fs->cnt_tx_drops;
    c_active->cc_last_acks = fs->cnt_rx_acks;
    c_active->cc_last_ackb = fs->cnt_rx_ack_bytes;
    c_active->cc_last_ecnb = fs->cnt_rx_ecn_bytes;

    fs->cnt_rx_acks += 23173;
    fs->cnt_rx_ack_bytes += BUF_32M;
    fs->rtt_est = 25;
    cur_ts = 10250;
    cc_poll(cur_ts);
    CHECK(c_active->cc.dctcp_rate.act_rate ==
        (7 * 1000000000ULL + UINT32_MAX) / 8 &&
        c_active->cc_rate >= 1000000000U,
        "dctcp-rate 32 MiB / 50 us or EWMA wrapped: act_rate=%u cc_rate=%u",
        c_active->cc.dctcp_rate.act_rate, c_active->cc_rate);
  }

  free(mb_rx);
  free(mb_tx);
  free(fp_state);
  munmap(tas_shm, SHM_SIZE);

  if (failures != 0) {
    fprintf(stderr, "window_scale_32m test: %d failure(s)\n", failures);
    return 1;
  }
  puts("window_scale_32m test: PASS");
  return 0;
}
