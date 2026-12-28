/* SPDX-License-Identifier: MIT */
/* Copyright (c) 2025-2026 Minhu Wang */

/* Hardware-free test of the slow path's reset (send_reset() in tcp.c) to a
 * segment that belongs to no connection, on a closed port and on a listening
 * one: it carries a time stamp option only if the segment did. The real tcp.c,
 * nicif.c and packetmem.c run. */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>

#include <rte_config.h>
#include <rte_ether.h>
#include <rte_hash_crc.h>

#include <tas.h>
#include <tas_memif.h>
#include <packet_defs.h>
#include <config.h>
#include "../../tas/slow/internal.h"
#include "../../tas/slow/appif.h"

#define SHM_SIZE  (16ULL * 1024ULL * 1024ULL)
#define LOCAL_IP  0x0a000001U
#define REMOTE_IP 0x0a000002U
#define REMOTE_PORT 40000
#define CLOSED    4242
#define LISTENING 4243
#define TS_VAL    0x01020304U

struct configuration config;
struct flexnic_info *tas_info;
struct flextcp_pl_mem *fp_state;
void *tas_shm;
struct rte_ether_addr eth_addr = {
  .addr_bytes = {0x02, 0x00, 0x00, 0x00, 0x00, 0x01}
};
struct timeout_manager timeout_mgr;
#ifdef STACKBENCH_USEFUL_CPU
unsigned slow_handled;
#endif
uint8_t rte_hash_crc32_alg = CRC32_SSE42;

int routing_resolve(struct nicif_completion *comp, uint32_t ip, uint64_t *mac)
{ (void) comp; (void) ip; (void) mac; return -1; }
void arp_packet(const void *pkt, uint16_t len) { (void) pkt; (void) len; }
void kni_packet(const void *pkt, uint16_t len) { (void) pkt; (void) len; }
void appif_conn_opened(struct connection *c, int status)
{ (void) c; (void) status; }
void appif_conn_closed(struct connection *c, int status)
{ (void) c; (void) status; }
void appif_accept_conn(struct connection *c, int status)
{ (void) c; (void) status; }
void appif_listen_newconn(struct listener *l, uint32_t rip, uint16_t rport)
{ (void) l; (void) rip; (void) rport; }
void cc_conn_init(struct connection *conn) { (void) conn; }
void cc_conn_remove(struct connection *conn) { (void) conn; }
void notify_fastpath_core(unsigned core) { (void) core; }

static int failures;

#define CHECK(cond, ...) \
  do { \
    if (!(cond)) { \
      fprintf(stderr, "FAIL: " __VA_ARGS__); \
      fputc('\n', stderr); \
      failures++; \
    } \
  } while (0)

/* An ACK for <port> arrives, with a time stamp option or without. */
static void segment(uint16_t port, int with_ts)
{
  static uint32_t pos;
  uint8_t buf[sizeof(struct pkt_tcp) + 12] = { 0 };
  struct pkt_tcp *p = (struct pkt_tcp *) buf;
  struct tcp_timestamp_opt *ts = (struct tcp_timestamp_opt *) (p + 1);
  uint16_t optlen = with_ts ? 12 : 0, len = sizeof(*p) + optlen;
  struct flextcp_pl_ktx *ktx;

  p->eth.type = t_beui16(ETH_TYPE_IP);
  IPH_VHL_SET(&p->ip, 4, 5);
  p->ip.len = t_beui16(len - offsetof(struct pkt_tcp, ip));
  p->ip.proto = IP_PROTO_TCP;
  p->ip.src = t_beui32(REMOTE_IP);
  p->ip.dest = t_beui32(LOCAL_IP);
  p->tcp.src = t_beui16(REMOTE_PORT);
  p->tcp.dest = t_beui16(port);
  p->tcp.seqno = t_beui32(1000);
  p->tcp.ackno = t_beui32(2000);
  TCPH_HDRLEN_FLAGS_SET(&p->tcp, 5 + optlen / 4, TCP_ACK);
  if (with_ts) {
    ts->kind = TCP_OPT_TIMESTAMP;
    ts->length = sizeof(*ts);
    ts->ts_val = t_beui32(TS_VAL);
  }

  printf("port %u, %s time stamp\n", port, with_ts ? "with" : "without");
  fflush(stdout);
  tcp_packet(buf, len, 0, 0);

  ktx = (struct flextcp_pl_ktx *)
      ((uint8_t *) tas_shm + fp_state->kctx[0].tx_base) + pos;
  if (ktx->type != FLEXTCP_PL_KTX_PACKET) {
    CHECK(0, "no reset");
    return;
  }
  ktx->type = FLEXTCP_PL_KTX_INVALID;
  pos++;

  p = (struct pkt_tcp *) ((uint8_t *) tas_shm + ktx->msg.packet.addr);
  ts = (struct tcp_timestamp_opt *) (p + 1);
  CHECK(TCPH_FLAGS(&p->tcp) == (TCP_RST | TCP_ACK) &&
      f_beui32(p->ip.dest) == REMOTE_IP &&
      f_beui16(p->tcp.src) == port &&
      f_beui16(p->tcp.dest) == REMOTE_PORT &&
      f_beui32(p->tcp.seqno) == 2000 && f_beui32(p->tcp.ackno) == 1001,
      "the answer is no reset of this segment (flags %x)",
      (unsigned) TCPH_FLAGS(&p->tcp));
  CHECK(ktx->msg.packet.len == len &&
      TCPH_HDRLEN(&p->tcp) == 5 + optlen / 4,
      "the reset has %u bytes, %u of them TCP header (expected %u and %u)",
      (unsigned) ktx->msg.packet.len, 4U * TCPH_HDRLEN(&p->tcp),
      (unsigned) len, 20U + optlen);
  CHECK(!with_ts || (ts->kind == TCP_OPT_TIMESTAMP &&
      ts->length == sizeof(*ts) && f_beui32(ts->ts_ecr) == TS_VAL),
      "the reset does not echo the time stamp");
}

int main(void)
{
  struct flexnic_info info = {
    .flags = FLEXNIC_FLAG_READY, .cores_num = 1, .dma_mem_size = SHM_SIZE
  };
  struct app_context actx = { 0 };
  struct listener *lst;

  config.ip = LOCAL_IP;
  config.nic_rx_len = config.nic_tx_len = 16;
  tas_info = &info;
  tas_shm = mmap(NULL, SHM_SIZE, PROT_READ | PROT_WRITE,
      MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  fp_state = mmap(NULL, sizeof(*fp_state), PROT_READ | PROT_WRITE,
      MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  if (tas_shm == MAP_FAILED || fp_state == MAP_FAILED || nicif_init() != 0 ||
      tcp_init() != 0 || tcp_listen(&actx, 1, LISTENING, 4, 0, &lst) != 0) {
    fprintf(stderr, "setup failed\n");
    return 2;
  }

  segment(CLOSED, 1);
  segment(CLOSED, 0);
  segment(LISTENING, 1);
  segment(LISTENING, 0);

  if (failures != 0) {
    return 1;
  }
  printf("PASS: a reset carries a time stamp only if the segment did\n");
  return 0;
}
