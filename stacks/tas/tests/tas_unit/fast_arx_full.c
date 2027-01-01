/* SPDX-License-Identifier: MIT */
/* Copyright (c) 2025-2026 Minhu Wang */

/* Hardware-free test of a full queue from TAS to an application: the fast
 * path's real receive and queue polling, in the order of its main loop. Packets
 * wait in the NIC's queue until the application has read enough entries. */
#include <assert.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include <rte_config.h>
#include "../../tas/fast/internal.h"

#define ENTRIES (4 * BATCH_SIZE)
#define BYTES   8U /* in each packet */

static struct { struct rte_mbuf mb; uint8_t data[128]; } bufs[BATCH_SIZE];
static unsigned taken, woken, seen;

/* The NIC, which always has more packets of one connection. */
static int nic_poll(struct network_thread *t, unsigned num,
    struct network_buf_handle **bhs)
{
  for (unsigned i = 0; i < num; i++, taken++) {
    struct pkt_tcp *p = (struct pkt_tcp *) bufs[i].data;
    struct tcp_timestamp_opt *ts = (struct tcp_timestamp_opt *) (p + 1);

    memset(&bufs[i], 0, sizeof(bufs[i]));
    bufs[i].mb.buf_addr = p;
    bufs[i].mb.data_len = sizeof(*p) + 12 + BYTES;
    p->eth.type = t_beui16(ETH_TYPE_IP);
    IPH_VHL_SET(&p->ip, 4, 5);
    p->ip.len = t_beui16(sizeof(p->ip) + sizeof(p->tcp) + 12 + BYTES);
    p->ip.proto = IP_PROTO_TCP;
    p->tcp.seqno = t_beui32(taken * BYTES);
    TCPH_HDRLEN_FLAGS_SET(&p->tcp, 5 + 3, TCP_ACK);
    ts->kind = TCP_OPT_TIMESTAMP;
    ts->length = sizeof(*ts);
    bhs[i] = (struct network_buf_handle *) &bufs[i].mb;
  }
  return num;
}

/* TAS needs no buffers of its own: each ACK leaves in its packet's. */
#define network_poll nic_poll
#define network_buf_alloc(t, num, bhs) (abort(), 0)
#define network_free(num, bufs) abort()
#include "../../tas/fast/fastemu.c"

struct rte_ether_addr eth_addr;
struct configuration config;
void *tas_shm;
static struct flextcp_pl_mem state __attribute__((aligned(64)));
struct flextcp_pl_mem *fp_state = &state;
static struct flextcp_pl_appctx *const actx = &state.appctx[0][0];
static struct dataplane_context ctx;
static struct {
  struct flextcp_pl_arx queue[ENTRIES];
  uint8_t rx_buf[4096];
} shm __attribute__((aligned(64)));

#define CHECK(cond, ...) do { \
  if (!(cond)) { \
    fprintf(stderr, "FAIL: " __VA_ARGS__); \
    exit(1); \
  } \
} while (0)

int qman_set(struct qman_thread *t, uint32_t id, uint32_t rate, uint32_t avail,
    uint16_t max_chunk, uint8_t flags) { return 0; }
void fast_kernel_packet(struct dataplane_context *c,
    struct network_buf_handle *nbh) { abort(); }
void notify_appctx(struct flextcp_pl_appctx *a, uint64_t tsc) { woken++; }

/* Only the abort for want of an entry is the fault. */
static void aborted(int sig)
{
  if (ctx.arx_num != 0 && actx->rx_avail == 0)
    fprintf(stderr, "FAIL: TAS ended itself: the app's queue is full\n");
  _exit(1);
}

static void tas_runs(unsigned expected, const char *when)
{
  for (int i = 0; i < 8; i++) {
    poll_rx(&ctx, 0, 0);
    ctx.tx_num = 0; /* the ACKs leave */
    poll_queues(&ctx, 0);
  }
  CHECK(taken == expected && woken == expected, "%s: %u packets taken, %u "
      "announced (expected %u)\n", when, taken, woken, expected);
}

static void app_reads(unsigned n)
{
  for (; n > 0; n--, seen++) {
    struct flextcp_pl_arx *e = &shm.queue[seen % ENTRIES];
    CHECK(e->type == FLEXTCP_PL_ARX_CONNUPDATE &&
        e->msg.connupdate.rx_pos == seen * BYTES &&
        e->msg.connupdate.rx_bump == BYTES, "entry %u: type %u, %u bytes at "
        "%u\n", seen, e->type, e->msg.connupdate.rx_bump,
        e->msg.connupdate.rx_pos);
    e->type = 0;
  }
}

int main(void)
{
  signal(SIGABRT, aborted);
  tas_shm = &shm;
  config.shm_len = sizeof(shm);
  ctx.bufcache_num = BUFCACHE_SIZE;
  actx->rx_len = actx->rx_avail = sizeof(shm.queue);
  /* connection 0: its addresses and ports are 0, and so is their hash */
  state.flowht[0].flow_id = FLEXNIC_PL_FLOWHTE_VALID;
  state.flowst[0].rx_base_sp = sizeof(shm.queue);
  state.flowst[0].rx_len = state.flowst[0].rx_avail = sizeof(shm.rx_buf);

  tas_runs(ENTRIES, "full queue");
  app_reads(BATCH_SIZE - 1);
  tas_runs(ENTRIES, "room for one packet less than a batch");
  app_reads(1);
  tas_runs(ENTRIES + BATCH_SIZE, "room for a batch");
  app_reads(ENTRIES);
  puts("PASS: packets wait in the NIC's queue while the application's is full");
  return 0;
}
