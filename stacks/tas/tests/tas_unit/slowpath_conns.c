/*
 * SIMULATION: hardware-free regression tests for slow-path connection
 * teardown. They drive the real tas/slow/appif_ctx.c, tcp.c and cc.c with a
 * simulated application context (in-memory kin/kout rings), crafted TCP
 * segments and stubbed NIC, packet-memory, routing and notification hooks.
 * No DPDK EAL, NIC, fast path or running TAS daemon is involved.
 *
 * malloc/free are wrapped (-Wl,--wrap) so a subcase can make the allocator
 * deterministic: REUSE hands the last freed block to the next allocation (the
 * reuse that turned app->conns into a cycle in the live runs), POISON never
 * reuses freed blocks and fills them with a pattern that faults when a stale
 * list pointer is followed. Poisoned blocks stay allocated and referenced, so
 * sanitizer leak checks (-DSANITIZER=address or leak) do not report them.
 */

#include <assert.h>
#include <malloc.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/time.h>
#include <unistd.h>

#include <rte_config.h>
#include <rte_ether.h>

#include <tas.h>
#include <utils.h>
#include <utils_timeout.h>
#include "../../tas/slow/internal.h"
#include "../../tas/slow/appif.h"
#include "../testutils.h"

#define LOCAL_IP    0x0a000001
#define REMOTE_IP   0x0a000002
#define UP_PORT     9001
#define KQ_LEN      8
#define KOUT_BUSY   KERNEL_APPIN_STATUS_REQ_SCALE

/* Globals normally provided by tas.c, network.c and kernel.c. */
struct configuration config;
void *tas_shm;
#if RTE_VER_YEAR < 19
struct ether_addr eth_addr;
#else
struct rte_ether_addr eth_addr;
#endif
struct timeout_manager timeout_mgr;
struct kernel_statistics kstats;
uint32_t cur_ts;

/*****************************************************************************/
/* Deterministic allocator modes */

enum alloc_mode { ALLOC_LIBC, ALLOC_REUSE, ALLOC_POISON };
static enum alloc_mode alloc_mode = ALLOC_LIBC;
static void *reuse_block;

/* POISON quarantine; volatile keeps these otherwise unread stores. */
#define POISON_MAX 1024
static void *volatile poisoned[POISON_MAX];
static unsigned poisoned_num;

void *__real_malloc(size_t len);
void __real_free(void *p);

void *__wrap_malloc(size_t len)
{
  void *p;

  if (alloc_mode == ALLOC_REUSE && reuse_block != NULL &&
      malloc_usable_size(reuse_block) >= len) {
    p = reuse_block;
    reuse_block = NULL;
    return p;
  }
  return __real_malloc(len);
}

void __wrap_free(void *p)
{
  if (p == NULL)
    return;
  if (alloc_mode == ALLOC_POISON) {
    if (poisoned_num == POISON_MAX) {
      /* abort(), not exit(): exit handlers may free again. */
      fprintf(stderr, "Assertion failed: poison quarantine full\n");
      abort();
    }
    memset(p, 0xa5, malloc_usable_size(p));
    poisoned[poisoned_num++] = p;
    return;
  }
  if (alloc_mode == ALLOC_REUSE) {
    __real_free(reuse_block);
    reuse_block = p;
    return;
  }
  __real_free(p);
}

/*****************************************************************************/
/* Stubs for the NIC, packet memory, routing and app notification */

static uint8_t shm[4096];
static uint8_t txbuf[256];
static uint32_t next_flow = 1;
static int fail_next_add;
static unsigned flows_freed, packetmem_freed;

int packetmem_alloc(size_t length, uintptr_t *off,
    struct packetmem_handle **handle)
{
  *off = 0;
  *handle = (struct packetmem_handle *) shm;
  return 0;
}

void packetmem_free(struct packetmem_handle *handle)
{
  packetmem_freed++;
}

int routing_resolve(struct nicif_completion *comp, uint32_t ip, uint64_t *mac)
{
  *mac = 0x020000000002ULL;
  return 0;
}

int nicif_tx_alloc(uint16_t len, void **buf, uint32_t *opaque)
{
  test_assert("control segment fits", len <= sizeof(txbuf));
  *buf = txbuf;
  *opaque = 0;
  return 0;
}

void nicif_tx_send(uint32_t opaque, int no_ts)
{
}

int nicif_connection_add(uint32_t db, uint64_t mac_remote, uint32_t ip_local,
    uint16_t port_local, uint32_t ip_remote, uint16_t port_remote,
    uint64_t rx_base, uint32_t rx_len, uint32_t rx_scale, uint64_t tx_base,
    uint32_t tx_len, uint32_t tx_scale, uint32_t remote_seq,
    uint32_t local_seq, uint64_t app_opaque, uint32_t flags, uint32_t rate,
    uint32_t fn_core, uint16_t flow_group, uint32_t *pf_id)
{
  if (fail_next_add) {
    fail_next_add--;
    return -1;
  }
  *pf_id = next_flow++;
  return 0;
}

int nicif_connection_disable(uint32_t f_id, uint32_t *tx_seq, uint32_t *rx_seq,
    int *tx_closed, int *rx_closed)
{
  *tx_seq = *rx_seq = 0;
  *tx_closed = *rx_closed = 1;
  return 0;
}

void nicif_connection_free(uint32_t f_id)
{
  flows_freed++;
}

int nicif_connection_move(uint32_t dst_db, uint32_t f_id)
{
  return 0;
}

int nicif_connection_stats(uint32_t f_id, struct nicif_connection_stats *st)
{
  memset(st, 0, sizeof(*st));
  return 0;
}

int nicif_connection_setrate(uint32_t f_id, uint32_t rate)
{
  return 0;
}

int nicif_connection_retransmit(uint32_t f_id, uint16_t core)
{
  return 0;
}

void notify_app_core(int appfd, uint64_t *last_ts)
{
}

int flexnic_scale_to(uint32_t cores)
{
  return 0;
}

/*****************************************************************************/
/* Simulated application context */

static struct kernel_appout kin[KQ_LEN];
static struct kernel_appin kout[KQ_LEN];
static uint32_t kout_cons;
static struct app_doorbell doorbell;
static struct application app;
static struct app_context *ctx;

/* Hang watchdog. It counts this process's CPU time, not wall-clock time, so a
 * subcase descheduled on a loaded builder does not trip it. */
static void on_cpu_limit(int sig)
{
  static const char msg[] = "Assertion failed: slow path did not terminate "
    "within 10 s of CPU time (cyclic list?)\n";
  (void) sig;
  if (write(STDERR_FILENO, msg, sizeof(msg) - 1) < 0) {
    /* nothing else to report */
  }
  _exit(1);
}

static void timeout_handler(struct timeout *to, uint8_t type, void *opaque)
{
  tcp_timeout(to, type);
}

static void setup(enum alloc_mode mode)
{
  struct itimerval cpu_limit = { .it_value = { .tv_sec = 10 } };

  alloc_mode = mode;
  signal(SIGPROF, on_cpu_limit);
  if (setitimer(ITIMER_PROF, &cpu_limit, NULL) != 0)
    test_error("setitimer failed");

  memset(&config, 0, sizeof(config));
  config.ip = LOCAL_IP;
  config.mtu = 1500;
  config.tcp_rxbuf_len = 8192;
  config.tcp_txbuf_len = 8192;
  config.tcp_rtt_init = 50;
  config.tcp_handshake_to = 1000000;
  config.tcp_handshake_retries = 3;
  config.cc_algorithm = CONFIG_CC_CONST_RATE;
  config.cc_const_rate = 1000;
  tas_shm = shm;

  util_timeout_init(&timeout_mgr, timeout_handler, NULL);
  if (tcp_init() != 0 || cc_init() != 0)
    test_error("slow-path init failed");

  ctx = calloc(1, sizeof(*ctx));
  ctx->app = &app;
  ctx->kin_base = kin;
  ctx->kin_len = KQ_LEN;
  ctx->kout_base = kout;
  ctx->kout_len = KQ_LEN;
  ctx->doorbell = &doorbell;
  ctx->ready = 1;
  ctx->evfd = 1;
  app.contexts = ctx;
}

static unsigned kin_submit(uint8_t type, const struct kernel_appout *req)
{
  struct kernel_appout *ko = &kin[ctx->kin_pos];

  test_assert("kin slot free", ko->type == KERNEL_APPOUT_INVALID);
  ko->data = req->data;
  ko->type = type;
  return appif_ctx_poll(&app, ctx);
}

static struct kernel_appin take(uint8_t type, uint64_t opaque, const char *msg)
{
  struct kernel_appin *ai = &kout[kout_cons], copy;

  test_assert(msg, ai->type == type && ai->data.status.opaque == opaque);
  copy = *ai;
  ai->type = KERNEL_APPIN_INVALID;
  kout_cons = (kout_cons + 1) % KQ_LEN;
  return copy;
}

static void expect_no_kout(const char *msg)
{
  test_assert(msg, kout[kout_cons].type == KERNEL_APPIN_INVALID);
}

/* The application stops draining: its next completion slot stays occupied. */
static void block_kout(void)
{
  test_assert("kout drained before blocking", kout_cons == ctx->kout_pos &&
      kout[kout_cons].type == KERNEL_APPIN_INVALID);
  kout[kout_cons].type = KOUT_BUSY;
}

static void unblock_kout(void)
{
  test_assert("blocked slot unchanged", kout[kout_cons].type == KOUT_BUSY);
  kout[kout_cons].type = KERNEL_APPIN_INVALID;
}

/* Bounded walk: returns the list length, or -1 if app->conns has a cycle. */
static int conns_len(void)
{
  struct connection *slow = app.conns, *fast = app.conns, *c;
  int n = 0;

  while (fast != NULL && fast->app_next != NULL) {
    slow = slow->app_next;
    fast = fast->app_next->app_next;
    if (slow == fast)
      return -1;
  }
  for (c = app.conns; c != NULL; c = c->app_next)
    n++;
  return n;
}

/* Fire the timers due within @us; a timer re-armed by its handler waits for
 * the next call. */
static void fire_timers_within(uint32_t us)
{
  util_timeout_poll_ts(&timeout_mgr, util_timeout_time_us() + us);
}

static void fire_timers(void)
{
  fire_timers_within(1000);
}

static uint32_t next_timer_us(void)
{
  return util_timeout_next(&timeout_mgr, util_timeout_time_us());
}

/* Inject one segment from the remote peer into the slow path. */
static void deliver(uint16_t local_port, uint16_t remote_port, uint16_t flags,
    int ts)
{
  struct {
    struct pkt_tcp p;
    uint8_t opts[12];
  } __attribute__((packed)) seg;
  struct tcp_timestamp_opt *opt_ts;
  uint16_t optlen = (ts ? sizeof(seg.opts) : 0);

  memset(&seg, 0, sizeof(seg));
  seg.p.eth.type = t_beui16(ETH_TYPE_IP);
  IPH_VHL_SET(&seg.p.ip, 4, 5);
  seg.p.ip.len = t_beui16(sizeof(seg.p.ip) + sizeof(seg.p.tcp) + optlen);
  seg.p.ip.proto = IP_PROTO_TCP;
  seg.p.ip.src = t_beui32(REMOTE_IP);
  seg.p.ip.dest = t_beui32(LOCAL_IP);
  seg.p.tcp.src = t_beui16(remote_port);
  seg.p.tcp.dest = t_beui16(local_port);
  seg.p.tcp.seqno = t_beui32(1000);
  seg.p.tcp.ackno = t_beui32(1);
  TCPH_HDRLEN_FLAGS_SET(&seg.p.tcp, 5 + optlen / 4, flags);
  if (ts) {
    seg.opts[0] = TCP_OPT_NO_OP;
    seg.opts[1] = TCP_OPT_NO_OP;
    opt_ts = (struct tcp_timestamp_opt *) &seg.opts[2];
    opt_ts->kind = TCP_OPT_TIMESTAMP;
    opt_ts->length = sizeof(*opt_ts);
    opt_ts->ts_val = t_beui32(7);
    opt_ts->ts_ecr = t_beui32(0);
  }
  tcp_packet(&seg, sizeof(seg.p) + optlen, 0, 0);
}

static struct connection *open_conn(uint64_t opaque)
{
  struct kernel_appout req;
  struct connection *c;

  memset(&req, 0, sizeof(req));
  req.data.conn_open.opaque = opaque;
  req.data.conn_open.remote_ip = REMOTE_IP;
  req.data.conn_open.remote_port = UP_PORT;
  test_assert("CONN_OPEN consumed",
      kin_submit(KERNEL_APPOUT_CONN_OPEN, &req) == 1);
  c = app.conns;
  test_assert("opening connection linked", c != NULL && c->opaque == opaque &&
      c->status == CONN_SYN_SENT);
  return c;
}

static void establish(struct connection *c)
{
  struct kernel_appin ai;

  deliver(c->local_port, c->remote_port, TCP_SYN | TCP_ACK, 1);
  ai = take(KERNEL_APPIN_CONN_OPENED, c->opaque, "OPENED published");
  test_assert("open succeeded", ai.data.conn_opened.status == 0 &&
      c->status == CONN_OPEN);
}

static unsigned close_req(uint64_t opaque, uint16_t local_port,
    uint16_t remote_port, uint32_t flags)
{
  struct kernel_appout req;

  memset(&req, 0, sizeof(req));
  req.data.conn_close.opaque = opaque;
  req.data.conn_close.local_ip = LOCAL_IP;
  req.data.conn_close.remote_ip = REMOTE_IP;
  req.data.conn_close.local_port = local_port;
  req.data.conn_close.remote_port = remote_port;
  req.data.conn_close.flags = flags;
  return kin_submit(KERNEL_APPOUT_CONN_CLOSE, &req);
}

static void abort_conn(struct connection *c)
{
  struct kernel_appin ai;
  uint64_t opaque = c->opaque;

  test_assert("CONN_CLOSE consumed", close_req(opaque, c->local_port,
        c->remote_port, KERNEL_APPOUT_CLOSE_RESET) == 1);
  ai = take(KERNEL_APPIN_STATUS_CONN_CLOSE, opaque, "CLOSE published");
  test_assert("close succeeded", ai.data.status.status == 0);
}

/*****************************************************************************/
/* Subcases */

/* Live failure: a refused upstream connect, then new connects that reuse the
 * freed connection, then a close request walking app->conns. */
static void test_refused_open_then_close(void *p)
{
  struct connection *c1, *c2, *c3;
  struct kernel_appin ai;

  setup(ALLOC_REUSE);

  c1 = open_conn(1);
  deliver(c1->local_port, c1->remote_port, TCP_RST | TCP_ACK, 0);
  ai = take(KERNEL_APPIN_CONN_OPENED, 1, "refusal published");
  test_assert("refusal reported", ai.data.conn_opened.status != 0);

  c2 = open_conn(2);
  test_assert("simulated allocator reused the refused connection", c2 == c1);
  c3 = open_conn(3);

  /* An unmatched close walks the entire list: it must terminate. */
  test_assert("CONN_CLOSE consumed", close_req(99, 1, UP_PORT, 0) == 1);
  ai = take(KERNEL_APPIN_STATUS_CONN_CLOSE, 99, "unknown close rejected");
  test_assert("unknown close status", ai.data.status.status == -1);

  test_assert("app->conns acyclic, refused connection unlinked",
      conns_len() == 2);

  establish(c2);
  abort_conn(c2);
  test_assert("closed connection unlinked", app.conns == c3 &&
      conns_len() == 1);
}

/* A refusal while the completion ring is full is deferred, not leaked. */
static void test_refused_open_kout_full(void *p)
{
  struct connection *c1;
  struct kernel_appin ai;

  setup(ALLOC_POISON);

  c1 = open_conn(1);
  block_kout();
  deliver(c1->local_port, c1->remote_port, TCP_RST | TCP_ACK, 0);
  test_assert("failed open kept linked until published",
      app.conns == c1 && c1->status == CONN_FAILED);
  tcp_poll();
  test_assert("still deferred while ring is full",
      app.conns == c1 && c1->status == CONN_FAILED);

  unblock_kout();
  tcp_poll();
  ai = take(KERNEL_APPIN_CONN_OPENED, 1, "deferred refusal published");
  test_assert("refusal reported", ai.data.conn_opened.status != 0);
  test_assert("refused connection unlinked", app.conns == NULL);
  expect_no_kout("no further completions");
}

/* A successful open while the ring is full: OPENED, then a RESET that
 * arrived meanwhile, both delivered in order. */
static void test_open_kout_full_then_reset(void *p)
{
  struct connection *c1;
  struct kernel_appin ai;

  setup(ALLOC_POISON);

  c1 = open_conn(1);
  block_kout();
  deliver(c1->local_port, c1->remote_port, TCP_SYN | TCP_ACK, 1);
  deliver(c1->local_port, c1->remote_port, TCP_RST | TCP_ACK, 0);
  unblock_kout();
  tcp_poll();

  ai = take(KERNEL_APPIN_CONN_OPENED, 1, "deferred OPENED published");
  test_assert("open succeeded", ai.data.conn_opened.status == 0);
  take(KERNEL_APPIN_STATUS_CONN_RESET, 1, "deferred RESET follows OPENED");

  abort_conn(c1);
  test_assert("connection unlinked", app.conns == NULL);
}

/* A peer reset while the ring is full is deferred; CLOSE waits for it. */
static void test_reset_kout_full(void *p)
{
  struct connection *c1;
  struct kernel_appin ai;
  uint16_t lport, rport;

  setup(ALLOC_POISON);

  c1 = open_conn(1);
  establish(c1);
  lport = c1->local_port;
  rport = c1->remote_port;

  block_kout();
  deliver(lport, rport, TCP_RST | TCP_ACK, 0);
  test_assert("blocked ring defers the close request",
      close_req(1, lport, rport, 0) == 0);
  unblock_kout();
  test_assert("close waits for the pending RESET",
      appif_ctx_poll(&app, ctx) == 0);
  tcp_poll();
  take(KERNEL_APPIN_STATUS_CONN_RESET, 1, "deferred RESET published");

  test_assert("close proceeds after RESET", appif_ctx_poll(&app, ctx) == 1);
  fire_timers();
  ai = take(KERNEL_APPIN_STATUS_CONN_CLOSE, 1, "CLOSE published");
  test_assert("close succeeded", ai.data.status.status == 0);
  test_assert("connection unlinked", app.conns == NULL);
}

/* The close timer must not free a connection it could not report. */
static void test_close_kout_full(void *p)
{
  struct connection *c1;
  struct kernel_appin ai;

  setup(ALLOC_POISON);

  c1 = open_conn(1);
  establish(c1);
  test_assert("CONN_CLOSE consumed",
      close_req(1, c1->local_port, c1->remote_port, 0) == 1);
  expect_no_kout("graceful close completes on the timer");

  block_kout();
  fire_timers();
  test_assert("closing connection kept linked and intact",
      app.conns == c1 && c1->status == CONN_CLOSED && c1->opaque == 1);

  unblock_kout();
  fire_timers();
  ai = take(KERNEL_APPIN_STATUS_CONN_CLOSE, 1, "retried CLOSE published");
  test_assert("close succeeded", ai.data.status.status == 0);
  test_assert("connection unlinked", app.conns == NULL);
}

/* While a live application leaves its ring full, close retries back off to a
 * bounded interval instead of waking the slow path every 100 us. */
static void test_close_kout_full_backoff(void *p)
{
  struct connection *c1;
  struct kernel_appin ai;
  int i;

  setup(ALLOC_POISON);

  c1 = open_conn(1);
  establish(c1);
  test_assert("CONN_CLOSE consumed",
      close_req(1, c1->local_port, c1->remote_port, 0) == 1);

  block_kout();
  for (i = 0; i < 16; i++)
    fire_timers_within(1000000);
  test_assert("stalled application keeps the connection intact",
      app.conns == c1 && c1->status == CONN_CLOSED && c1->opaque == 1 &&
      flows_freed == 0);
  test_assert("retry still armed", c1->to_armed && next_timer_us() != -1U);
  /* Check the stored interval, not the time left on the re-armed timer:
   * that shrinks with any delay before this check. CLOSE_RETRY_MAX_US in
   * tcp.c: the slow path's idle wakeup interval. */
  test_assert("retry backed off", c1->timeout > 1000);
  test_assert("retry interval bounded", c1->timeout <= 10000);

  unblock_kout();
  fire_timers_within(1000000);
  ai = take(KERNEL_APPIN_STATUS_CONN_CLOSE, 1, "retried CLOSE published");
  test_assert("close succeeded", ai.data.status.status == 0);
  test_assert("connection unlinked and released",
      app.conns == NULL && flows_freed == 1);
  test_assert("no retry left armed", next_timer_us() == -1U);
}

/* A CLOSE that an exited application can never drain must not pin the
 * connection's flow, buffers and port or keep retrying. */
static void test_close_kout_full_app_exited(void *p)
{
  struct connection *c1;
  struct listener *l;
  uint16_t lport, rport;

  setup(ALLOC_POISON);

  c1 = open_conn(1);
  establish(c1);
  lport = c1->local_port;
  rport = c1->remote_port;
  test_assert("CONN_CLOSE consumed", close_req(1, lport, rport, 0) == 1);

  block_kout();
  fire_timers();
  test_assert("closing connection kept while the application lives",
      app.conns == c1 && c1->status == CONN_CLOSED && flows_freed == 0);
  test_assert("ephemeral port still held",
      tcp_listen(ctx, 20, lport, 1, 0, &l) != 0);

  /* uxsocket_error(): the application exited without draining its ring. */
  app.closed = true;
  fire_timers_within(1000000);
  test_assert("connection unlinked", app.conns == NULL);
  test_assert("flow and buffers released",
      flows_freed == 1 && packetmem_freed == 2);
  test_assert("no retry left armed", next_timer_us() == -1U);
  test_assert("nothing published to the exited application",
      kout[kout_cons].type == KOUT_BUSY);

  /* A late segment walks the hash bucket the connection was on. */
  deliver(lport, rport, TCP_RST | TCP_ACK, 0);
  test_assert("cc list empty", cc_next_ts(0) == -1U);
  test_assert("ephemeral port released",
      tcp_listen(ctx, 20, lport, 1, 0, &l) == 0);
}

/* Flow registration failing after cc_conn_init() must not leave a freed
 * connection on the congestion-control list. */
static void test_open_flow_add_fails(void *p)
{
  struct connection *a, *b;
  struct kernel_appin ai;

  setup(ALLOC_POISON);

  a = open_conn(1);
  establish(a);
  b = open_conn(2);
  fail_next_add = 1;
  deliver(b->local_port, b->remote_port, TCP_SYN | TCP_ACK, 1);
  ai = take(KERNEL_APPIN_CONN_OPENED, 2, "failed registration published");
  test_assert("open failed", ai.data.conn_opened.status != 0);
  test_assert("failed connection unlinked", app.conns == a);

  /* Removing a from the cc list walks past b if b was left on it. */
  abort_conn(a);
  test_assert("cc list empty", cc_next_ts(0) == -1U);
  test_assert("all connections unlinked", app.conns == NULL);
}

/* Accept-side registration failures keep the pending accept but must undo
 * cc_conn_init(); listener close then fails and frees that accept. */
static void test_accept_flow_add_fails_then_listen_close(void *p)
{
  struct kernel_appout req;
  struct kernel_appin ai;

  setup(ALLOC_POISON);

  memset(&req, 0, sizeof(req));
  req.data.listen_open.opaque = 10;
  req.data.listen_open.local_port = 80;
  req.data.listen_open.backlog = 4;
  test_assert("LISTEN_OPEN consumed",
      kin_submit(KERNEL_APPOUT_LISTEN_OPEN, &req) == 1);
  ai = take(KERNEL_APPIN_STATUS_LISTEN_OPEN, 10, "listener opened");
  test_assert("listen status", ai.data.status.status == 0);

  memset(&req, 0, sizeof(req));
  req.data.accept_conn.listen_opaque = 10;
  req.data.accept_conn.conn_opaque = 11;
  req.data.accept_conn.local_port = 80;
  test_assert("ACCEPT_CONN consumed",
      kin_submit(KERNEL_APPOUT_ACCEPT_CONN, &req) == 1);

  fail_next_add = 2;
  deliver(80, 5001, TCP_SYN, 1);
  take(KERNEL_APPIN_LISTEN_NEWCONN, 10, "first SYN announced");
  deliver(80, 5002, TCP_SYN, 1);
  take(KERNEL_APPIN_LISTEN_NEWCONN, 10, "second SYN announced");
  tcp_poll();
  expect_no_kout("failed registrations publish nothing");

  memset(&req, 0, sizeof(req));
  req.data.listen_close.opaque = 10;
  req.data.listen_close.local_port = 80;
  test_assert("LISTEN_CLOSE fails pending accept",
      kin_submit(KERNEL_APPOUT_LISTEN_CLOSE, &req) == 1);
  ai = take(KERNEL_APPIN_ACCEPTED_CONN, 11, "pending accept failed");
  test_assert("accept failure status", ai.data.accept_connection.status != 0);
  test_assert("LISTEN_CLOSE completes", appif_ctx_poll(&app, ctx) == 1);
  ai = take(KERNEL_APPIN_STATUS_LISTEN_CLOSE, 10, "listener closed");
  test_assert("listen close status", ai.data.status.status == 0);

  test_assert("cc list empty", cc_next_ts(0) == -1U);
  test_assert("no connections linked", app.conns == NULL);
}

/* A retransmitted SYN without timestamps must not destroy an open
 * connection that is still on every list. */
static void test_open_syn_without_ts(void *p)
{
  struct connection *a;

  setup(ALLOC_POISON);

  a = open_conn(1);
  establish(a);
  deliver(a->local_port, a->remote_port, TCP_SYN, 0);
  expect_no_kout("bogus SYN dropped");
  test_assert("open connection kept", app.conns == a &&
      a->status == CONN_OPEN);
  abort_conn(a);
  test_assert("cc list empty", cc_next_ts(0) == -1U);
  test_assert("connection unlinked", app.conns == NULL);
}

int main(int argc, char *argv[])
{
  int ret = 0;

  if (test_subcase("refused open, new opens, close request terminates",
        test_refused_open_then_close, NULL))
    ret = 1;
  if (test_subcase("refused open with full kout is deferred",
        test_refused_open_kout_full, NULL))
    ret = 1;
  if (test_subcase("open with full kout defers OPENED then RESET",
        test_open_kout_full_then_reset, NULL))
    ret = 1;
  if (test_subcase("reset with full kout is deferred before close",
        test_reset_kout_full, NULL))
    ret = 1;
  if (test_subcase("close with full kout retries before freeing",
        test_close_kout_full, NULL))
    ret = 1;
  if (test_subcase("close retries back off while kout stays full",
        test_close_kout_full_backoff, NULL))
    ret = 1;
  if (test_subcase("close with full kout after application exit frees",
        test_close_kout_full_app_exited, NULL))
    ret = 1;
  if (test_subcase("open flow registration failure undoes cc",
        test_open_flow_add_fails, NULL))
    ret = 1;
  if (test_subcase("accept registration failure undoes cc, listener close",
        test_accept_flow_add_fails_then_listen_close, NULL))
    ret = 1;
  if (test_subcase("SYN without timestamp keeps open connection",
        test_open_syn_without_ts, NULL))
    ret = 1;

  return ret;
}
