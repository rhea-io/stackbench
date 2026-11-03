/*
 * SIMULATED regression tests for VCL epoll half-close semantics.
 *
 * The real vppcom.c is compiled into this file, so its static epoll handlers
 * can be driven directly, and linked with the other VCL sources and VPP's
 * vppinfra/svm libraries. There is no VPP process, shared memory segment,
 * message queue or network: the test plays VPP. It hands session events to
 * vcl_epoll_wait_handle_mq_event in the order vppcom_epoll_wait dispatches a
 * message-queue batch, and it sets FIFO fill levels by moving head and tail
 * of svm_fifo_t structures in private memory. Passing here is not evidence
 * from a real VPP backend.
 *
 * Linux reference: a peer FIN on an established socket makes it readable
 * (EOF), keeps it writable, and reports EPOLLIN|EPOLLRDHUP, never EPOLLHUP,
 * until the local side has shut down as well; a reset reports
 * EPOLLERR|EPOLLHUP.
 */

#include <vcl/vppcom.c>

#define SIM_FIFO_SIZE (1 << 20)
#define SIM_MAX_EVENTS 16
#define SIM_MAX_MQ 16

static vcl_worker_t *sim_wrk;
static u32 sim_vep;
static int sim_failures, sim_checks, sim_case_failed;
static session_event_t *sim_mq[SIM_MAX_MQ];
static u32 sim_n_mq;

#define CHECK(_cond, _fmt, _args...)                                          \
  do                                                                          \
    {                                                                         \
      sim_checks++;                                                           \
      if (!(_cond))                                                           \
	{                                                                     \
	  sim_failures++;                                                     \
	  sim_case_failed = 1;                                                \
	  printf ("    FAIL line %d: " _fmt "\n", __LINE__, ##_args);         \
	}                                                                     \
    }                                                                         \
  while (0)

static const char *
sim_mask_str (u32 m)
{
  static char buf[8][96];
  static int slot;
  char *b = buf[slot++ & 7];
  b[0] = 0;
  if (!m)
    return "none";
  if (m & EPOLLIN)
    strcat (b, "IN|");
  if (m & EPOLLOUT)
    strcat (b, "OUT|");
  if (m & EPOLLRDHUP)
    strcat (b, "RDHUP|");
  if (m & EPOLLHUP)
    strcat (b, "HUP|");
  if (m & EPOLLERR)
    strcat (b, "ERR|");
  if (m & EPOLLET)
    strcat (b, "ET|");
  if (m & EPOLLONESHOT)
    strcat (b, "ONESHOT|");
  if (b[0])
    b[strlen (b) - 1] = 0;
  return b;
}

static svm_fifo_t *
sim_fifo (void)
{
  svm_fifo_t *f = clib_mem_alloc_aligned (sizeof (*f), CLIB_CACHE_LINE_BYTES);
  svm_fifo_shared_t *shr =
    clib_mem_alloc_aligned (sizeof (*shr), CLIB_CACHE_LINE_BYTES);

  clib_memset (f, 0, sizeof (*f));
  clib_memset (shr, 0, sizeof (*shr));
  shr->size = SIM_FIFO_SIZE;
  f->shr = shr;
  return f;
}

/* Bytes queued in a FIFO: RX holds unread data, TX unsent data. */
static void
sim_fifo_fill (svm_fifo_t *f, u32 bytes)
{
  f->shr->head = 0;
  f->shr->tail = bytes;
}

static vcl_session_t *
sim_s (u32 si)
{
  return vcl_session_get (sim_wrk, si);
}

static u64
sim_vpp_handle (u32 si)
{
  return 0x7000 + si;
}

/* An established, non-blocking TCP session as VCL holds it after accept. */
static u32
sim_session (u32 rx_bytes, u32 tx_bytes)
{
  vcl_session_t *s = vcl_session_alloc (sim_wrk);

  s->session_type = VPPCOM_PROTO_TCP;
  s->session_state = VCL_STATE_READY;
  s->vpp_handle = sim_vpp_handle (s->session_index);
  s->rx_fifo = sim_fifo ();
  s->tx_fifo = sim_fifo ();
  sim_fifo_fill (s->rx_fifo, rx_bytes);
  sim_fifo_fill (s->tx_fifo, tx_bytes);
  vcl_session_set_attr (s, VCL_SESS_ATTR_NONBLOCK);
  vcl_session_table_add_vpp_handle (sim_wrk, s->vpp_handle, s->session_index);
  return s->session_index;
}

static u64
sim_data (u32 si)
{
  return 0xd000 + si;
}

static int
sim_ctl (int op, u32 si, u32 events)
{
  struct epoll_event ev = { .events = events, .data.u64 = sim_data (si) };
  return vppcom_epoll_ctl (sim_vep, op, vcl_session_handle_from_index (si),
			   &ev);
}

/* VPP side: queue a control event carrying a message for session si. */
static void
sim_vpp_ctrl (u8 type, u32 si)
{
  session_event_t *e = clib_mem_alloc (256);

  if (sim_n_mq >= SIM_MAX_MQ)
    abort ();
  clib_memset (e, 0, 256);
  e->event_type = type;
  if (type == SESSION_CTRL_EVT_DISCONNECTED)
    ((session_disconnected_msg_t *) e->data)->handle = sim_vpp_handle (si);
  else
    ((session_reset_msg_t *) e->data)->handle = sim_vpp_handle (si);
  sim_mq[sim_n_mq++] = e;
}

/* VPP side: the peer's FIN reached session si. */
static void
sim_vpp_peer_fin (u32 si)
{
  sim_vpp_ctrl (SESSION_CTRL_EVT_DISCONNECTED, si);
}

static void
sim_vpp_reset (u32 si)
{
  sim_vpp_ctrl (SESSION_CTRL_EVT_RESET, si);
}

/* VPP side: the peer acknowledged everything; the TX FIFO drained and its
 * dequeue notification fires. */
static void
sim_vpp_tx_drained (u32 si)
{
  session_event_t *e = clib_mem_alloc (256);

  if (sim_n_mq >= SIM_MAX_MQ)
    abort ();
  clib_memset (e, 0, 256);
  sim_fifo_fill (sim_s (si)->tx_fifo, 0);
  e->event_type = SESSION_IO_EVT_TX;
  e->session_index = si;
  sim_mq[sim_n_mq++] = e;
}

/* One vppcom_epoll_wait: postponed events and the level-triggered rescan
 * (wait -2 returns right after them), then the queued VPP messages handled
 * as vcl_epoll_wait_handle_mq does. */
static int
sim_epoll_wait (struct epoll_event *events)
{
  int rv = vppcom_epoll_wait (sim_vep, events, SIM_MAX_EVENTS, -2);
  u32 n, i;

  if (rv < 0)
    return rv;
  n = rv;
  for (i = 0; i < sim_n_mq; i++)
    {
      if (n < SIM_MAX_EVENTS)
	vcl_epoll_wait_handle_mq_event (sim_wrk, sim_mq[i], events, &n);
      else
	vcl_handle_mq_event (sim_wrk, sim_mq[i]);
      clib_mem_free (sim_mq[i]);
    }
  sim_n_mq = 0;
  return n;
}

/* Mask reported for session si in one wait; 0 if absent. Counts entries
 * so duplicates, which Linux never reports, are caught. */
static u32
sim_reported (struct epoll_event *events, int n, u32 si, int *count)
{
  u32 mask = 0;
  int i;

  *count = 0;
  for (i = 0; i < n; i++)
    if (events[i].data.u64 == sim_data (si))
      {
	mask |= events[i].events;
	*count += 1;
      }
  return mask;
}

/* Wait once and require exactly `want` for session si (0: not reported). */
static void
sim_expect (u32 si, u32 want, const char *what)
{
  struct epoll_event events[SIM_MAX_EVENTS];
  int count, n = sim_epoll_wait (events);
  u32 got;

  CHECK (n >= 0, "%s: vppcom_epoll_wait returned %d", what, n);
  if (n < 0)
    return;
  got = sim_reported (events, n, si, &count);
  CHECK (count <= 1, "%s: session reported %d times in one wait", what,
	 count);
  CHECK (got == want, "%s: reported %s, expected %s", what, sim_mask_str (got),
	 sim_mask_str (want));
  CHECK (n == count, "%s: %d unrelated events", what, n - count);
}

static void
sim_expect_armed (u32 si, u32 interest, const char *what)
{
  u32 ev = sim_s (si)->vep.ev.events;
  CHECK (ev == (interest | EPOLLHUP | EPOLLERR),
	 "%s: registration %s, expected %s still armed", what, sim_mask_str (ev),
	 sim_mask_str (interest | EPOLLHUP | EPOLLERR));
}

static void
sim_expect_disarmed (u32 si, const char *what)
{
  u32 ev = sim_s (si)->vep.ev.events;
  CHECK (ev == 0, "%s: registration %s, expected disarmed", what,
	 sim_mask_str (ev));
}

static int
sim_listed (u32 si)
{
  return sim_s (si)->vep.lt_next != VCL_INVALID_SESSION_INDEX;
}

/* Remove the case's sessions from the epoll set and retire them. */
static void
sim_retire (u32 si)
{
  vcl_session_t *s = sim_s (si);
  if (s->flags & VCL_SESSION_F_IS_VEP_SESSION)
    vppcom_epoll_ctl (sim_vep, EPOLL_CTL_DEL,
		      vcl_session_handle_from_index (si), 0);
  vcl_session_table_del_vpp_handle (sim_wrk, s->vpp_handle);
  s->session_state = VCL_STATE_CLOSED;
}

typedef void (*sim_case_fn) (void);

static int sim_cases, sim_cases_failed;

static void
sim_run (const char *name, sim_case_fn fn)
{
  sim_case_failed = 0;
  sim_n_mq = 0;
  vec_reset_length (sim_wrk->unhandled_evts_vector);
  fn ();
  if (sim_wrk->ep_lt_current != VCL_INVALID_SESSION_INDEX)
    {
      sim_failures++;
      sim_case_failed = 1;
      printf ("    FAIL: level-triggered list not empty after the case\n");
    }
  sim_cases++;
  sim_cases_failed += sim_case_failed;
  printf ("%s %s\n", sim_case_failed ? "FAIL" : "PASS", name);
}

#define LT_IN_OUT_RDHUP (EPOLLIN | EPOLLOUT | EPOLLRDHUP)

/* HAProxy's frontend pattern: LT IN|OUT|RDHUP, response backed up in a full
 * TX FIFO, the client's FIN arrives while the session is not listed. */
static void
case_fin_lt_in_out_rdhup (void)
{
  u32 si = sim_session (0, SIM_FIFO_SIZE);

  CHECK (sim_ctl (EPOLL_CTL_ADD, si, LT_IN_OUT_RDHUP) == 0, "ADD");
  sim_expect (si, 0, "full TX, empty RX");

  sim_vpp_peer_fin (si);
  sim_expect (si, EPOLLIN | EPOLLRDHUP, "peer FIN");
  sim_expect_armed (si, LT_IN_OUT_RDHUP, "after peer FIN");

  /* LT: EOF stays readable while EPOLLIN is registered, as on Linux. */
  sim_expect (si, EPOLLIN | EPOLLRDHUP, "next wait after peer FIN");

  /* The application read EOF and stops reading; it still has data to send. */
  CHECK (sim_ctl (EPOLL_CTL_MOD, si, EPOLLOUT) == 0, "MOD OUT");
  sim_expect (si, 0, "OUT-only interest, full TX");
  CHECK (!sim_listed (si), "session left the LT list");
  sim_expect_armed (si, EPOLLOUT, "after dropping EPOLLIN");

  sim_vpp_tx_drained (si);
  sim_expect (si, EPOLLOUT, "TX dequeue notification");
  sim_retire (si);
}

static void
case_fin_et_in_out_rdhup (void)
{
  u32 interest = LT_IN_OUT_RDHUP | EPOLLET;
  u32 si = sim_session (0, SIM_FIFO_SIZE);

  CHECK (sim_ctl (EPOLL_CTL_ADD, si, interest) == 0, "ADD");
  sim_expect (si, 0, "full TX, empty RX");

  sim_vpp_peer_fin (si);
  sim_expect (si, EPOLLIN | EPOLLRDHUP, "peer FIN");
  sim_expect_armed (si, interest, "after peer FIN");
  sim_expect (si, 0, "ET: no repeat");

  sim_vpp_tx_drained (si);
  sim_expect (si, EPOLLOUT, "TX dequeue notification");
  sim_retire (si);
}

static void
case_fin_out_only (void)
{
  u32 si = sim_session (0, SIM_FIFO_SIZE);

  CHECK (sim_ctl (EPOLL_CTL_ADD, si, EPOLLOUT) == 0, "ADD");
  sim_expect (si, 0, "full TX");

  sim_vpp_peer_fin (si);
  sim_expect (si, 0, "peer FIN with OUT-only interest");
  sim_expect_armed (si, EPOLLOUT, "after peer FIN");
  CHECK (!sim_listed (si), "not listed");

  sim_vpp_tx_drained (si);
  sim_expect (si, EPOLLOUT, "TX dequeue notification");
  sim_expect (si, EPOLLOUT, "LT repeat while writable");
  sim_retire (si);
}

/* An application that adds a session after VPP already reported its FIN:
 * EPOLL_CTL_ADD postpones a DISCONNECTED event. */
static void
case_add_after_fin (void)
{
  u32 a = sim_session (0, SIM_FIFO_SIZE);
  u32 b = sim_session (0, SIM_FIFO_SIZE);

  sim_s (a)->session_state = VCL_STATE_VPP_CLOSING;
  sim_s (b)->session_state = VCL_STATE_VPP_CLOSING;

  CHECK (sim_ctl (EPOLL_CTL_ADD, a, EPOLLIN | EPOLLRDHUP) == 0, "ADD a");
  sim_expect (a, EPOLLIN | EPOLLRDHUP, "LT IN|RDHUP added after FIN");
  sim_expect_armed (a, EPOLLIN | EPOLLRDHUP, "a after first wait");
  sim_retire (a);

  CHECK (sim_ctl (EPOLL_CTL_ADD, b, EPOLLOUT) == 0, "ADD b");
  sim_expect (b, 0, "LT OUT-only added after FIN, full TX");
  sim_expect_armed (b, EPOLLOUT, "b after first wait");
  sim_vpp_tx_drained (b);
  sim_expect (b, EPOLLOUT, "b: TX dequeue notification");
  sim_retire (b);
}

/* The FIN arrives while the session is listed, so the rescan alone must
 * report it once the application drained RX and TX is full. */
static void
case_lt_rescan_full_tx (void)
{
  u32 si = sim_session (100, SIM_FIFO_SIZE);

  CHECK (sim_ctl (EPOLL_CTL_ADD, si, LT_IN_OUT_RDHUP) == 0, "ADD");
  sim_vpp_peer_fin (si);
  sim_expect (si, EPOLLIN, "unread data; FIN skipped while listed");
  CHECK (sim_s (si)->session_state == VCL_STATE_VPP_CLOSING, "VPP_CLOSING");
  CHECK (sim_listed (si), "listed");

  sim_fifo_fill (sim_s (si)->rx_fifo, 0);
  sim_expect (si, EPOLLIN | EPOLLRDHUP, "rescan: RX drained, TX full");
  sim_expect_armed (si, LT_IN_OUT_RDHUP, "after rescan");
  sim_expect (si, EPOLLIN | EPOLLRDHUP, "rescan repeats");

  CHECK (sim_ctl (EPOLL_CTL_MOD, si, EPOLLOUT) == 0, "MOD OUT");
  sim_expect (si, 0, "rescan: OUT-only interest, TX full");
  CHECK (!sim_listed (si), "left the LT list");
  sim_expect_armed (si, EPOLLOUT, "after OUT-only rescan");

  sim_vpp_tx_drained (si);
  sim_expect (si, EPOLLOUT, "TX dequeue notification");
  sim_retire (si);
}

/* Both directions closed: VCL keeps reporting HUP and disarming. */
static void
case_local_shut_wr_then_fin (void)
{
  u32 a = sim_session (0, SIM_FIFO_SIZE);
  u32 b = sim_session (0, SIM_FIFO_SIZE);
  u32 c = sim_session (0, SIM_FIFO_SIZE);

  CHECK (sim_ctl (EPOLL_CTL_ADD, a, LT_IN_OUT_RDHUP) == 0, "ADD a");
  CHECK (sim_ctl (EPOLL_CTL_ADD, b, EPOLLIN | EPOLLOUT) == 0, "ADD b");
  CHECK (sim_ctl (EPOLL_CTL_ADD, c, LT_IN_OUT_RDHUP) == 0, "ADD c");

  /* vppcom_session_shutdown (SHUT_WR) records this flag before it sends
   * the shutdown request to VPP, which is not simulated here. */
  sim_s (a)->flags |= VCL_SESSION_F_WR_SHUTDOWN;
  sim_vpp_peer_fin (a);
  sim_expect (a, EPOLLRDHUP | EPOLLHUP, "SHUT_WR then FIN, RDHUP interest");
  sim_expect_disarmed (a, "a");

  sim_s (b)->flags |= VCL_SESSION_F_WR_SHUTDOWN;
  sim_vpp_peer_fin (b);
  sim_expect (b, EPOLLHUP, "SHUT_WR then FIN, no RDHUP interest");
  sim_expect_disarmed (b, "b");

  /* FIN first (half-closed), then the local SHUT_WR: the next rescan with
   * nothing to read or write reports HUP|RDHUP as before. In VPP_CLOSING
   * vppcom_session_shutdown sends nothing to VPP, so it runs for real. */
  sim_vpp_peer_fin (c);
  sim_expect (c, EPOLLIN | EPOLLRDHUP, "FIN on c");
  CHECK (vppcom_session_shutdown (vcl_session_handle_from_index (c),
				  SHUT_WR) == VPPCOM_OK,
	 "SHUT_WR on c");
  sim_expect (c, EPOLLHUP | EPOLLRDHUP, "rescan after the local SHUT_WR");
  sim_expect_disarmed (c, "c");

  sim_retire (a);
  sim_retire (b);
  sim_retire (c);
}

static void
case_reset (void)
{
  u32 a = sim_session (0, SIM_FIFO_SIZE);
  u32 b = sim_session (0, SIM_FIFO_SIZE);
  u32 c = sim_session (0, SIM_FIFO_SIZE);

  CHECK (sim_ctl (EPOLL_CTL_ADD, a, LT_IN_OUT_RDHUP) == 0, "ADD a");
  sim_vpp_reset (a);
  sim_expect (a, EPOLLERR | EPOLLHUP | EPOLLRDHUP | EPOLLIN,
	      "reset, IN|OUT|RDHUP interest");
  sim_expect_disarmed (a, "a");

  CHECK (sim_ctl (EPOLL_CTL_ADD, b, EPOLLOUT) == 0, "ADD b");
  sim_vpp_reset (b);
  sim_expect (b, EPOLLERR | EPOLLHUP, "reset, OUT-only interest");
  sim_expect_disarmed (b, "b");

  /* Reset of a half-closed session that still waits for EPOLLOUT. */
  CHECK (sim_ctl (EPOLL_CTL_ADD, c, LT_IN_OUT_RDHUP) == 0, "ADD c");
  sim_vpp_peer_fin (c);
  sim_expect (c, EPOLLIN | EPOLLRDHUP, "FIN on c");
  CHECK (sim_ctl (EPOLL_CTL_MOD, c, EPOLLOUT) == 0, "MOD c OUT");
  sim_expect (c, 0, "c waits for EPOLLOUT");
  sim_vpp_reset (c);
  sim_expect (c, EPOLLERR | EPOLLHUP, "reset after half-close");
  sim_expect_disarmed (c, "c");

  sim_retire (a);
  sim_retire (b);
  sim_retire (c);
}

/* Knot's pattern: exclusive OUT, then IN once the response is out. */
static void
case_mod_in_after_fin (void)
{
  u32 lt = sim_session (0, SIM_FIFO_SIZE);
  u32 et = sim_session (0, SIM_FIFO_SIZE);

  CHECK (sim_ctl (EPOLL_CTL_ADD, lt, EPOLLOUT) == 0, "ADD lt");
  CHECK (sim_ctl (EPOLL_CTL_ADD, et, EPOLLOUT | EPOLLET) == 0, "ADD et");
  sim_vpp_peer_fin (lt);
  sim_vpp_peer_fin (et);
  sim_expect (lt, 0, "FIN with OUT-only interest (lt)");
  sim_expect (et, 0, "FIN with OUT-only interest (et)");

  CHECK (sim_ctl (EPOLL_CTL_MOD, lt, EPOLLIN) == 0, "MOD lt IN");
  sim_expect (lt, EPOLLIN, "LT MOD adds EPOLLIN, empty RX");
  sim_expect (lt, EPOLLIN, "LT repeat");
  sim_expect_armed (lt, EPOLLIN, "lt");
  sim_retire (lt);

  CHECK (sim_ctl (EPOLL_CTL_MOD, et, EPOLLIN | EPOLLRDHUP | EPOLLET) == 0,
	 "MOD et IN|RDHUP");
  sim_expect (et, EPOLLIN | EPOLLRDHUP, "ET MOD adds EPOLLIN, empty RX");
  sim_expect (et, 0, "ET: no repeat");
  sim_expect_armed (et, EPOLLIN | EPOLLRDHUP | EPOLLET, "et");
  sim_retire (et);
}

int
main (void)
{
  clib_mem_init (0, 64 << 20);
  /* No vppcom_app_create: no VPP to attach to. One worker on the
   * condvar message-queue path, which the test never waits on. */
  vcm->cfg.max_workers = 1;
  vcm->cfg.use_mq_eventfd = 0;
  vcm->debug = 0;
  clib_spinlock_init (&vcm->workers_lock);
  sim_wrk = vcl_worker_alloc_and_init ();
  if (!sim_wrk)
    {
      printf ("FAIL: cannot set up a VCL worker\n");
      return 1;
    }
  sim_vep = vppcom_epoll_create ();

  printf ("SIMULATED VCL epoll half-close tests: real vppcom.c, VPP played "
	  "by the test (no VPP process, message queue or network)\n");
  sim_run ("peer FIN, LT IN|OUT|RDHUP: IN|RDHUP, armed, later EPOLLOUT",
	   case_fin_lt_in_out_rdhup);
  sim_run ("peer FIN, ET IN|OUT|RDHUP: IN|RDHUP, armed, later EPOLLOUT",
	   case_fin_et_in_out_rdhup);
  sim_run ("peer FIN, OUT-only: no event, armed, later EPOLLOUT",
	   case_fin_out_only);
  sim_run ("EPOLL_CTL_ADD after peer FIN: postponed event, no HUP",
	   case_add_after_fin);
  sim_run ("LT rescan of half-closed session with full TX: no HUP",
	   case_lt_rescan_full_tx);
  sim_run ("local SHUT_WR plus peer FIN: HUP as before",
	   case_local_shut_wr_then_fin);
  sim_run ("reset: ERR|HUP as before, also after a half-close", case_reset);
  sim_run ("EPOLL_CTL_MOD adds EPOLLIN on half-closed session, empty RX",
	   case_mod_in_after_fin);

  printf ("SIMULATED: %d/%d cases passed, %d of %d checks failed\n",
	  sim_cases - sim_cases_failed, sim_cases, sim_failures, sim_checks);
  return sim_failures ? 1 : 0;
}
