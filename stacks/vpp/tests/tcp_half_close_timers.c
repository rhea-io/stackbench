/*
 * SIMULATED regression tests for VPP native TCP close-wait and fin-wait-2
 * timers on half-closed connections.
 *
 * The real tcp.c and tcp_input.c are compiled into this file and linked
 * with the built package's libvnet and the VPP libraries it needs. Their
 * graph node, node function and init registrations are compiled out, so
 * nothing here registers with vlib and no vlib main loop runs. There is no
 * VPP process, buffer pool, interface or network:
 * - Close and half-close reach TCP as an app's close or shutdown does: by
 *   the session layer's real transport_close / transport_half_close
 *   (libvnet), dispatched to this file's tcp.c through the transport table.
 *   An app detach, crash or exit closes its sessions the same way
 *   (session_detach_app, segment_manager_del_sessions -> session_close ->
 *   transport_close).
 * - A peer FIN, and a peer RST, run the real tcp_rcv_fin / tcp_rcv_rst and
 *   tcp_handle_disconnects from tcp_input.c.
 * - Our FIN being ACKed in FIN_WAIT_1 is handled inline in the
 *   tcp46_rcv_process node, which needs a vlib graph. sim_peer_acks_fin
 *   replays those statements (tcp_input.c, FIN_WAIT_1, "If FIN is ACKed").
 * - Data transfer is modeled: FIFO fill levels, sequence numbers and the
 *   retransmit timer updates that sending and ACKs make. Received data and
 *   ACKs never touch the wait-close timer in CLOSE_WAIT without a pending
 *   FIN or in FIN_WAIT_2 (tcp_input.c, rcv_process ACK and data steps).
 * - Test doubles record calls instead of acting: tcp_send_fin (changes
 *   only the connection's FIN state, sends nothing), tcp_send_reset,
 *   tcp_program_ack, the retransmit and persist timer handlers, the
 *   session notifications (transport closing = the app's DISCONNECTED,
 *   closed, reset, delete request) and the main thread's session node
 *   wakeup for timer dispatch.
 * - Time is simulated: the real TCP timer wheel, pending timer dispatch and
 *   connection cleanups run through tcp.c's tcp_update_time with a
 *   synthetic clock.
 * Passing here is not evidence from a real VPP backend.
 *
 * Linux reference: no timer closes a connection in CLOSE_WAIT while the
 * application holds it, and a connection that reached FIN_WAIT_2 through
 * shutdown (SHUT_WR) has no FIN_WAIT_2 timeout while the application holds
 * it. After the application's close the usual bounds apply.
 */

#include <vlib/vlib.h>

/* Compile out graph node, node function and init registrations: libvnet
 * owns the real ones, and this file must not add constructors that link
 * these objects into vlib's global lists. */
#undef VLIB_REGISTER_NODE
#define VLIB_REGISTER_NODE(x, ...)                                            \
  static __clib_unused vlib_node_registration_t sim_unregistered_##x
#undef VLIB_NODE_FN
#define VLIB_NODE_FN(node)                                                    \
  static __clib_unused uword sim_unregistered_##node##_fn
#undef VLIB_DECLARE_INIT_FUNCTION
#define VLIB_DECLARE_INIT_FUNCTION(x, tag)                                    \
  static __clib_unused void *sim_unregistered_##tag##_##x = x

#include <vnet/tcp/tcp.c>
#include <vnet/tcp/tcp_input.c>

#define SIM_FIFO_SIZE (1 << 20)
#define SIM_STEP      0.01 /* seconds per simulated TCP worker loop */
#define SIM_MAX_CONNS 256

static tcp_worker_ctx_t *sim_wrk;
static vlib_main_t sim_vm;
static f64 sim_now = 1.0;
static vlib_buffer_t sim_buf;
static int sim_failures, sim_checks, sim_case_failed;

/* Calls recorded by the test doubles in the current case. */
static struct
{
  u32 fins, resets, acks;
  u32 closing_ntf, closed_ntf, reset_ntf, delete_req;
  u32 rxt, persist;
} sim_n;

static const char *
sim_state (u32 state)
{
  static const char *names[] = {
#define _(sym, str) str,
    foreach_tcp_fsm_state
#undef _
  };
  return state < ARRAY_LEN (names) ? names[state] : "?";
}

#define CHECK(_cond, _fmt, _args...)                                          \
  do                                                                          \
    {                                                                         \
      sim_checks++;                                                           \
      if (!(_cond))                                                           \
	{                                                                     \
	  sim_failures++;                                                     \
	  sim_case_failed = 1;                                                \
	  printf ("    FAIL line %d (t=%.2f s): " _fmt "\n", __LINE__,        \
		  sim_now, ##_args);                                          \
	}                                                                     \
    }                                                                         \
  while (0)

/*
 * Test doubles for tcp_output.c and the session layer. Defined here, they
 * take precedence over libvnet's for this file's tcp.c and tcp_input.c.
 */

/* Only the connection-state effect of sending our FIN; no packet. */
void
tcp_send_fin (tcp_connection_t *tc)
{
  sim_n.fins++;
  if (!(tc->flags & TCP_CONN_FINSNT))
    {
      tc->snd_nxt += 1;
      tc->flags |= TCP_CONN_FINSNT;
      tc->flags &= ~TCP_CONN_FINPNDG;
    }
}

void
tcp_send_reset (tcp_connection_t *tc)
{
  sim_n.resets++;
}

void
tcp_program_ack (tcp_connection_t *tc)
{
  sim_n.acks++;
}

void
tcp_timer_retransmit_handler (tcp_connection_t *tc)
{
  sim_n.rxt++;
}

void
tcp_timer_persist_handler (tcp_connection_t *tc)
{
  sim_n.persist++;
}

void
tcp_timer_retransmit_syn_handler (tcp_connection_t *tc)
{
}

/* The app's DISCONNECTED event */
void
session_transport_closing_notify (transport_connection_t *tc)
{
  sim_n.closing_ntf++;
}

void
session_transport_closed_notify (transport_connection_t *tc)
{
  sim_n.closed_ntf++;
}

void
session_transport_reset_notify (transport_connection_t *tc)
{
  sim_n.reset_ntf++;
}

/* Wakes the main thread's session node to dispatch expired timers; the
 * test dispatches them itself, in sim_run_until. */
void
session_queue_run_on_main_thread (vlib_main_t *vm)
{
}

/* Connection removal; the test keeps the object to inspect it. */
void
session_transport_delete_request (transport_connection_t *tc,
				  transport_cleanup_cb_fn cb_fn)
{
  sim_n.delete_req++;
}

/*
 * Simulation helpers
 */

static f64
sim_secs (u32 timer_ticks)
{
  return timer_ticks * TCP_TIMER_TICK;
}

#define CW_SECS	 sim_secs (tcp_cfg.closewait_time)
#define FW2_SECS sim_secs (tcp_cfg.finwait2_time)
#define LA_SECS	 sim_secs (tcp_cfg.lastack_time)

/* Advance the clock to t, running the TCP worker's per-loop time update:
 * connection cleanups, timer wheel expiry and timer dispatch. */
static void
sim_run_until (f64 t)
{
  while (sim_now + 1e-9 < t)
    {
      sim_now = clib_min (sim_now + SIM_STEP, t);
      tcp_update_time (sim_now, 0);
    }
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

static session_t *
sim_session (tcp_connection_t *tc)
{
  return session_get (tc->c_s_index, tc->c_thread_index);
}

/* An established TCP connection with its session, as after accept. */
static tcp_connection_t *
sim_conn (void)
{
  session_worker_t *swrk = &session_main.wrk[0];
  tcp_connection_t *tc;
  session_t *s;

  if (pool_elts (sim_wrk->connections) >= SIM_MAX_CONNS - 1)
    abort ();
  tc = tcp_connection_alloc (0);
  pool_get_zero (swrk->sessions, s);
  s->session_index = s - swrk->sessions;
  s->thread_index = 0;
  s->session_type = session_type_from_proto_and_ip (TRANSPORT_PROTO_TCP, 1);
  s->session_state = SESSION_STATE_READY;
  s->connection_index = tc->c_c_index;
  s->rx_fifo = sim_fifo ();
  s->tx_fifo = sim_fifo ();

  tc->c_s_index = s->session_index;
  tc->c_is_ip4 = 1;
  tc->cfg_flags |= TCP_CFG_F_NO_ENDPOINT;
  tcp_connection_timers_init (tc);
  tc->state = TCP_STATE_ESTABLISHED;
  tc->snd_una = tc->snd_nxt = 1000;
  tc->rcv_nxt = 50000;
  tc->snd_wnd = 1 << 20;
  tc->snd_mss = 1460;
  tc->rto = THZ; /* 1 s */
  return tc;
}

/* Session layer: the app's close (or its detach or exit) and shutdown. */
static void
sim_app_close (tcp_connection_t *tc)
{
  transport_close (TRANSPORT_PROTO_TCP, tc->c_c_index, tc->c_thread_index);
}

static void
sim_app_shut_wr (tcp_connection_t *tc)
{
  transport_half_close (TRANSPORT_PROTO_TCP, tc->c_c_index,
			tc->c_thread_index);
}

/* The app queued bytes that the stack sent: unacknowledged in the TX
 * FIFO, snd_nxt advanced, retransmit timer running (tcp_output). */
static void
sim_send (tcp_connection_t *tc, u32 bytes)
{
  sim_session (tc)->tx_fifo->shr->tail += bytes;
  tc->snd_nxt += bytes;
  tcp_retransmit_timer_update (&sim_wrk->timer_wheel, tc);
}

/* The app queued bytes that are not sent yet. */
static void
sim_queue (tcp_connection_t *tc, u32 bytes)
{
  sim_session (tc)->tx_fifo->shr->tail += bytes;
}

/* The peer ACKed everything sent: the TX FIFO drains and the retransmit
 * timer is updated (tcp_rcv_ack). */
static void
sim_ack_all (tcp_connection_t *tc)
{
  svm_fifo_shared_t *shr = sim_session (tc)->tx_fifo->shr;
  shr->head = shr->tail = 0;
  tc->snd_una = tc->snd_nxt;
  tcp_retransmit_timer_update (&sim_wrk->timer_wheel, tc);
}

/* The peer sent bytes in order and the app read them. */
static void
sim_peer_data (tcp_connection_t *tc, u32 bytes)
{
  tc->rcv_nxt += bytes;
}

/* The peer's in-order FIN on an established connection: tcp_rcv_fin from
 * the established node, then the worker's disconnect notifications. */
static void
sim_peer_fin (tcp_connection_t *tc)
{
  u32 error = 0;

  clib_memset (&sim_buf, 0, sizeof (sim_buf));
  vnet_buffer (&sim_buf)->tcp.seq_number = tc->rcv_nxt;
  vnet_buffer (&sim_buf)->tcp.seq_end = tc->rcv_nxt;
  tcp_rcv_fin (sim_wrk, tc, &sim_buf, &error);
  tcp_handle_disconnects (sim_wrk);
}

static void
sim_peer_rst (tcp_connection_t *tc)
{
  tcp_rcv_rst (sim_wrk, tc);
  tcp_handle_disconnects (sim_wrk);
}

/* Replay of tcp46_rcv_process_inline, TCP_STATE_FIN_WAIT_1, when the ACK
 * covers our FIN and no FIN was received (tcp_input.c): */
static void
sim_peer_acks_fin (tcp_connection_t *tc)
{
  CHECK (tc->state == TCP_STATE_FIN_WAIT_1 && (tc->flags & TCP_CONN_FINSNT),
	 "replayed FIN ACK needs FIN_WAIT_1 with our FIN sent (state %s)",
	 sim_state (tc->state));
  tc->snd_una = tc->snd_nxt; /* tcp_rcv_ack */
  tcp_connection_timers_reset (tc);
  tcp_connection_set_state (tc, TCP_STATE_FIN_WAIT_2);
  tcp_timer_set (&sim_wrk->timer_wheel, tc, TCP_TIMER_WAITCLOSE,
		 tcp_cfg.finwait2_time);
}

static int
sim_waitclose_armed (tcp_connection_t *tc)
{
  return tcp_timer_is_active (tc, TCP_TIMER_WAITCLOSE);
}

/* The connection is held open: same state, no notification of its end,
 * no reset sent, no removal. */
static void
sim_expect_held (tcp_connection_t *tc, tcp_state_t state, const char *what)
{
  CHECK (tc->state == state, "%s: state %s, expected %s", what,
	 sim_state (tc->state), sim_state (state));
  CHECK (sim_n.closed_ntf == 0, "%s: transport closed notified %u times", what,
	 sim_n.closed_ntf);
  CHECK (sim_n.resets == 0, "%s: %u resets sent", what, sim_n.resets);
  CHECK (sim_n.delete_req == 0, "%s: connection removed", what);
}

/* Stop any timers so the next case starts from an idle wheel. */
static void
sim_retire (tcp_connection_t *tc)
{
  tcp_connection_timers_reset (tc);
}

typedef void (*sim_case_fn) (void);
static int sim_cases, sim_cases_failed;

static void
sim_run (const char *name, sim_case_fn fn)
{
  sim_case_failed = 0;
  clib_memset (&sim_n, 0, sizeof (sim_n));
  fn ();
  /* Let programmed cleanups of this case run before the next one. */
  sim_run_until (sim_now + 1);
  sim_cases++;
  sim_cases_failed += sim_case_failed;
  printf ("%s %s\n", sim_case_failed ? "FAIL" : "PASS", name);
}

/*
 * Cases
 */

/* HAProxy's frontend after the client's request and FIN: the response is
 * still being sent long after the FIN. Then the app closes with data
 * queued, and the existing drain bound runs from that close. */
static void
case_close_wait_held_while_sending (void)
{
  tcp_connection_t *tc = sim_conn ();
  f64 t0, t;

  t0 = sim_now;
  sim_peer_fin (tc);
  CHECK (tc->state == TCP_STATE_CLOSE_WAIT, "peer FIN: state %s",
	 sim_state (tc->state));
  CHECK (sim_n.closing_ntf == 1,
	 "peer FIN: DISCONNECTED (transport closing) notified %u times at the "
	 "FIN, expected once",
	 sim_n.closing_ntf);

  /* Response data in flight across the close-wait time */
  tc->rto = 3 * THZ;
  sim_send (tc, 16 << 10);
  sim_run_until (t0 + CW_SECS + 0.2);
  sim_expect_held (tc, TCP_STATE_CLOSE_WAIT, "past close-wait time");
  CHECK (tcp_timer_is_active (tc, TCP_TIMER_RETRANSMIT),
	 "retransmit timer stopped at close-wait time");
  sim_run_until (t0 + 3.2);
  CHECK (sim_n.rxt == 1, "retransmit timer fired %u times, expected once",
	 sim_n.rxt);
  sim_ack_all (tc);

  /* The app keeps sending for five close-wait times, ACKed every 100 ms */
  tc->rto = THZ;
  t = sim_now;
  while (sim_now < t + 5 * CW_SECS)
    {
      sim_send (tc, 16 << 10);
      sim_run_until (sim_now + 0.1);
      sim_ack_all (tc);
    }
  sim_expect_held (tc, TCP_STATE_CLOSE_WAIT, "sending for 5x close-wait");
  CHECK (sim_n.fins == 0, "FIN sent before the app closed");
  CHECK (sim_n.rxt == 1, "spurious retransmit timeouts: %u", sim_n.rxt);

  /* The app closes with 64 KiB still queued: FIN pending, drain bound */
  sim_queue (tc, 64 << 10);
  t = sim_now;
  sim_app_close (tc);
  CHECK (tc->state == TCP_STATE_CLOSE_WAIT && (tc->flags & TCP_CONN_FINPNDG),
	 "app close with queued data: state %s, FIN pending %u",
	 sim_state (tc->state), !!(tc->flags & TCP_CONN_FINPNDG));
  CHECK (sim_waitclose_armed (tc), "app close: drain bound not armed");
  sim_run_until (t + CW_SECS - 0.2);
  sim_expect_held (tc, TCP_STATE_CLOSE_WAIT, "draining after the app close");
  sim_run_until (t + CW_SECS + 0.2);
  CHECK (tc->state == TCP_STATE_LAST_ACK && sim_n.fins == 1,
	 "drain bound after the app close: state %s, %u FINs, expected "
	 "LAST_ACK after one FIN",
	 sim_state (tc->state), sim_n.fins);
  CHECK (sim_n.closed_ntf == 1, "drain bound: transport closed notified %u",
	 sim_n.closed_ntf);
  CHECK (sim_waitclose_armed (tc), "LAST_ACK: timer not armed");
  sim_run_until (t + CW_SECS + LA_SECS + 0.5);
  CHECK (tc->state == TCP_STATE_CLOSED && sim_n.delete_req == 1,
	 "last-ack timeout: state %s, removals %u", sim_state (tc->state),
	 sim_n.delete_req);
  sim_retire (tc);
}

/* An idle half-closed session the app holds, then closes with nothing
 * queued: FIN and LAST_ACK right away, as before. */
static void
case_close_wait_idle_then_close (void)
{
  tcp_connection_t *tc = sim_conn ();
  f64 t;

  sim_peer_fin (tc);
  sim_run_until (sim_now + 5 * CW_SECS);
  sim_expect_held (tc, TCP_STATE_CLOSE_WAIT, "idle for 5x close-wait");

  t = sim_now;
  sim_app_close (tc);
  CHECK (tc->state == TCP_STATE_LAST_ACK && sim_n.fins == 1,
	 "app close, nothing queued: state %s, %u FINs", sim_state (tc->state),
	 sim_n.fins);
  CHECK (sim_waitclose_armed (tc), "LAST_ACK: timer not armed");
  sim_run_until (t + LA_SECS - 0.5);
  CHECK (tc->state == TCP_STATE_LAST_ACK, "before last-ack timeout: %s",
	 sim_state (tc->state));
  sim_run_until (t + LA_SECS + 0.5);
  CHECK (tc->state == TCP_STATE_CLOSED && sim_n.delete_req == 1,
	 "last-ack timeout: state %s, removals %u", sim_state (tc->state),
	 sim_n.delete_req);
  sim_retire (tc);
}

/* HAProxy's backend connection after forwarding the client's FIN: our
 * FIN is ACKed and the server keeps sending its response. */
static void
case_fin_wait_2_half_closed_peer_sending (void)
{
  tcp_connection_t *tc = sim_conn ();
  f64 t;

  sim_app_shut_wr (tc);
  CHECK (tc->state == TCP_STATE_FIN_WAIT_1 && sim_n.fins == 1,
	 "SHUT_WR: state %s, %u FINs", sim_state (tc->state), sim_n.fins);
  sim_peer_acks_fin (tc);
  CHECK (tc->state == TCP_STATE_FIN_WAIT_2, "FIN ACKed: state %s",
	 sim_state (tc->state));

  t = sim_now;
  while (sim_now < t + 5 * FW2_SECS)
    {
      sim_peer_data (tc, 64 << 10);
      sim_run_until (sim_now + 0.5);
    }
  sim_expect_held (tc, TCP_STATE_FIN_WAIT_2,
		   "peer sending for 5x fin-wait-2 time");
  sim_retire (tc);
}

/* The same, then the app closes after the response (or detaches or
 * exits): the fin-wait-2 timeout applies from that close. */
static void
case_fin_wait_2_half_closed_then_close (void)
{
  tcp_connection_t *tc = sim_conn ();
  f64 t;

  sim_app_shut_wr (tc);
  sim_peer_acks_fin (tc);
  t = sim_now;
  while (sim_now < t + 2 * FW2_SECS)
    {
      sim_peer_data (tc, 64 << 10);
      sim_run_until (sim_now + 0.5);
    }
  sim_expect_held (tc, TCP_STATE_FIN_WAIT_2, "held for 2x fin-wait-2 time");

  t = sim_now;
  sim_app_close (tc);
  CHECK (sim_waitclose_armed (tc), "app close in FIN_WAIT_2: timer not armed");
  sim_run_until (t + FW2_SECS - 0.5);
  sim_expect_held (tc, TCP_STATE_FIN_WAIT_2, "before fin-wait-2 timeout");
  sim_run_until (t + FW2_SECS + 0.5);
  CHECK (tc->state == TCP_STATE_CLOSED && sim_n.resets == 1 &&
	   sim_n.closed_ntf == 1,
	 "fin-wait-2 timeout after the app close: state %s, %u resets, "
	 "closed notified %u",
	 sim_state (tc->state), sim_n.resets, sim_n.closed_ntf);
  sim_run_until (sim_now + 0.5);
  CHECK (sim_n.delete_req == 1, "removals %u", sim_n.delete_req);
  sim_retire (tc);
}

/* A full close reaching FIN_WAIT_2 is timed from FIN_WAIT_2 entry as
 * before; a later transport close (session_detach_app after the app's
 * close) does not extend it. */
static void
case_fin_wait_2_full_close (void)
{
  tcp_connection_t *tc = sim_conn ();
  f64 t;

  sim_app_close (tc);
  CHECK (tc->state == TCP_STATE_FIN_WAIT_1 && sim_n.fins == 1,
	 "app close: state %s, %u FINs", sim_state (tc->state), sim_n.fins);
  sim_peer_acks_fin (tc);
  t = sim_now;
  CHECK (sim_waitclose_armed (tc), "FIN_WAIT_2: timer not armed");
  sim_run_until (t + 10);
  sim_app_close (tc);
  sim_run_until (t + FW2_SECS - 0.5);
  sim_expect_held (tc, TCP_STATE_FIN_WAIT_2, "before fin-wait-2 timeout");
  sim_run_until (t + FW2_SECS + 0.5);
  CHECK (tc->state == TCP_STATE_CLOSED && sim_n.resets == 1 &&
	   sim_n.closed_ntf == 1,
	 "fin-wait-2 timeout: state %s, %u resets, closed notified %u",
	 sim_state (tc->state), sim_n.resets, sim_n.closed_ntf);
  sim_run_until (sim_now + 0.5);
  CHECK (sim_n.delete_req == 1, "removals %u", sim_n.delete_req);
  sim_retire (tc);
}

/* SHUT_WR, then the app's close before our FIN is ACKed: FIN_WAIT_2 is
 * timed as after a full close. */
static void
case_half_close_then_close_in_fin_wait_1 (void)
{
  tcp_connection_t *tc = sim_conn ();
  f64 t;

  sim_app_shut_wr (tc);
  sim_run_until (sim_now + 1);
  sim_app_close (tc);
  CHECK (tc->state == TCP_STATE_FIN_WAIT_1 && sim_waitclose_armed (tc),
	 "app close in FIN_WAIT_1: state %s, timer armed %u",
	 sim_state (tc->state), sim_waitclose_armed (tc));
  sim_peer_acks_fin (tc);
  t = sim_now;
  sim_run_until (t + FW2_SECS - 0.5);
  sim_expect_held (tc, TCP_STATE_FIN_WAIT_2, "before fin-wait-2 timeout");
  sim_run_until (t + FW2_SECS + 0.5);
  CHECK (tc->state == TCP_STATE_CLOSED && sim_n.resets == 1,
	 "fin-wait-2 timeout: state %s, %u resets", sim_state (tc->state),
	 sim_n.resets);
  sim_retire (tc);
}

/* A peer reset still ends a held half-closed connection at once. */
static void
case_reset_while_held (void)
{
  tcp_connection_t *cw = sim_conn ();
  tcp_connection_t *fw2 = sim_conn ();

  sim_peer_fin (cw);
  sim_app_shut_wr (fw2);
  sim_peer_acks_fin (fw2);
  sim_run_until (sim_now + 2 * FW2_SECS);
  sim_expect_held (cw, TCP_STATE_CLOSE_WAIT, "CLOSE_WAIT held");
  sim_expect_held (fw2, TCP_STATE_FIN_WAIT_2, "FIN_WAIT_2 held");

  sim_peer_rst (cw);
  CHECK (cw->state == TCP_STATE_CLOSED && sim_n.closed_ntf == 1,
	 "RST in CLOSE_WAIT: state %s, closed notified %u",
	 sim_state (cw->state), sim_n.closed_ntf);
  sim_peer_rst (fw2);
  CHECK (fw2->state == TCP_STATE_CLOSED && sim_n.closed_ntf == 2,
	 "RST in FIN_WAIT_2: state %s, closed notified %u",
	 sim_state (fw2->state), sim_n.closed_ntf);
  sim_run_until (sim_now + 0.5);
  CHECK (sim_n.delete_req == 2, "removals %u, expected 2", sim_n.delete_req);
  CHECK (sim_n.resets == 0, "%u resets sent in reply", sim_n.resets);
  sim_retire (cw);
  sim_retire (fw2);
}

int
main (void)
{
  clib_mem_init (0, 64 << 20);
  tcp_configuration_init ();

  vec_validate (tcp_main.wrk, 0);
  sim_wrk = tcp_get_worker (0);
  sim_wrk->vm = &sim_vm;
  sim_wrk->max_timers_per_loop = 10;
  /* Room for every case without pool_get_aligned_safe's realloc RPC */
  pool_alloc_aligned (sim_wrk->connections, SIM_MAX_CONNS,
		      CLIB_CACHE_LINE_BYTES);
  tcp_timer_initialize_wheel (&sim_wrk->timer_wheel,
			      tcp_expired_timers_dispatch, sim_now);
  tcp_set_time_now (sim_wrk, sim_now);

  /* Session layer: TCP in the transport table, one worker's sessions */
  transport_register_protocol (TRANSPORT_PROTO_TCP, &tcp_proto,
			       FIB_PROTOCOL_IP4, ~0);
  vec_validate (session_main.wrk, 0);

  printf ("SIMULATED VPP TCP half-close timer tests: real tcp.c and "
	  "tcp_input.c, simulated clock, peer and data transfer (no VPP "
	  "process, packets or network)\n");
  printf ("timers: close-wait %.0f s, fin-wait-2 %.0f s, last-ack %.0f s\n",
	  CW_SECS, FW2_SECS, LA_SECS);

  sim_run ("peer FIN while the app sends: held past close-wait time, other "
	   "timers kept; drain bound from the app's close",
	   case_close_wait_held_while_sending);
  sim_run ("peer FIN, idle app holds the session, then closes: LAST_ACK as "
	   "before",
	   case_close_wait_idle_then_close);
  sim_run ("SHUT_WR, FIN ACKed, peer keeps sending: no fin-wait-2 reset",
	   case_fin_wait_2_half_closed_peer_sending);
  sim_run ("SHUT_WR, then the app's close or exit in FIN_WAIT_2: timed "
	   "from the close",
	   case_fin_wait_2_half_closed_then_close);
  sim_run ("full close to FIN_WAIT_2: timed from entry as before, later "
	   "close does not extend",
	   case_fin_wait_2_full_close);
  sim_run ("SHUT_WR, then close in FIN_WAIT_1: FIN_WAIT_2 timed",
	   case_half_close_then_close_in_fin_wait_1);
  sim_run ("peer RST ends held CLOSE_WAIT and FIN_WAIT_2 connections",
	   case_reset_while_held);

  printf ("SIMULATED: %d/%d cases passed, %d of %d checks failed\n",
	  sim_cases - sim_cases_failed, sim_cases, sim_failures, sim_checks);
  return sim_failures ? 1 : 0;
}
