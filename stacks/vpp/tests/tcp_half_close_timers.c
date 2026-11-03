/*
 * SIMULATED regression tests for VPP native TCP close-wait, fin-wait-1 and
 * fin-wait-2 timers on half-closed connections, and for the drain bound
 * after the app closes with data still queued.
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
 * - A peer ACK in CLOSE_WAIT or FIN_WAIT_1 with our FIN pending:
 *   sim_peer_ack builds a pure ACK segment and passes it to the real
 *   tcp_rcv_ack_closing, that node's ACK step for these states: the real
 *   tcp_rcv_ack, with its duplicate ACK and loss recovery handling
 *   (tcp_cc_handle_event), then the drain bound. The node's use of the
 *   result (drop, or send the FIN) is replayed and its postponed TX FIFO
 *   dequeue is modeled. Loss recovery after a retransmit timeout is
 *   entered as tcp_timer_retransmit_handler does (sim_rto_recovery); the
 *   retransmissions themselves are not modeled.
 * - A peer FIN in FIN_WAIT_1 is also handled inline in that node:
 *   sim_peer_fin_in_fin_wait_1 replays it (tcp_input.c, step 8).
 * - Data transfer is modeled: FIFO fill levels, sequence numbers and the
 *   retransmit timer updates that sending and ACKs make. Received data and
 *   ACKs never touch the wait-close timer in CLOSE_WAIT without a pending
 *   FIN or in FIN_WAIT_2 (tcp_input.c, rcv_process ACK and data steps).
 * - Test doubles record calls instead of acting: tcp_send_fin (changes
 *   only the connection's FIN state, sends nothing), tcp_send_reset,
 *   tcp_program_ack, tcp_program_retransmit, the retransmit and persist
 *   timer handlers, the congestion control algorithm (leaves cwnd and
 *   ssthresh alone), the session notifications (transport closing = the
 *   app's DISCONNECTED, closed, reset, delete request) and the main
 *   thread's session node wakeup for timer dispatch.
 * - Cases that set sim_rxt_model also model the connection-state effects
 *   of tcp_output.c's retransmit and persist timer handlers and of
 *   tcp_send_fin's retransmit timer, replayed in sim_rxt_timeout and
 *   sim_persist_timeout: FIN retransmission with backoff and no abort,
 *   data retransmission with backoff, loss recovery and the abort at
 *   TCP_RTO_BOFF_MAX, and zero-window probes. No packet is built or
 *   sent; the test decides which (re)transmissions the peer gets.
 * - Time is simulated: the real TCP timer wheel, pending timer dispatch and
 *   connection cleanups run through tcp.c's tcp_update_time with a
 *   synthetic clock.
 * Passing here is not evidence from a real VPP backend.
 *
 * Linux reference: no timer closes a connection in CLOSE_WAIT while the
 * application holds it, and a connection in FIN_WAIT_1 or FIN_WAIT_2
 * through shutdown (SHUT_WR) has no such timeout while the application
 * holds it, also not while its FIN is retransmitted: tcp_retries2 ends a
 * peer that never ACKs it, with an error for the application. Here the
 * FIN's backoff reaching TCP_RTO_BOFF_MAX does, at the next wait-close
 * check. After the application's close the usual bounds apply. Data
 * written before close() keeps being delivered while the peer makes
 * progress or the stack still retransmits within its limits; here a
 * drain bound limits only the time without either.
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
  u32 rxt, persist, rxt_programmed, cc_events;
  u32 ack_drops; /* ACKs tcp_rcv_ack_closing asked to drop */
  u32 probes, rxt_aborts; /* sim_rxt_model only */
} sim_n;

/* Set by a case to model tcp_output.c's retransmit and persist handlers;
 * reset after each case. */
static int sim_rxt_model;
static void sim_rxt_timeout (tcp_connection_t *tc);
static void sim_persist_timeout (tcp_connection_t *tc);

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

/* Only the connection-state effect of sending our FIN; no packet. With
 * sim_rxt_model, also its retransmit timer update, as tcp_send_fin. */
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
  if (sim_rxt_model)
    tcp_retransmit_timer_update (&sim_wrk->timer_wheel, tc);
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
  if (sim_rxt_model)
    sim_rxt_timeout (tc);
}

void
tcp_timer_persist_handler (tcp_connection_t *tc)
{
  sim_n.persist++;
  if (sim_rxt_model)
    sim_persist_timeout (tc);
}

void
tcp_timer_retransmit_syn_handler (tcp_connection_t *tc)
{
}

/* The session layer's TX event for retransmissions in loss recovery */
void
tcp_program_retransmit (tcp_connection_t *tc)
{
  sim_n.rxt_programmed++;
  tc->flags |= TCP_CONN_RXT_PENDING;
}

/* Congestion control algorithm: records its events, changes nothing */
static void
sim_cc_rcv_ack (tcp_connection_t *tc, tcp_rate_sample_t *rs)
{
  sim_n.cc_events++;
}

static void
sim_cc_rcv_cong_ack (tcp_connection_t *tc, tcp_cc_ack_t ack,
		     tcp_rate_sample_t *rs)
{
  sim_n.cc_events++;
}

static void
sim_cc_event (tcp_connection_t *tc)
{
  sim_n.cc_events++;
}

static tcp_cc_algorithm_t sim_cc_algo = {
  .name = "sim",
  .rcv_ack = sim_cc_rcv_ack,
  .rcv_cong_ack = sim_cc_rcv_cong_ack,
  .congestion = sim_cc_event,
  .loss = sim_cc_event,
  .recovered = sim_cc_event,
};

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
#define FW1_SECS sim_secs (tcp_cfg.finwait1_time)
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
  tc->snd_wscale = 7;
  tc->snd_wnd = 1 << 20;
  tc->snd_mss = 1460;
  tc->cwnd = 10 * tc->snd_mss;
  tc->ssthresh = ~0;
  tc->srtt = 10 * (THZ / 1000); /* 10 ms */
  tc->rttvar = tc->srtt / 2;
  tc->mrtt_us = 0.01;
  tc->rto = THZ; /* 1 s */
  tc->cc_algo = &sim_cc_algo;
  scoreboard_init (&tc->sack_sb);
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

/* Bytes queued in the TX FIFO, sent or not, and not yet ACKed. */
static u32
sim_queued (tcp_connection_t *tc)
{
  return transport_max_tx_dequeue (&tc->connection);
}

/* The stack sends up to `bytes` of the queued, unsent data, as the
 * session layer still does after the app's close (tcp_output). Returns
 * the number of bytes sent. */
static u32
sim_transmit (tcp_connection_t *tc, u32 bytes)
{
  u32 in_flight = tc->snd_nxt - tc->snd_una;
  u32 unsent = sim_queued (tc) - in_flight;

  CHECK (!(tc->flags & TCP_CONN_FINSNT), "sending data after our FIN");
  bytes = clib_min (bytes, unsent);
  tc->snd_nxt += bytes;
  if (bytes)
    tcp_retransmit_timer_update (&sim_wrk->timer_wheel, tc);
  return bytes;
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

/* The peer's pure ACK of `bytes` more of the data we sent (0: a duplicate
 * ACK), advertising snd_wnd, in CLOSE_WAIT or in FIN_WAIT_1 with our FIN
 * pending. The real tcp_rcv_ack_closing (tcp_input.c) processes it, then
 * a replay of what tcp46_rcv_process_inline does with its result in these
 * states, and the node's postponed dequeue (tcp_handle_postponed_dequeues)
 * modeled on the simulated FIFO. Returns tcp_rcv_ack_closing's result:
 * -1 if the node drops the segment. */
static int
sim_peer_ack (tcp_connection_t *tc, u32 bytes)
{
  svm_fifo_shared_t *shr = sim_session (tc)->tx_fifo->shr;
  tcp_header_t th;
  u32 error = TCP_ERROR_NONE;
  int rv;

  CHECK (tc->state == TCP_STATE_CLOSE_WAIT ||
	   (tc->state == TCP_STATE_FIN_WAIT_1 &&
	    (tc->flags & TCP_CONN_FINPNDG)),
	 "data ACK replay needs CLOSE_WAIT or FIN_WAIT_1 with FIN pending "
	 "(state %s)",
	 sim_state (tc->state));
  CHECK (bytes <= tc->snd_nxt - tc->snd_una, "ACK of unsent data");

  /* The segment, as tcp_input_lookup_buffer leaves it */
  clib_memset (&sim_buf, 0, sizeof (sim_buf));
  clib_memset (&th, 0, sizeof (th));
  vnet_buffer (&sim_buf)->tcp.seq_number = tc->rcv_nxt;
  vnet_buffer (&sim_buf)->tcp.seq_end = tc->rcv_nxt;
  vnet_buffer (&sim_buf)->tcp.ack_number = tc->snd_una + bytes;
  th.flags = TCP_FLAG_ACK;
  th.window = clib_host_to_net_u16 (tc->snd_wnd >> tc->snd_wscale);

  /* tcp46_rcv_process_inline, step 5 */
  rv = tcp_rcv_ack_closing (sim_wrk, tc, &sim_buf, &th, &error);
  if (rv < 0)
    sim_n.ack_drops++;
  else if (rv > 0 && tc->state == TCP_STATE_FIN_WAIT_1)
    tcp_send_fin (tc);
  else if (rv > 0)
    {
      tcp_connection_timers_reset (tc);
      tcp_send_fin (tc);
      tcp_connection_set_state (tc, TCP_STATE_LAST_ACK);
      tcp_timer_set (&sim_wrk->timer_wheel, tc, TCP_TIMER_WAITCLOSE,
		     tcp_cfg.lastack_time);
    }

  /* tcp_handle_postponed_dequeues */
  if (tc->flags & TCP_CONN_DEQ_PENDING)
    {
      tc->flags &= ~TCP_CONN_DEQ_PENDING;
      vec_reset_length (sim_wrk->pending_deq_acked);
      shr->head += tc->burst_acked;
      tc->burst_acked = 0;
      tcp_retransmit_timer_update (&sim_wrk->timer_wheel, tc);
    }
  return rv;
}

/* The state change of tcp_timer_retransmit_handler retransmitting the
 * first unACKed segment, and of tcp_cc_init_rxt_timeout (tcp_output.c).
 * Loss recovery lasts until everything sent so far is ACKed. */
static void
sim_rxt_segment (tcp_connection_t *tc)
{
  tc->snd_congestion = tc->snd_nxt;
  tc->rto = clib_min (tc->rto << 1, TCP_RTO_MAX);
  tcp_retransmit_timer_update (&sim_wrk->timer_wheel, tc);
  tc->rto_boff += 1;
  tc->rtt_ts = 0;
  tc->sack_sb.reorder = TCP_DUPACK_THRESHOLD;
  tc->sack_sb.rescue_rxt = tc->snd_una - 1;
  tcp_recovery_on (tc);
  tcp_program_retransmit (tc);
}

/* The retransmit timer fired for a lost segment with data in flight. */
static void
sim_rto_recovery (tcp_connection_t *tc)
{
  sim_n.rxt++;
  sim_rxt_segment (tc);
}

/* sim_rxt_model: replay of tcp_timer_retransmit_handler (tcp_output.c)
 * for states from ESTABLISHED on, without packets. */
static void
sim_rxt_timeout (tcp_connection_t *tc)
{
  if (tc->state == TCP_STATE_CLOSED)
    return;
  /* Lost FIN, retransmit and return: FIN retransmissions never abort */
  if (tc->flags & TCP_CONN_FINSNT)
    {
      tcp_send_fin (tc);
      tc->rto_boff += 1;
      tc->rto = clib_min (tc->rto << 1, TCP_RTO_MAX);
      return;
    }
  if (tc->snd_una == tc->snd_nxt)
    {
      tc->rto_boff = 0;
      return;
    }
  if (!tcp_in_recovery (tc) && tc->rto_boff > 0)
    {
      tc->rto_boff = 0;
      tcp_update_rto (tc);
    }
  /* Peer is dead or network connectivity is lost */
  if (tc->rto_boff >= TCP_RTO_BOFF_MAX)
    {
      sim_n.rxt_aborts++;
      tcp_send_reset (tc);
      tcp_connection_set_state (tc, TCP_STATE_CLOSED);
      session_transport_closing_notify (&tc->connection);
      session_transport_closed_notify (&tc->connection);
      tcp_connection_timers_reset (tc);
      tcp_program_cleanup (sim_wrk, tc);
      return;
    }
  sim_rxt_segment (tc);
}

/* sim_rxt_model: replay of tcp_timer_persist_handler (tcp_output.c),
 * without packets: the probe is up to one MSS of the unsent data. */
static void
sim_persist_timeout (tcp_connection_t *tc)
{
  u32 available, offset, n;

  if (tc->state == TCP_STATE_CLOSED || tc->snd_wnd > tc->snd_mss ||
      (tc->flags & TCP_CONN_FINSNT))
    return;
  available = transport_max_tx_dequeue (&tc->connection);
  offset = tc->snd_nxt - tc->snd_una;
  if (!available)
    {
      tcp_persist_timer_set (&sim_wrk->timer_wheel, tc);
      return;
    }
  if (available <= offset)
    return;
  tc->rto_boff += 1;
  tc->rto = clib_min (tc->rto << 1, TCP_RTO_MAX);
  n = clib_min (tc->snd_mss, available - offset);
  if (tc->snd_wnd > 0)
    n = clib_min (tc->snd_wnd, n);
  sim_n.probes++;
  tc->snd_nxt += n;
  tcp_retransmit_timer_update (&sim_wrk->timer_wheel, tc);
}

/* Advance in steps of `step` seconds until the connection leaves `state`,
 * a reset is sent or its end is notified, or `until`. *limit: the first
 * time rto_boff was seen at TCP_RTO_BOFF_MAX; *end: the time it ended;
 * 0 for never. */
static void
sim_run_to_end (tcp_connection_t *tc, tcp_state_t state, f64 step, f64 until,
		f64 *limit, f64 *end)
{
  *limit = *end = 0;
  while (sim_now + 1e-9 < until)
    {
      sim_run_until (sim_now + step);
      if (!*limit && tc->rto_boff >= TCP_RTO_BOFF_MAX)
	*limit = sim_now;
      if (tc->state != state || sim_n.closed_ntf || sim_n.resets)
	{
	  *end = sim_now;
	  return;
	}
    }
}

/* A slow reader during loss recovery: every `interval` seconds the peer
 * ACKs `chunk` more bytes of the data in flight, until recovery ends,
 * the connection leaves `state`, or `until` is reached. Returns the
 * number of those ACKs that tcp_rcv_ack_closing asked to drop. */
static u32
sim_partial_acks (tcp_connection_t *tc, tcp_state_t state, u32 chunk,
		  f64 interval, f64 until)
{
  u32 drops = 0;

  while (tcp_in_cong_recovery (tc) && tc->state == state &&
	 sim_now + interval <= until + 1e-9)
    {
      sim_run_until (sim_now + interval);
      if (tc->state != state)
	break;
      if (sim_peer_ack (tc, clib_min (chunk, tc->snd_nxt - tc->snd_una)) < 0)
	drops++;
    }
  return drops;
}

/* A slow reader: every `interval` seconds the stack sends `chunk` bytes
 * of the queued data and the peer ACKs them 10 ms later, until nothing
 * is left to send, the FIN went out, or `until` is reached. Returns the
 * time of the last ACK of new data. */
static f64
sim_slow_reader (tcp_connection_t *tc, u32 chunk, f64 interval, f64 until)
{
  f64 last_progress = sim_now, t;
  u32 sent;

  while (sim_now + interval <= until + 1e-9 &&
	 !(tc->flags & TCP_CONN_FINSNT) && tc->state != TCP_STATE_CLOSED &&
	 (sent = sim_transmit (tc, chunk)))
    {
      t = sim_now;
      sim_run_until (t + 0.01);
      if (tc->state == TCP_STATE_CLOSED)
	break;
      sim_peer_ack (tc, sent);
      last_progress = sim_now;
      sim_run_until (t + interval);
    }
  return last_progress;
}

/* Replay of tcp46_rcv_process_inline, step 8, for the peer's in-order
 * FIN in FIN_WAIT_1 (tcp_input.c). */
static void
sim_peer_fin_in_fin_wait_1 (tcp_connection_t *tc)
{
  CHECK (tc->state == TCP_STATE_FIN_WAIT_1, "peer FIN replay in state %s",
	 sim_state (tc->state));
  tc->rcv_nxt += 1;
  if (tc->flags & TCP_CONN_FINPNDG)
    {
      tc->flags |= TCP_CONN_FINRCVD;
      tcp_timer_update (&sim_wrk->timer_wheel, tc, TCP_TIMER_WAITCLOSE,
			tcp_cfg.closewait_time);
    }
  else
    {
      tcp_connection_set_state (tc, TCP_STATE_CLOSING);
      tcp_program_ack (tc);
      tcp_timer_update (&sim_wrk->timer_wheel, tc, TCP_TIMER_WAITCLOSE,
			tcp_cfg.closing_time);
    }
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
  sim_rxt_model = 0;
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

/* HAProxy's frontend after the client's request and FIN: the app writes
 * the last 512 KiB of the response and closes. The client reads slowly,
 * far longer than the close-wait time, but ACKs new data well within it:
 * everything is delivered before our FIN. */
static void
case_close_wait_closed_drains_with_progress (void)
{
  tcp_connection_t *tc = sim_conn ();
  u32 total = 512 << 10, end;
  f64 t;

  sim_peer_fin (tc);
  end = tc->snd_nxt + total;
  sim_queue (tc, total);
  t = sim_now;
  sim_app_close (tc);
  CHECK (tc->state == TCP_STATE_CLOSE_WAIT && (tc->flags & TCP_CONN_FINPNDG),
	 "app close with queued data: state %s, FIN pending %u",
	 sim_state (tc->state), !!(tc->flags & TCP_CONN_FINPNDG));

  /* 16 KiB every 0.75 close-wait times: 24 close-wait times in all */
  sim_slow_reader (tc, 16 << 10, 0.75 * CW_SECS, t + 30 * CW_SECS);
  CHECK (sim_now > t + 20 * CW_SECS, "drain ended after %.2f s",
	 sim_now - t);
  CHECK (tc->state == TCP_STATE_LAST_ACK && sim_n.fins == 1,
	 "all data ACKed: state %s, %u FINs, expected LAST_ACK after one FIN",
	 sim_state (tc->state), sim_n.fins);
  CHECK (sim_n.closed_ntf == 0,
	 "drain bound expired: transport closed notified %u times",
	 sim_n.closed_ntf);
  CHECK (tc->snd_una == end && tc->snd_nxt == end + 1 && sim_queued (tc) == 0,
	 "FIN after %d of %u bytes ACKed (%u still queued), expected all",
	 (int) (tc->snd_una - (end - total)), total, sim_queued (tc));
  CHECK (sim_n.resets == 0, "%u resets sent", sim_n.resets);
  sim_retire (tc);
}

/* The same, but the client stops reading after a while: it advertises a
 * zero window and only repeats its last ACK, also to each zero-window
 * probe (modeled). Duplicate ACKs neither extend the drain bound nor reset
 * the probes' backoff, but no FIN truncates the response while the probe
 * is retransmitted within the retransmission limit, far longer than the
 * close-wait time. Once the backoff reaches the limit, the drain bound
 * drops the remaining data and sends the FIN, as it did before after the
 * close-wait time without progress. */
static void
case_close_wait_closed_progress_then_stall (void)
{
  tcp_connection_t *tc = sim_conn ();
  f64 t, last, limit = 0, end = 0;

  sim_rxt_model = 1;
  sim_peer_fin (tc);
  sim_queue (tc, 256 << 10);
  t = sim_now;
  sim_app_close (tc);
  last = sim_slow_reader (tc, 16 << 10, 0.5 * CW_SECS, t + 1.6 * CW_SECS);
  CHECK (last > t + CW_SECS, "last progress %.2f s after the close",
	 last - t);

  /* Zero window: the peer only repeats its ACK */
  tc->snd_wnd = 0;
  while (tc->state == TCP_STATE_CLOSE_WAIT && sim_now < last + 300)
    {
      sim_peer_ack (tc, 0);
      sim_run_until (sim_now + 0.25 * CW_SECS);
      if (!limit && tc->rto_boff >= TCP_RTO_BOFF_MAX)
	limit = sim_now;
      if (tc->state != TCP_STATE_CLOSE_WAIT || sim_n.fins ||
	  sim_n.closed_ntf)
	end = sim_now;
      if (end && !limit)
	break;
    }
  CHECK (sim_n.probes > 0 && sim_n.rxt > 0,
	 "%u zero-window probes, %u retransmit timeouts", sim_n.probes,
	 sim_n.rxt);
  CHECK (limit > last + 10 * CW_SECS,
	 "probe backoff at the retransmission limit %.1f s after the last "
	 "progress (0: never), expected far past the close-wait time",
	 limit ? limit - last : 0);
  CHECK (end && end >= limit && end <= limit + 1.25 * CW_SECS,
	 "ended %.1f s after the last progress, %.1f s after the limit, "
	 "expected at the next drain bound check after the limit",
	 end ? end - last : 0, end && limit ? end - limit : 0);
  CHECK (tc->state == TCP_STATE_LAST_ACK && sim_n.fins == 1 &&
	   sim_n.closed_ntf == 1 && sim_n.resets == 0,
	 "at the end: state %s, %u FINs, closed notified %u, %u resets, "
	 "expected LAST_ACK after one FIN",
	 sim_state (tc->state), sim_n.fins, sim_n.closed_ntf, sim_n.resets);
  CHECK (tc->snd_nxt == tc->snd_una + 1,
	 "unsent data not dropped at the drain bound: snd_nxt - snd_una %u",
	 tc->snd_nxt - tc->snd_una);
  sim_retire (tc);
}

/* HAProxy's backend connection after forwarding the client's FIN while
 * request data is still queued: the server reads it for longer than the
 * fin-wait-1 time, then stops reading. While the app holds the session no
 * fin-wait-1 timeout applies; from the app's full close it does. */
static void
case_fin_wait_1_half_closed_slow_peer (void)
{
  tcp_connection_t *tc = sim_conn ();
  f64 t;

  sim_queue (tc, 512 << 10);
  t = sim_now;
  sim_app_shut_wr (tc);
  CHECK (tc->state == TCP_STATE_FIN_WAIT_1 &&
	   (tc->flags & TCP_CONN_FINPNDG) && sim_n.fins == 0,
	 "SHUT_WR with queued data: state %s, FIN pending %u, %u FINs",
	 sim_state (tc->state), !!(tc->flags & TCP_CONN_FINPNDG), sim_n.fins);

  /* 2 KiB per second for 1.5 fin-wait-1 times */
  sim_slow_reader (tc, 2 << 10, 1, t + 1.5 * FW1_SECS);
  sim_expect_held (tc, TCP_STATE_FIN_WAIT_1,
		   "slow peer for 1.5x fin-wait-1 time");
  CHECK (sim_queued (tc) > 0, "queued data drained");

  /* Zero window for another 1.5 fin-wait-1 times */
  tc->snd_wnd = 0;
  sim_run_until (sim_now + 1.5 * FW1_SECS);
  sim_expect_held (tc, TCP_STATE_FIN_WAIT_1,
		   "stalled peer for 1.5x fin-wait-1 time");
  CHECK (sim_n.fins == 0, "FIN sent with data queued");

  /* The app's full close (or its detach or exit), still no progress */
  t = sim_now;
  sim_app_close (tc);
  CHECK (sim_waitclose_armed (tc), "app close in FIN_WAIT_1: not timed");
  sim_run_until (t + FW1_SECS - 0.5);
  sim_expect_held (tc, TCP_STATE_FIN_WAIT_1, "before fin-wait-1 timeout");
  sim_run_until (t + FW1_SECS + 0.5);
  CHECK (tc->state == TCP_STATE_CLOSED && sim_n.resets == 1 &&
	   sim_n.closed_ntf == 1,
	 "fin-wait-1 timeout after the app close: state %s, %u resets, "
	 "closed notified %u",
	 sim_state (tc->state), sim_n.resets, sim_n.closed_ntf);
  sim_run_until (sim_now + 0.5);
  CHECK (sim_n.delete_req == 1, "removals %u", sim_n.delete_req);
  sim_retire (tc);
}

/* The same with the server's FIN arriving while our request data is still
 * queued, then the server not reading for 5 close-wait times: no 2 s
 * FIN-received bound while the app holds the session. After the app's
 * full close, ACKs of new data extend the close-wait drain bound, and
 * once they stop the bound resets the connection. */
static void
case_fin_wait_1_half_closed_peer_fin (void)
{
  tcp_connection_t *tc = sim_conn ();
  f64 t, last;

  sim_queue (tc, 256 << 10);
  sim_app_shut_wr (tc);
  sim_slow_reader (tc, 16 << 10, 0.5, sim_now + 2);
  sim_peer_fin_in_fin_wait_1 (tc);
  CHECK (tc->state == TCP_STATE_FIN_WAIT_1 && (tc->flags & TCP_CONN_FINRCVD),
	 "peer FIN with our FIN pending: state %s, FIN received %u",
	 sim_state (tc->state), !!(tc->flags & TCP_CONN_FINRCVD));

  tc->snd_wnd = 0;
  sim_run_until (sim_now + 5 * CW_SECS);
  sim_expect_held (tc, TCP_STATE_FIN_WAIT_1,
		   "peer FIN, no reading for 5x close-wait time");
  tc->snd_wnd = 1 << 20;
  sim_slow_reader (tc, 16 << 10, 0.75 * CW_SECS, sim_now + 5 * CW_SECS);
  sim_expect_held (tc, TCP_STATE_FIN_WAIT_1,
		   "peer FIN, slow reading for 5x close-wait time");
  CHECK (sim_n.fins == 0 && sim_queued (tc) > 0,
	 "expected data still queued: %u FINs, %u queued", sim_n.fins,
	 sim_queued (tc));

  /* The app's full close: ACKs of new data keep it going */
  t = sim_now;
  sim_app_close (tc);
  CHECK (sim_waitclose_armed (tc), "app close in FIN_WAIT_1: not timed");
  last = sim_slow_reader (tc, 8 << 10, 0.75 * CW_SECS, t + 3 * CW_SECS);
  CHECK (last > t + 2 * CW_SECS, "last progress %.2f s after the close",
	 last - t);
  sim_expect_held (tc, TCP_STATE_FIN_WAIT_1,
		   "progress after the app's close, peer FIN received");

  /* Then no more progress: the close-wait bound from the last ACK */
  sim_run_until (last + CW_SECS - 0.2);
  sim_expect_held (tc, TCP_STATE_FIN_WAIT_1, "before the drain bound");
  sim_run_until (last + CW_SECS + 0.2);
  CHECK (tc->state == TCP_STATE_CLOSED && sim_n.resets == 1 &&
	   sim_n.closed_ntf == 1,
	 "drain bound after the app close: state %s, %u resets, closed "
	 "notified %u",
	 sim_state (tc->state), sim_n.resets, sim_n.closed_ntf);
  sim_retire (tc);
}

/* A full close with 512 KiB queued and a peer that needs twice the
 * fin-wait-1 time to read it: ACKs of new data extend the fin-wait-1
 * bound, so everything is delivered before our FIN. */
static void
case_fin_wait_1_closed_drains_with_progress (void)
{
  tcp_connection_t *tc = sim_conn ();
  u32 total = 512 << 10, end;
  f64 t;

  end = tc->snd_nxt + total;
  sim_queue (tc, total);
  t = sim_now;
  sim_app_close (tc);
  CHECK (tc->state == TCP_STATE_FIN_WAIT_1 && (tc->flags & TCP_CONN_FINPNDG),
	 "app close with queued data: state %s, FIN pending %u",
	 sim_state (tc->state), !!(tc->flags & TCP_CONN_FINPNDG));

  /* 4 KiB per second: 128 s */
  sim_slow_reader (tc, 4 << 10, 1, t + 3 * FW1_SECS);
  CHECK (sim_now > t + 2 * FW1_SECS, "drain ended after %.2f s",
	 sim_now - t);
  CHECK (tc->state == TCP_STATE_FIN_WAIT_1 && sim_n.fins == 1 &&
	   tc->snd_una == end && sim_queued (tc) == 0,
	 "all data ACKed: state %s, %u FINs, %d of %u bytes ACKed, "
	 "expected FIN_WAIT_1 after one FIN",
	 sim_state (tc->state), sim_n.fins,
	 (int) (tc->snd_una - (end - total)), total);
  CHECK (sim_n.resets == 0 && sim_n.closed_ntf == 0,
	 "%u resets, closed notified %u", sim_n.resets, sim_n.closed_ntf);
  sim_peer_acks_fin (tc);
  sim_expect_held (tc, TCP_STATE_FIN_WAIT_2, "FIN ACKed");
  sim_retire (tc);
}

/* A full close with data queued and a peer that reads some, then stops:
 * the fin-wait-1 bound runs from the last ACK of new data, then resets as
 * before. */
static void
case_fin_wait_1_closed_progress_then_stall (void)
{
  tcp_connection_t *tc = sim_conn ();
  f64 t, last;

  sim_queue (tc, 512 << 10);
  t = sim_now;
  sim_app_close (tc);
  last = sim_slow_reader (tc, 4 << 10, 1, t + 1.5 * FW1_SECS);
  CHECK (last > t + FW1_SECS, "last progress %.2f s after the close",
	 last - t);
  tc->snd_wnd = 0;
  sim_run_until (last + FW1_SECS - 0.5);
  sim_expect_held (tc, TCP_STATE_FIN_WAIT_1, "before fin-wait-1 timeout");
  sim_run_until (last + FW1_SECS + 0.5);
  CHECK (tc->state == TCP_STATE_CLOSED && sim_n.resets == 1 &&
	   sim_n.closed_ntf == 1,
	 "fin-wait-1 timeout from the last progress: state %s, %u resets, "
	 "closed notified %u",
	 sim_state (tc->state), sim_n.resets, sim_n.closed_ntf);
  sim_retire (tc);
}

/* HAProxy's frontend after the client's request and FIN: the app writes
 * the last 512 KiB of the response and closes. Half of it goes out at
 * once, a segment is lost and the retransmit timer starts loss recovery.
 * The slow client's ACKs are partial ACKs until everything sent before
 * the timeout is ACKed, for far longer than the close-wait time, and
 * tcp_rcv_ack asks to drop them: they extend the drain bound all the
 * same, and everything is delivered before our FIN. */
static void
case_close_wait_closed_drains_in_rto_recovery (void)
{
  tcp_connection_t *tc = sim_conn ();
  u32 total = 512 << 10, end, drops;
  f64 t;

  sim_peer_fin (tc);
  end = tc->snd_nxt + total;
  sim_queue (tc, total);
  t = sim_now;
  sim_app_close (tc);
  sim_transmit (tc, total / 2);
  sim_run_until (t + 0.2);
  sim_rto_recovery (tc);

  /* 8 KiB every 0.75 close-wait times: 24 close-wait times in recovery,
   * the last ACK ends it */
  drops = sim_partial_acks (tc, TCP_STATE_CLOSE_WAIT, 8 << 10, 0.75 * CW_SECS,
			   t + 40 * CW_SECS);
  CHECK (drops == 31 && !tcp_in_cong_recovery (tc),
	 "%u partial ACKs dropped, still in recovery %u, expected 31, then "
	 "recovered",
	 drops, !!tcp_in_cong_recovery (tc));
  CHECK (sim_now > t + 20 * CW_SECS, "recovery ended after %.2f s",
	 sim_now - t);
  sim_expect_held (tc, TCP_STATE_CLOSE_WAIT,
		   "partial ACKs in loss recovery for 24x close-wait time");
  CHECK (sim_n.fins == 0, "FIN sent while draining");

  /* The rest after recovery */
  sim_slow_reader (tc, 16 << 10, 0.75 * CW_SECS, sim_now + 30 * CW_SECS);
  CHECK (tc->state == TCP_STATE_LAST_ACK && sim_n.fins == 1,
	 "all data ACKed: state %s, %u FINs, expected LAST_ACK after one FIN",
	 sim_state (tc->state), sim_n.fins);
  CHECK (tc->snd_una == end && tc->snd_nxt == end + 1 && sim_queued (tc) == 0,
	 "FIN after %d of %u bytes ACKed (%u still queued), expected all",
	 (int) (tc->snd_una - (end - total)), total, sim_queued (tc));
  CHECK (sim_n.closed_ntf == 0 && sim_n.resets == 0,
	 "closed notified %u, %u resets", sim_n.closed_ntf, sim_n.resets);
  sim_retire (tc);
}

/* A full close with 512 KiB queued: 256 KiB go out, a segment is lost and
 * three duplicate ACKs start fast recovery (tcp_rcv_ack). The slow peer's
 * partial ACKs, which tcp_rcv_ack asks to drop, extend the fin-wait-1
 * bound past twice its time. Once they stop, still in recovery, the bound
 * from the last of them resets the connection as before. */
static void
case_fin_wait_1_closed_fast_recovery (void)
{
  tcp_connection_t *tc = sim_conn ();
  u32 drops, una;
  f64 t, last;
  int i;

  sim_queue (tc, 512 << 10);
  t = sim_now;
  sim_app_close (tc);
  sim_transmit (tc, 256 << 10);
  sim_run_until (t + 0.01);
  una = tc->snd_una;
  for (i = 0; i < 3; i++)
    sim_peer_ack (tc, 0);
  CHECK (tcp_in_fastrecovery (tc) && tc->snd_una == una,
	 "3 duplicate ACKs: fast recovery %u, snd_una advanced by %u",
	 !!tcp_in_fastrecovery (tc), tc->snd_una - una);

  /* 1 KiB per second for twice the fin-wait-1 time, all in recovery */
  drops = sim_partial_acks (tc, TCP_STATE_FIN_WAIT_1, 1 << 10, 1,
			   t + 2 * FW1_SECS);
  last = sim_now;
  CHECK (drops > 100 && tcp_in_fastrecovery (tc),
	 "%u partial ACKs dropped, fast recovery %u", drops,
	 !!tcp_in_fastrecovery (tc));
  CHECK (last > t + 1.9 * FW1_SECS, "last progress %.2f s after the close",
	 last - t);
  sim_expect_held (tc, TCP_STATE_FIN_WAIT_1,
		   "partial ACKs in fast recovery for 2x fin-wait-1 time");
  CHECK (sim_n.fins == 0, "FIN sent with data queued");

  /* No more ACKs */
  sim_run_until (last + FW1_SECS - 0.5);
  sim_expect_held (tc, TCP_STATE_FIN_WAIT_1, "before fin-wait-1 timeout");
  sim_run_until (last + FW1_SECS + 0.5);
  CHECK (tc->state == TCP_STATE_CLOSED && sim_n.resets == 1 &&
	   sim_n.closed_ntf == 1,
	 "fin-wait-1 timeout from the last partial ACK: state %s, %u resets, "
	 "closed notified %u",
	 sim_state (tc->state), sim_n.resets, sim_n.closed_ntf);
  sim_retire (tc);
}

/* Checks for a write-half-closed connection whose FIN, sent at
 * `fin_sent`, is never ACKed: held well past the fin-wait-1 time while
 * the FIN is retransmitted within the limit, then ended at the next
 * wait-close check, without a reset, and the app notified (transport
 * closed on a session the app has not closed is its DISCONNECTED,
 * session_transport_closed_notify). */
static void
sim_expect_fin_unacked_end (tcp_connection_t *tc, f64 fin_sent)
{
  f64 limit, end;

  sim_run_to_end (tc, TCP_STATE_FIN_WAIT_1, 0.1, fin_sent + 10 * FW1_SECS,
		  &limit, &end);
  CHECK (limit && end,
	 "FIN never ACKed: retransmission limit at %.1f s, end at %.1f s "
	 "after our FIN (0: never)",
	 limit ? limit - fin_sent : 0, end ? end - fin_sent : 0);
  CHECK (end >= limit && end <= limit + FW1_SECS + 0.2,
	 "ended %.1f s after the retransmission limit, expected at the next "
	 "fin-wait-1 check",
	 end && limit ? end - limit : 0);
  CHECK (sim_n.fins >= 1 + TCP_RTO_BOFF_MAX,
	 "our FIN sent %u times, expected it and %u retransmissions",
	 sim_n.fins, TCP_RTO_BOFF_MAX);
  CHECK (tc->state == TCP_STATE_CLOSED && sim_n.closed_ntf == 1 &&
	   sim_n.resets == 0,
	 "end: state %s, closed notified %u, %u resets",
	 sim_state (tc->state), sim_n.closed_ntf, sim_n.resets);
  sim_run_until (sim_now + 0.5);
  CHECK (sim_n.delete_req == 1, "removals %u", sim_n.delete_req);
}

/* HAProxy's backend connection after forwarding the client's FIN with
 * nothing queued: our FIN goes out at once, then the server's host is
 * gone and never ACKs it. While the app holds the session, no fixed
 * fin-wait-1 timeout, but no endless wait either: once the FIN's
 * backoff reached the retransmission limit, the connection ends. */
static void
case_fin_wait_1_half_closed_fin_unacked (void)
{
  tcp_connection_t *tc = sim_conn ();
  f64 t;

  sim_rxt_model = 1;
  t = sim_now;
  sim_app_shut_wr (tc);
  CHECK (tc->state == TCP_STATE_FIN_WAIT_1 &&
	   (tc->flags & TCP_CONN_FINSNT) && !(tc->flags & TCP_CONN_FINPNDG) &&
	   sim_n.fins == 1 && tcp_timer_is_active (tc, TCP_TIMER_RETRANSMIT),
	 "SHUT_WR, nothing queued: state %s, FIN sent %u, pending %u, %u "
	 "FINs, retransmit timer %u",
	 sim_state (tc->state), !!(tc->flags & TCP_CONN_FINSNT),
	 !!(tc->flags & TCP_CONN_FINPNDG), sim_n.fins,
	 !!tcp_timer_is_active (tc, TCP_TIMER_RETRANSMIT));
  sim_run_until (t + FW1_SECS + 1);
  sim_expect_held (tc, TCP_STATE_FIN_WAIT_1,
		   "FIN retransmitted past the fin-wait-1 time");
  CHECK (tc->rto_boff < TCP_RTO_BOFF_MAX && sim_n.fins > 1,
	 "FIN backoff %u, %u FINs", tc->rto_boff, sim_n.fins);
  sim_expect_fin_unacked_end (tc, t);
  sim_retire (tc);
}

/* The same after SHUT_WR with request data queued: the server reads it
 * for longer than the fin-wait-1 time, so a wait-close check passes while
 * our FIN is pending. Then its host is gone right after our FIN went
 * out. */
static void
case_fin_wait_1_half_closed_fin_unacked_after_drain (void)
{
  tcp_connection_t *tc = sim_conn ();
  f64 t;

  sim_rxt_model = 1;
  sim_queue (tc, 160 << 10);
  t = sim_now;
  sim_app_shut_wr (tc);
  /* 2 KiB per second: 80 s */
  sim_slow_reader (tc, 2 << 10, 1, t + 3 * FW1_SECS);
  CHECK (tc->state == TCP_STATE_FIN_WAIT_1 &&
	   (tc->flags & TCP_CONN_FINSNT) && sim_queued (tc) == 0 &&
	   sim_now > t + FW1_SECS,
	 "drain: state %s, FIN sent %u, %u queued, %.1f s after SHUT_WR, "
	 "expected the FIN after all data, past the fin-wait-1 time",
	 sim_state (tc->state), !!(tc->flags & TCP_CONN_FINSNT),
	 sim_queued (tc), sim_now - t);
  sim_expect_held (tc, TCP_STATE_FIN_WAIT_1, "drained past fin-wait-1 time");
  /* The slow reader ACKed the data, and so sent the FIN, 0.99 s ago */
  sim_expect_fin_unacked_end (tc, sim_now - 0.99);
  sim_retire (tc);
}

/* HAProxy's backend connection after forwarding the client's FIN with
 * request data queued: a segment and its first five retransmissions are
 * lost, so nothing is ACKed for longer than the fin-wait-1 time while VPP
 * still retransmits within its limit. No timeout; once a retransmission
 * gets through, the rest is delivered, then our FIN. */
static void
case_fin_wait_1_half_closed_rxt_within_limit (void)
{
  tcp_connection_t *tc = sim_conn ();
  u32 total = 256 << 10, end;
  f64 t;

  sim_rxt_model = 1;
  end = tc->snd_nxt + total;
  sim_queue (tc, total);
  t = sim_now;
  sim_app_shut_wr (tc);
  sim_transmit (tc, 64 << 10);

  /* RTO 1 s: retransmissions at 1, 3, 7, 15, 31 and 63 s, all lost */
  sim_run_until (t + FW1_SECS + 3.5);
  sim_expect_held (tc, TCP_STATE_FIN_WAIT_1,
		   "retransmitting past the fin-wait-1 time");
  CHECK (sim_n.rxt == 6 && tc->rto_boff == 6 && tcp_in_recovery (tc) &&
	   sim_n.fins == 0,
	 "%u retransmit timeouts, backoff %u, recovery %u, %u FINs, "
	 "expected 6, 6, in recovery, no FIN",
	 sim_n.rxt, tc->rto_boff, !!tcp_in_recovery (tc), sim_n.fins);

  /* The sixth retransmission gets through: all sent data is ACKed */
  sim_peer_ack (tc, tc->snd_nxt - tc->snd_una);
  CHECK (!tcp_in_cong_recovery (tc) && tc->rto_boff == 0,
	 "after the ACK: recovery %u, backoff %u",
	 !!tcp_in_cong_recovery (tc), tc->rto_boff);
  sim_slow_reader (tc, 16 << 10, 0.5, sim_now + 30);
  CHECK (tc->state == TCP_STATE_FIN_WAIT_1 &&
	   (tc->flags & TCP_CONN_FINSNT) && tc->snd_una == end &&
	   sim_queued (tc) == 0,
	 "all data ACKed: state %s, FIN sent %u, %d of %u bytes ACKed",
	 sim_state (tc->state), !!(tc->flags & TCP_CONN_FINSNT),
	 (int) (tc->snd_una - (end - total)), total);
  sim_peer_acks_fin (tc);
  sim_expect_held (tc, TCP_STATE_FIN_WAIT_2, "FIN ACKed");
  sim_retire (tc);
}

/* HAProxy's frontend after the client's request and FIN: the app writes
 * the last 256 KiB of the response and closes. A segment and its first
 * retransmission are lost: with a 1 s RTO, the second retransmission goes
 * out 3 s after the segment, longer than the close-wait time without an
 * ACK of new data. The drain goes on while VPP retransmits within its
 * limit, and everything is delivered before our FIN. */
static void
case_close_wait_closed_rxt_backoff (void)
{
  tcp_connection_t *tc = sim_conn ();
  u32 total = 256 << 10, end;
  f64 t;

  sim_rxt_model = 1;
  sim_peer_fin (tc);
  end = tc->snd_nxt + total;
  sim_queue (tc, total);
  t = sim_now;
  sim_app_close (tc);
  sim_transmit (tc, 64 << 10);
  CHECK (CW_SECS < 3 - 0.5, "close-wait time %.1f s: no gap to test",
	 CW_SECS);

  /* Retransmit timeouts at 1 s (lost) and 3 s, each dispatched in the
   * next simulated worker loop */
  sim_run_until (t + 3.05);
  CHECK (sim_n.rxt == 2 && tc->rto_boff == 2,
	 "%u retransmit timeouts, backoff %u, expected 2 and 2", sim_n.rxt,
	 tc->rto_boff);
  sim_expect_held (tc, TCP_STATE_CLOSE_WAIT,
		   "no ACK of new data for 1.5x close-wait time, retransmitting");
  CHECK (sim_n.fins == 0, "FIN sent with data queued");

  /* The second retransmission gets through: all sent data is ACKed */
  sim_run_until (t + 3.06);
  sim_peer_ack (tc, tc->snd_nxt - tc->snd_una);
  sim_slow_reader (tc, 16 << 10, 0.5 * CW_SECS, sim_now + 30 * CW_SECS);
  CHECK (tc->state == TCP_STATE_LAST_ACK && (tc->flags & TCP_CONN_FINSNT),
	 "all data ACKed: state %s, FIN sent %u, expected LAST_ACK",
	 sim_state (tc->state), !!(tc->flags & TCP_CONN_FINSNT));
  CHECK (tc->snd_una == end && tc->snd_nxt == end + 1 && sim_queued (tc) == 0,
	 "FIN after %d of %u bytes ACKed (%u still queued), expected all",
	 (int) (tc->snd_una - (end - total)), total, sim_queued (tc));
  CHECK (sim_n.closed_ntf == 0 && sim_n.resets == 0,
	 "closed notified %u, %u resets", sim_n.closed_ntf, sim_n.resets);
  sim_retire (tc);
}

/* The same, but the client's host is gone after the app's close and
 * nothing is ACKed again. The drain goes on while VPP retransmits within
 * its limit; once the backoff reaches it, the drain bound drops the rest
 * and sends our FIN as before, and the app is notified. Then the last-ack
 * timeout removes the connection. */
static void
case_close_wait_closed_dead_peer (void)
{
  tcp_connection_t *tc = sim_conn ();
  f64 t, limit, end;

  sim_rxt_model = 1;
  sim_peer_fin (tc);
  sim_queue (tc, 256 << 10);
  t = sim_now;
  sim_app_close (tc);
  sim_transmit (tc, 64 << 10);

  sim_run_to_end (tc, TCP_STATE_CLOSE_WAIT, 0.1, t + 1000, &limit, &end);
  CHECK (limit && end,
	 "retransmission limit at %.1f s, end at %.1f s after the close "
	 "(0: never)",
	 limit ? limit - t : 0, end ? end - t : 0);
  CHECK (end > t + 50 * CW_SECS, "ended %.1f s after the close", end - t);
  CHECK (end >= limit && end <= limit + CW_SECS + 0.2,
	 "ended %.1f s after the retransmission limit, expected at the next "
	 "drain bound check",
	 end && limit ? end - limit : 0);
  CHECK (sim_n.rxt == TCP_RTO_BOFF_MAX && sim_n.rxt_aborts == 0,
	 "%u retransmit timeouts, %u aborts, expected %u and none", sim_n.rxt,
	 sim_n.rxt_aborts, TCP_RTO_BOFF_MAX);
  CHECK (tc->state == TCP_STATE_LAST_ACK && sim_n.fins == 1 &&
	   sim_n.closed_ntf == 1 && sim_n.resets == 0,
	 "at the end: state %s, %u FINs, closed notified %u, %u resets, "
	 "expected LAST_ACK after one FIN",
	 sim_state (tc->state), sim_n.fins, sim_n.closed_ntf, sim_n.resets);
  CHECK (tc->snd_nxt == tc->snd_una + 1,
	 "unsent data not dropped: snd_nxt - snd_una %u",
	 tc->snd_nxt - tc->snd_una);
  sim_run_until (end + LA_SECS + 0.5);
  CHECK (tc->state == TCP_STATE_CLOSED && sim_n.delete_req == 1,
	 "last-ack timeout: state %s, removals %u", sim_state (tc->state),
	 sim_n.delete_req);
  sim_retire (tc);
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
  /* Pacer updates in loss recovery read the worker's loop time */
  session_main.wrk[0].vm = &sim_vm;

  printf ("SIMULATED VPP TCP half-close timer tests: real tcp.c and "
	  "tcp_input.c, simulated clock, peer and data transfer (no VPP "
	  "process, packets or network)\n");
  printf ("timers: close-wait %.0f s, fin-wait-1 %.0f s, fin-wait-2 %.0f s, "
	  "last-ack %.0f s\n",
	  CW_SECS, FW1_SECS, FW2_SECS, LA_SECS);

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
  sim_run ("peer FIN, app closes with data queued, slow reader ACKing new "
	   "data: all delivered past the close-wait time, then FIN",
	   case_close_wait_closed_drains_with_progress);
  sim_run ("peer FIN, app closes with data queued, reader stalls with a "
	   "zero window (modeled probes): no FIN while probing within the "
	   "retransmission limit, duplicate ACKs do not extend, then drain "
	   "bound",
	   case_close_wait_closed_progress_then_stall);
  sim_run ("SHUT_WR with data queued, slow then stalled peer: no "
	   "fin-wait-1 reset while held, timed from the app's close",
	   case_fin_wait_1_half_closed_slow_peer);
  sim_run ("SHUT_WR with data queued, peer FIN: no FIN-received bound "
	   "while held; after the app's close extended by progress, then reset",
	   case_fin_wait_1_half_closed_peer_fin);
  sim_run ("close with data queued, slow reader: fin-wait-1 bound extended "
	   "by ACKs of new data, all delivered, then FIN",
	   case_fin_wait_1_closed_drains_with_progress);
  sim_run ("close with data queued, reader stalls: fin-wait-1 reset from the "
	   "last ACK of new data",
	   case_fin_wait_1_closed_progress_then_stall);
  sim_run ("peer FIN, app closes with data queued, retransmit timeout: "
	   "partial ACKs in loss recovery extend the drain bound, all "
	   "delivered, then FIN",
	   case_close_wait_closed_drains_in_rto_recovery);
  sim_run ("close with data queued, duplicate ACKs: partial ACKs in fast "
	   "recovery extend the fin-wait-1 bound, then reset from the last",
	   case_fin_wait_1_closed_fast_recovery);
  sim_run ("SHUT_WR, nothing queued, FIN never ACKed (modeled "
	   "retransmissions): held past fin-wait-1 time, ended at the FIN's "
	   "retransmission limit, app notified",
	   case_fin_wait_1_half_closed_fin_unacked);
  sim_run ("SHUT_WR with data queued, drain past fin-wait-1 time, then FIN "
	   "never ACKed (modeled retransmissions): ended at the FIN's "
	   "retransmission limit, app notified",
	   case_fin_wait_1_half_closed_fin_unacked_after_drain);
  sim_run ("SHUT_WR with data queued, retransmissions lost past fin-wait-1 "
	   "time within the limit (modeled): no timeout, all delivered, "
	   "then FIN",
	   case_fin_wait_1_half_closed_rxt_within_limit);
  sim_run ("peer FIN, app closes with data queued, segment and first "
	   "retransmission lost (modeled): drain kept past close-wait time, "
	   "all delivered, then FIN",
	   case_close_wait_closed_rxt_backoff);
  sim_run ("peer FIN, app closes with data queued, peer dead (modeled "
	   "retransmissions): drain bound at the retransmission limit, app "
	   "notified, last-ack timeout",
	   case_close_wait_closed_dead_peer);

  printf ("SIMULATED: %d/%d cases passed, %d of %d checks failed\n",
	  sim_cases - sim_cases_failed, sim_cases, sim_failures, sim_checks);
  return sim_failures ? 1 : 0;
}
