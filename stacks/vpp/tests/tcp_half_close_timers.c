/*
 * SIMULATED regression tests for VPP native TCP close-wait, fin-wait-1 and
 * fin-wait-2 timers on half-closed connections, and for the drain bound
 * after the app closes with data still queued.
 *
 * The real tcp.c, tcp_input.c and tcp_output.c are compiled into this file
 * and linked with the built package's libvnet and the VPP libraries it
 * needs. Their graph node, node function and init registrations are
 * compiled out, so nothing here registers with vlib and no vlib main loop
 * runs. There is no VPP process, interface or network, and no buffer pool
 * but a few test buffers:
 * - Close and half-close reach TCP as an app's close or shutdown does: by
 *   the session layer's real transport_close / transport_half_close
 *   (libvnet), dispatched to this file's tcp.c through the transport table.
 *   An app detach, crash or exit closes its sessions the same way
 *   (session_detach_app, segment_manager_del_sessions -> session_close ->
 *   transport_close). Cases that need the session layer's route to TCP
 *   close through a replay of session_close (sim_session_close) and the
 *   real session_transport_close (libvnet), which passes the close to TCP
 *   or not by the session's state; the session notification doubles set
 *   that state as the session layer does.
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
 * - A peer segment in FIN_WAIT_1 that ACKs everything but our FIN, data
 *   or a window update: sim_peer_segment_below_fin passes it to the real
 *   tcp_rcv_ack_closing, whose tcp_rcv_ack updates the send window and
 *   with it rto_boff (tcp_update_snd_wnd); the node's data step is
 *   replayed.
 * - Data transfer is modeled: FIFO fill levels, sequence numbers and the
 *   retransmit timer updates that sending and ACKs make. Received data and
 *   ACKs never touch the wait-close timer in CLOSE_WAIT without a pending
 *   FIN or in FIN_WAIT_2 (tcp_input.c, rcv_process ACK and data steps).
 * - Test doubles record calls instead of acting: tcp_send_fin (changes
 *   only the connection's FIN state, sends nothing) except in cases that
 *   set sim_rxt_model, tcp_send_reset, tcp_program_ack,
 *   tcp_program_retransmit, the retransmit and persist timer handlers,
 *   the congestion control algorithm (leaves cwnd and ssthresh alone),
 *   the session notifications (transport closing = the app's
 *   DISCONNECTED, closed, reset, each also setting the session's state;
 *   delete request) and the main thread's session node wakeup for timer
 *   dispatch.
 * - Cases that set sim_rxt_model send and retransmit our FIN with the
 *   real tcp_output.c: its tcp_send_fin, also its buffer allocation
 *   failure branch, and the FIN branch of its tcp_timer_retransmit_handler
 *   (backoff, no abort, tcp_fin_rxt_limit_init). Each FIN is built in a
 *   test buffer (sim_buffer_alloc, which a case can make fail) and counted
 *   and dropped where it would be queued for output (sim_output). They
 *   also model the connection-state effects of that handler for data and
 *   of tcp_output.c's persist timer handler, replayed in sim_rxt_timeout
 *   and sim_persist_timeout: data retransmission with backoff, loss
 *   recovery and the abort at TCP_RTO_BOFF_MAX, and zero-window probes.
 *   No data packet is built or sent; the test decides which
 *   (re)transmissions the peer gets.
 * - Time is simulated: the real TCP timer wheel, pending timer dispatch and
 *   connection cleanups run through tcp.c's tcp_update_time with a
 *   synthetic clock.
 * Passing here is not evidence from a real VPP backend.
 *
 * Linux reference: no timer closes a connection in CLOSE_WAIT while the
 * application holds it, and a connection in FIN_WAIT_1 or FIN_WAIT_2
 * through shutdown (SHUT_WR) has no such timeout while the application
 * holds it, also not while its FIN is retransmitted: tcp_retries2 ends a
 * peer that never ACKs it, with an error for the application, also while
 * the peer keeps sending. Here our FIN reaching VPP's retransmission limit
 * does, at the next wait-close check, also as an error: a reset the
 * application is notified of. Once the peer's FIN arrived, Linux reads
 * return the received data, then EOF, and the error is only a socket
 * error: here the connection is then still reset, but the application is
 * notified only of the end of the peer's stream, and the connection is
 * kept, without transport cleanup, until the application closes it or
 * detaches. The limit is its backoff reaching TCP_RTO_BOFF_MAX, or, while
 * the peer's segments keep resetting that backoff, the time it takes to
 * reach it undisturbed. After the application's close the usual bounds
 * apply. Data written before close()
 * keeps being delivered while the peer makes progress or the stack still
 * retransmits within its limits; here a drain bound limits only the time
 * without either. Past the limits the connection is reset, as Linux
 * resets an orphaned socket past its retries, never ended with a FIN
 * after truncated data.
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

/* tcp_output.c, with the functions the test doubles below replace renamed,
 * so the doubles keep the names tcp.c and tcp_input.c call. Its buffers
 * come from sim_buffer_alloc, and its segments go to sim_output instead of
 * the session layer's output queue. */
static u32 sim_buffer_alloc (vlib_main_t *vm, u32 *buffers, u32 n_buffers);
static void sim_output (clib_thread_index_t thread_index, u32 bi,
			u32 next_node);
#define tcp_send_fin                     sim_real_send_fin
#define tcp_send_reset                   sim_real_send_reset
#define tcp_program_ack                  sim_real_program_ack
#define tcp_program_retransmit           sim_real_program_retransmit
#define tcp_timer_retransmit_handler     sim_real_retransmit_handler
#define tcp_timer_persist_handler        sim_real_persist_handler
#define tcp_timer_retransmit_syn_handler sim_real_retransmit_syn_handler
#define vlib_buffer_alloc                sim_buffer_alloc
#define session_add_pending_tx_buffer    sim_output
void tcp_send_fin (tcp_connection_t *tc);
void tcp_send_reset (tcp_connection_t *tc);
void tcp_program_ack (tcp_connection_t *tc);
void tcp_program_retransmit (tcp_connection_t *tc);
void tcp_timer_retransmit_handler (tcp_connection_t *tc);
void tcp_timer_persist_handler (tcp_connection_t *tc);
void tcp_timer_retransmit_syn_handler (tcp_connection_t *tc);
#include <vnet/tcp/tcp_output.c>
#undef tcp_send_fin
#undef tcp_send_reset
#undef tcp_program_ack
#undef tcp_program_retransmit
#undef tcp_timer_retransmit_handler
#undef tcp_timer_persist_handler
#undef tcp_timer_retransmit_syn_handler
#undef vlib_buffer_alloc
#undef session_add_pending_tx_buffer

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
  u32 reset_ntf_late; /* reset notified after transport closed */
  u32 rxt, persist, rxt_programmed, cc_events;
  u32 ack_drops; /* ACKs tcp_rcv_ack_closing asked to drop */
  u32 probes, rxt_aborts; /* sim_rxt_model only */
  u32 no_buffers; /* failed buffer allocations */
} sim_n;

/* Set by a case to send and retransmit our FIN with tcp_output.c and model
 * its retransmit and persist handlers otherwise; reset after each case. */
static int sim_rxt_model;
/* Set by a case while tcp_output.c can allocate no buffer; reset after
 * each case. */
static int sim_no_buffers;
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

static const char *
sim_session_state (u32 state)
{
  static const char *names[] = {
#define _(sym, str) str,
    foreach_session_state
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
 * take precedence over libvnet's for this file's tcp.c and tcp_input.c;
 * this file's tcp_output.c has its own under the sim_real_ names.
 */

/* With sim_rxt_model, the real tcp_send_fin: it builds our FIN, counted
 * by sim_output, and updates the retransmit timer. Otherwise only the
 * connection-state effect of sending our FIN; no packet. */
void
tcp_send_fin (tcp_connection_t *tc)
{
  if (sim_rxt_model)
    {
      sim_real_send_fin (tc);
      return;
    }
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

/* With sim_rxt_model, the real handler retransmits our FIN, and
 * sim_rxt_timeout replays it for data. */
void
tcp_timer_retransmit_handler (tcp_connection_t *tc)
{
  sim_n.rxt++;
  if (!sim_rxt_model)
    return;
  if (tc->flags & TCP_CONN_FINSNT)
    sim_real_retransmit_handler (tc);
  else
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

/* The session notifications below also set the session's state as the
 * session layer's do (session.c), so that a close through the session
 * layer (sim_session_close) takes its route to TCP. */

/* The app's DISCONNECTED event */
void
session_transport_closing_notify (transport_connection_t *tc)
{
  session_t *s = session_get (tc->s_index, tc->thread_index);

  sim_n.closing_ntf++;
  if (s->session_state < SESSION_STATE_TRANSPORT_CLOSING)
    session_set_state (s, SESSION_STATE_TRANSPORT_CLOSING);
}

void
session_transport_closed_notify (transport_connection_t *tc)
{
  session_t *s = session_get (tc->s_index, tc->thread_index);

  sim_n.closed_ntf++;
  if (s->session_state <= SESSION_STATE_CLOSING)
    session_set_state (s, SESSION_STATE_TRANSPORT_CLOSED);
  else if (s->session_state == SESSION_STATE_APP_CLOSED)
    session_set_state (s, SESSION_STATE_CLOSED);
}

/* The app's RESET, unless transport closed was notified first: on a
 * session the app has not closed, that is already its DISCONNECTED, and
 * the session layer then drops the reset. */
void
session_transport_reset_notify (transport_connection_t *tc)
{
  session_t *s = session_get (tc->s_index, tc->thread_index);

  sim_n.reset_ntf++;
  if (sim_n.closed_ntf)
    sim_n.reset_ntf_late++;
  if (s->session_state < SESSION_STATE_TRANSPORT_CLOSING)
    session_set_state (s, SESSION_STATE_TRANSPORT_CLOSING);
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
 * tcp_output.c's buffers: a few, each free again once sim_output has
 * seen its segment.
 */

#define SIM_N_BUFFERS   4
#define SIM_BUFFER_DATA 2048

static vlib_buffer_main_t sim_bm;
static u32 sim_free_buffers[SIM_N_BUFFERS], sim_n_free_buffers;

static void
sim_buffers_init (void)
{
  uword stride = sizeof (vlib_buffer_t) + SIM_BUFFER_DATA;
  vlib_buffer_pool_t *bp;
  u8 *mem;
  u32 i;

  /* Room for one more: vlib_buffer_validate's bound */
  mem = clib_mem_alloc_aligned ((SIM_N_BUFFERS + 1) * stride,
				CLIB_CACHE_LINE_BYTES);
  clib_memset (mem, 0, (SIM_N_BUFFERS + 1) * stride);
  sim_bm.buffer_mem_start = pointer_to_uword (mem);
  vec_validate (sim_bm.buffer_pools, 0);
  bp = &sim_bm.buffer_pools[0];
  bp->start = pointer_to_uword (mem);
  bp->size = (SIM_N_BUFFERS + 1) * stride;
  bp->data_size = SIM_BUFFER_DATA;
  for (i = 0; i < SIM_N_BUFFERS; i++)
    sim_free_buffers[sim_n_free_buffers++] =
      (i * stride) >> CLIB_LOG2_CACHE_LINE_BYTES;
  sim_vm.buffer_main = &sim_bm;
}

/* tcp_output.c's vlib_buffer_alloc: none while sim_no_buffers is set */
static u32
sim_buffer_alloc (vlib_main_t *vm, u32 *buffers, u32 n_buffers)
{
  vlib_buffer_t *b;
  u32 n;

  if (sim_no_buffers)
    {
      sim_n.no_buffers++;
      return 0;
    }
  for (n = 0; n < n_buffers && sim_n_free_buffers; n++)
    {
      buffers[n] = sim_free_buffers[--sim_n_free_buffers];
      b = vlib_buffer_ptr_from_index (sim_bm.buffer_mem_start, buffers[n], 0);
      clib_memset (b, 0, sizeof (*b));
      b->ref_count = 1;
    }
  return n;
}

/* Where tcp_output.c queues a segment for output: only our FIN is
 * expected, at the sequence number tcp_send_fin advances past it next.
 * Counted, then dropped. */
static void
sim_output (clib_thread_index_t thread_index, u32 bi, u32 next_node)
{
  vlib_buffer_t *b = vlib_get_buffer (&sim_vm, bi);
  tcp_header_t *th = vlib_buffer_get_current (b);
  tcp_connection_t *tc;

  tc = tcp_connection_get (vnet_buffer (b)->tcp.connection_index,
			   thread_index);
  CHECK (tc && th->flags == (TCP_FLAG_FIN | TCP_FLAG_ACK) &&
	   clib_net_to_host_u32 (th->seq_number) == tc->snd_nxt,
	 "output: flags 0x%x, sequence number %u, expected our FIN at %u",
	 th->flags, clib_net_to_host_u32 (th->seq_number),
	 tc ? tc->snd_nxt : 0);
  sim_n.fins++;
  b->ref_count = 0;
  sim_free_buffers[sim_n_free_buffers++] = bi;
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

/* The app's close as the session layer gets it, from the app's
 * disconnect or its reply to a DISCONNECTED: a replay of session_close
 * (session.c), whose CLOSE event the session node passes to the real
 * session_transport_close (libvnet). That decides, by the session's
 * state, whether the close reaches TCP (transport_close). */
static void
sim_session_close (tcp_connection_t *tc)
{
  session_t *s = sim_session (tc);

  if (s->flags & SESSION_F_APP_CLOSED)
    return;
  s->flags |= SESSION_F_APP_CLOSED;
  if (s->session_state >= SESSION_STATE_CLOSING)
    {
      if (s->session_state == SESSION_STATE_TRANSPORT_CLOSED ||
	  s->session_state == SESSION_STATE_TRANSPORT_DELETED)
	session_transport_close (s);
      return;
    }
  session_set_state (s, SESSION_STATE_CLOSING);
  session_transport_close (s);
}

/* An app detach or exit closes each of its sessions so, then drops their
 * notifications (segment_manager_del_sessions). */
static void
sim_app_detach (tcp_connection_t *tc)
{
  sim_session_close (tc);
  sim_session (tc)->app_wrk_index = ~0; /* APP_INVALID_INDEX */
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
 * covers our FIN and no FIN was received (tcp_input.c). The node gets
 * there only without a pending FIN; with one, it sends the FIN again. */
static void
sim_peer_acks_fin (tcp_connection_t *tc)
{
  CHECK (tc->state == TCP_STATE_FIN_WAIT_1 &&
	   (tc->flags & TCP_CONN_FINSNT) && !(tc->flags & TCP_CONN_FINPNDG),
	 "replayed FIN ACK needs FIN_WAIT_1 with our FIN sent, not pending "
	 "(state %s, FIN sent %u, pending %u)",
	 sim_state (tc->state), !!(tc->flags & TCP_CONN_FINSNT),
	 !!(tc->flags & TCP_CONN_FINPNDG));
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
 * for states from ESTABLISHED on, without packets, before our FIN is
 * sent. */
static void
sim_rxt_timeout (tcp_connection_t *tc)
{
  if (tc->state == TCP_STATE_CLOSED)
    return;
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

/* The peer's in-order segment in FIN_WAIT_1 with our FIN sent: `bytes` of
 * data (0: a pure ACK, a window update), ACKing everything before our FIN
 * but not the FIN, advertising `wnd`. The real tcp_rcv_ack_closing
 * (tcp_input.c, tcp46_rcv_process_inline step 5), whose tcp_rcv_ack
 * updates the send window and, outside loss recovery, resets rto_boff
 * (tcp_update_snd_wnd); then a replay of the node's data step 7: the data
 * is in order and the app reads it. */
static void
sim_peer_segment_below_fin (tcp_connection_t *tc, u32 bytes, u32 wnd)
{
  tcp_header_t th;
  u32 error = TCP_ERROR_NONE;
  int rv;

  CHECK (tc->state == TCP_STATE_FIN_WAIT_1 && (tc->flags & TCP_CONN_FINSNT) &&
	   tc->snd_nxt == tc->snd_una + 1,
	 "segment replay needs FIN_WAIT_1 with only our FIN unACKed (state %s, "
	 "FIN sent %u, %u in flight)",
	 sim_state (tc->state), !!(tc->flags & TCP_CONN_FINSNT),
	 tc->snd_nxt - tc->snd_una);

  /* The segment, as tcp_input_lookup_buffer leaves it */
  clib_memset (&sim_buf, 0, sizeof (sim_buf));
  clib_memset (&th, 0, sizeof (th));
  vnet_buffer (&sim_buf)->tcp.seq_number = tc->rcv_nxt;
  vnet_buffer (&sim_buf)->tcp.seq_end = tc->rcv_nxt + bytes;
  vnet_buffer (&sim_buf)->tcp.ack_number = tc->snd_una;
  vnet_buffer (&sim_buf)->tcp.data_len = bytes;
  th.flags = TCP_FLAG_ACK | (bytes ? TCP_FLAG_PSH : 0);
  th.window = clib_host_to_net_u16 (wnd >> tc->snd_wscale);

  rv = tcp_rcv_ack_closing (sim_wrk, tc, &sim_buf, &th, &error);
  CHECK (rv == 0 && tc->state == TCP_STATE_FIN_WAIT_1 &&
	   tc->snd_nxt == tc->snd_una + 1,
	 "segment below our FIN: result %d, state %s, %u in flight", rv,
	 sim_state (tc->state), tc->snd_nxt - tc->snd_una);

  /* Step 7: tcp_segment_rcv */
  tc->rcv_nxt += bytes;
  if (bytes)
    tcp_program_ack (tc);
}

/* Time from sending our FIN with retransmission timeout `rto` to its
 * TCP_RTO_BOFF_MAX-th retransmission when nothing resets the backoff:
 * tcp_timer_retransmit_handler re-arms the timer with the current RTO for
 * each retransmission, then doubles the RTO up to TCP_RTO_MAX.
 * case_fin_wait_1_half_closed_fin_unacked observes it. */
static f64
sim_fin_rxt_limit_secs (u32 rto)
{
  f64 t = rto * TCP_TICK;
  u32 i;

  for (i = 1; i < TCP_RTO_BOFF_MAX; i++)
    {
      t += rto * TCP_TICK;
      rto = clib_min (rto << 1, TCP_RTO_MAX);
    }
  return t;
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
  sim_no_buffers = 0;
  sim_cases++;
  sim_cases_failed += sim_case_failed;
  printf ("%s %s\n", sim_case_failed ? "FAIL" : "PASS", name);
}

/*
 * Cases
 */

/* HAProxy's frontend after the client's request and FIN: the response is
 * still being sent long after the FIN. Then the app closes with data
 * queued, and the drain bound runs from that close. Nothing sends,
 * retransmits or probes that data (modeled), so it cannot be delivered:
 * the bound resets the connection rather than send a FIN after the
 * truncated response. */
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
  CHECK (tc->state == TCP_STATE_CLOSED && sim_n.resets == 1 &&
	   sim_n.fins == 0,
	 "drain bound after the app close, nothing retransmitted: state %s, "
	 "%u resets, %u FINs, expected a reset and no FIN",
	 sim_state (tc->state), sim_n.resets, sim_n.fins);
  CHECK (sim_n.closed_ntf == 1, "drain bound: transport closed notified %u",
	 sim_n.closed_ntf);
  sim_run_until (sim_now + 0.5);
  CHECK (sim_n.delete_req == 1, "removals %u", sim_n.delete_req);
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
 * close-wait time. Once the backoff reaches the limit, the rest cannot be
 * delivered: the drain bound resets the connection rather than send a FIN
 * after the truncated response, which the client would take for all of
 * it. */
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
  CHECK (tc->state == TCP_STATE_CLOSED && sim_n.resets == 1 &&
	   sim_n.fins == 0 && sim_n.closed_ntf == 1 && sim_n.rxt_aborts == 0,
	 "at the end: state %s, %u resets, %u FINs, closed notified %u, %u "
	 "retransmit aborts, expected the drain bound's reset and no FIN",
	 sim_state (tc->state), sim_n.resets, sim_n.fins, sim_n.closed_ntf,
	 sim_n.rxt_aborts);
  sim_run_until (sim_now + 0.5);
  CHECK (sim_n.delete_req == 1, "removals %u", sim_n.delete_req);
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

/* A write-half-closed connection whose FIN reached the retransmission
 * limit without an ACK ended as an error: a reset sent and the app
 * notified of it (ECONNRESET in VCL) before transport closed, which alone
 * would be its DISCONNECTED, read as the end of the peer's stream; then
 * removed. */
static void
sim_expect_fin_limit_reset (tcp_connection_t *tc)
{
  CHECK (tc->state == TCP_STATE_CLOSED && sim_n.resets == 1 &&
	   sim_n.reset_ntf == 1 && sim_n.reset_ntf_late == 0 &&
	   sim_n.closed_ntf == 1 && sim_n.closing_ntf == 0,
	 "end: state %s, %u resets, reset notified %u (%u after transport "
	 "closed), closed notified %u, DISCONNECTED %u, expected a reset, "
	 "notified before transport closed",
	 sim_state (tc->state), sim_n.resets, sim_n.reset_ntf,
	 sim_n.reset_ntf_late, sim_n.closed_ntf, sim_n.closing_ntf);
  sim_run_until (sim_now + 0.5);
  CHECK (sim_n.delete_req == 1, "removals %u", sim_n.delete_req);
}

static u32
sim_timers_active (tcp_connection_t *tc)
{
  u32 i, n = 0;

  for (i = 0; i < TCP_N_TIMERS; i++)
    n += tcp_timer_is_active (tc, i);
  return n;
}

/* The same once the peer's FIN arrived: a reset sent, but the app
 * notified only of the end of the peer's stream, its DISCONNECTED (the
 * session's transport closing), never of the reset or of a closed
 * transport. Then, however long the app holds the session, no transport
 * cleanup or removal, which would end the session's transport and with it
 * VCL's reads of the `unread` bytes still in the RX FIFO. */
static void
sim_expect_fin_limit_eof (tcp_connection_t *tc, u32 unread)
{
  session_t *s = sim_session (tc);
  f64 t = sim_now;

  CHECK (tc->state == TCP_STATE_CLOSED && sim_n.resets == 1 &&
	   sim_n.reset_ntf == 0 && sim_n.closing_ntf == 1 &&
	   sim_n.closed_ntf == 0 &&
	   s->session_state == SESSION_STATE_TRANSPORT_CLOSING,
	 "end: state %s, %u resets, reset notified %u, DISCONNECTED %u, "
	 "closed notified %u, session %s, expected a reset, only the "
	 "DISCONNECTED notified, the session's transport closing",
	 sim_state (tc->state), sim_n.resets, sim_n.reset_ntf,
	 sim_n.closing_ntf, sim_n.closed_ntf,
	 sim_session_state (s->session_state));
  sim_run_until (t + 2 * FW1_SECS);
  CHECK (sim_n.delete_req == 0 && !clib_fifo_elts (sim_wrk->pending_cleanups),
	 "held by the app for %.0f s: %u removals, %u cleanups programmed, "
	 "expected none before the app's close",
	 sim_now - t, sim_n.delete_req,
	 (u32) clib_fifo_elts (sim_wrk->pending_cleanups));
  CHECK (tc->state == TCP_STATE_CLOSED && sim_n.resets == 1 &&
	   sim_n.closing_ntf == 1 && sim_n.closed_ntf == 0 &&
	   s->session_state == SESSION_STATE_TRANSPORT_CLOSING &&
	   !sim_timers_active (tc) && !(tc->flags & TCP_CONN_ZERO_RWND_SENT),
	 "held by the app: state %s, %u resets, DISCONNECTED %u, closed "
	 "notified %u, session %s, %u timers, zero window sent %u, expected "
	 "nothing more",
	 sim_state (tc->state), sim_n.resets, sim_n.closing_ntf,
	 sim_n.closed_ntf, sim_session_state (s->session_state),
	 sim_timers_active (tc), !!(tc->flags & TCP_CONN_ZERO_RWND_SENT));
  CHECK (svm_fifo_max_dequeue (s->rx_fifo) == unread,
	 "%u of %u response bytes left in the RX FIFO",
	 svm_fifo_max_dequeue (s->rx_fifo), unread);
}

/* The app's close of a session kept so, or its detach or exit without a
 * close, through the session layer (sim_session_close): it reaches TCP,
 * which notifies transport closed and programs the connection's cleanup,
 * once, also if the transport is closed again before the removal (as
 * session_detach_app does for a session in any state short of transport
 * deleted); then removed. */
static void
sim_expect_removed_once (tcp_connection_t *tc, int detach)
{
  session_t *s = sim_session (tc);
  const char *what = detach ? "detach" : "close";

  if (detach)
    sim_app_detach (tc);
  else
    sim_session_close (tc);
  CHECK (sim_n.closed_ntf == 1 && s->session_state == SESSION_STATE_CLOSED &&
	   clib_fifo_elts (sim_wrk->pending_cleanups) == 1 &&
	   sim_n.delete_req == 0 && sim_n.resets == 1,
	 "app's %s: closed notified %u, session %s, %u cleanups programmed, "
	 "%u removals, %u resets, expected transport closed and one cleanup "
	 "programmed",
	 what, sim_n.closed_ntf, sim_session_state (s->session_state),
	 (u32) clib_fifo_elts (sim_wrk->pending_cleanups), sim_n.delete_req,
	 sim_n.resets);
  sim_app_close (tc);
  CHECK (sim_n.closed_ntf == 1 &&
	   clib_fifo_elts (sim_wrk->pending_cleanups) == 1 &&
	   sim_n.resets == 1,
	 "transport closed again after the app's %s: closed notified %u, %u "
	 "cleanups programmed, %u resets, expected nothing more",
	 what, sim_n.closed_ntf,
	 (u32) clib_fifo_elts (sim_wrk->pending_cleanups), sim_n.resets);
  sim_run_until (sim_now + 0.5);
  CHECK (sim_n.delete_req == 1 && !clib_fifo_elts (sim_wrk->pending_cleanups),
	 "after the app's %s: %u removals, %u cleanups programmed, expected "
	 "one removal",
	 what, sim_n.delete_req,
	 (u32) clib_fifo_elts (sim_wrk->pending_cleanups));
}

/* Checks for a write-half-closed connection whose FIN, sent at
 * `fin_sent`, is never ACKed: held well past the fin-wait-1 time while
 * the FIN is retransmitted within the limit, then reset at the next
 * wait-close check, and the app notified of the reset. Returns when the
 * FIN's backoff reached the limit. */
static f64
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
  sim_expect_fin_limit_reset (tc);
  return limit;
}

/* Checks for a write-half-closed connection whose FIN, sent at `fin_sent`
 * with retransmission timeout `rto`, is never ACKed while the peer keeps
 * sending: every `interval` seconds a segment of `bytes` bytes (0: a
 * window update) that ACKs everything before our FIN, advertising 64 KiB,
 * or with `vary_wnd` two times 64 KiB, then two times 1 MiB, and so on.
 * Those segments keep resetting the FIN's backoff short of the limit.
 * Still, the connection is reset at the next wait-close check after the
 * time the FIN takes to reach the limit undisturbed, and the app is
 * notified of the reset, not of the end of the peer's stream. */
static void
sim_expect_fin_unacked_end_peer_sends (tcp_connection_t *tc, f64 fin_sent,
				       u32 rto, f64 interval, u32 bytes,
				       int vary_wnd)
{
  f64 bound = fin_sent + sim_fin_rxt_limit_secs (rto), next, end = 0;
  u32 max_boff = 0, n = 0;

  next = sim_now + interval;
  while (sim_now + 1e-9 < fin_sent + 10 * FW1_SECS)
    {
      sim_run_until (sim_now + 0.1);
      max_boff = clib_max (max_boff, tc->rto_boff);
      if (tc->state != TCP_STATE_FIN_WAIT_1 || sim_n.closed_ntf ||
	  sim_n.resets)
	{
	  end = sim_now;
	  break;
	}
      if (sim_now + 1e-9 >= next)
	{
	  sim_peer_segment_below_fin (
	    tc, bytes, vary_wnd && (n & 2) ? 1 << 20 : 64 << 10);
	  n++;
	  next += interval;
	}
    }
  CHECK (n > 0 && max_boff < TCP_RTO_BOFF_MAX,
	 "%u peer segments kept the FIN's backoff at most %u, expected below "
	 "the limit %u",
	 n, max_boff, TCP_RTO_BOFF_MAX);
  CHECK (sim_n.fins > 1 + TCP_RTO_BOFF_MAX,
	 "our FIN sent %u times, expected more than %u", sim_n.fins,
	 1 + TCP_RTO_BOFF_MAX);
  CHECK (end && end >= bound && end <= bound + FW1_SECS + 0.2,
	 "FIN never ACKed while the peer sends: ended %.1f s after our FIN "
	 "(0: never), expected at the next fin-wait-1 check after %.1f s, "
	 "when its retransmissions reach the limit undisturbed",
	 end ? end - fin_sent : 0, bound - fin_sent);
  sim_expect_fin_limit_reset (tc);
}

/* HAProxy's backend connection after forwarding the client's FIN with
 * nothing queued: our FIN goes out at once, then the server's host is
 * gone and never ACKs it. While the app holds the session, no fixed
 * fin-wait-1 timeout, but no endless wait either: once the FIN's
 * backoff reached the retransmission limit, the connection is reset. */
static void
case_fin_wait_1_half_closed_fin_unacked (void)
{
  tcp_connection_t *tc = sim_conn ();
  f64 t, limit;
  u32 rto;

  sim_rxt_model = 1;
  t = sim_now;
  sim_app_shut_wr (tc);
  rto = tc->rto;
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
  limit = sim_expect_fin_unacked_end (tc, t) - t;
  CHECK (limit > sim_fin_rxt_limit_secs (rto) - 0.15 &&
	   limit < sim_fin_rxt_limit_secs (rto) + 0.15,
	 "FIN's backoff at the limit %.2f s after it, expected %.2f s", limit,
	 sim_fin_rxt_limit_secs (rto));
  sim_retire (tc);
}

/* The same, but the server keeps sending its response, 1000 bytes every
 * 5 s, and ACKs everything before our FIN but never the FIN, as when a
 * middlebox drops it. Each of its segments advertises a 64 KiB window,
 * which resets the FIN's backoff (tcp_update_snd_wnd), so the backoff
 * never reaches the limit. The connection is still reset once the FIN's
 * retransmissions would have reached it undisturbed, and the app reads
 * an error, not a response that looks complete. */
static void
case_fin_wait_1_half_closed_fin_unacked_peer_sends_data (void)
{
  tcp_connection_t *tc = sim_conn ();
  f64 t;

  sim_rxt_model = 1;
  t = sim_now;
  sim_app_shut_wr (tc);
  CHECK (tc->state == TCP_STATE_FIN_WAIT_1 &&
	   (tc->flags & TCP_CONN_FINSNT) && sim_n.fins == 1,
	 "SHUT_WR, nothing queued: state %s, FIN sent %u, %u FINs",
	 sim_state (tc->state), !!(tc->flags & TCP_CONN_FINSNT), sim_n.fins);
  sim_expect_fin_unacked_end_peer_sends (tc, t, tc->rto, 5, 1000, 0);
  sim_retire (tc);
}

/* SHUT_WR with request data queued: the server reads it, and its ACK of
 * the last byte sends our FIN (tcp_rcv_ack_closing). From then on it only
 * sends window updates, every second, the same window twice, then another
 * one, never ACKing the FIN. The connection is still reset once the FIN's
 * retransmissions would have reached the limit undisturbed. */
static void
case_fin_wait_1_half_closed_fin_unacked_peer_window_updates (void)
{
  tcp_connection_t *tc = sim_conn ();
  f64 t;

  sim_rxt_model = 1;
  sim_queue (tc, 64 << 10);
  sim_app_shut_wr (tc);
  sim_transmit (tc, 64 << 10);
  sim_run_until (sim_now + 0.01);
  t = sim_now;
  sim_peer_ack (tc, 64 << 10);
  CHECK (tc->state == TCP_STATE_FIN_WAIT_1 &&
	   (tc->flags & TCP_CONN_FINSNT) && sim_queued (tc) == 0 &&
	   sim_n.fins == 1,
	 "all data ACKed: state %s, FIN sent %u, %u queued, %u FINs",
	 sim_state (tc->state), !!(tc->flags & TCP_CONN_FINSNT),
	 sim_queued (tc), sim_n.fins);
  sim_expect_fin_unacked_end_peer_sends (tc, t, tc->rto, 1, 0, 1);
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

/* SHUT_WR with request data queued: the server's ACK of the last byte
 * sends our FIN (tcp_rcv_ack_closing), but no buffer is free, so
 * tcp_send_fin takes its allocation failure branch: the FIN counts as
 * sent, the retransmit timer retries it, and it is no longer pending.
 * Buffers are free again for the retry, but the server's host is gone and
 * never ACKs the FIN. The connection is still reset at the FIN's
 * retransmission limit. */
static void
case_fin_wait_1_half_closed_fin_alloc_fail (void)
{
  tcp_connection_t *tc = sim_conn ();
  f64 t, limit, end, want;
  u32 rto;

  sim_rxt_model = 1;
  sim_queue (tc, 64 << 10);
  sim_app_shut_wr (tc);
  sim_transmit (tc, 64 << 10);
  sim_run_until (sim_now + 0.01);
  t = sim_now;
  sim_no_buffers = 1;
  sim_peer_ack (tc, 64 << 10);
  sim_no_buffers = 0;
  rto = tc->rto;
  CHECK (sim_n.no_buffers == 1 && sim_n.fins == 0,
	 "last ACK: %u failed buffer allocations, %u FINs, expected 1 and none",
	 sim_n.no_buffers, sim_n.fins);
  CHECK (tc->state == TCP_STATE_FIN_WAIT_1 &&
	   (tc->flags & TCP_CONN_FINSNT) && !(tc->flags & TCP_CONN_FINPNDG) &&
	   tc->snd_nxt == tc->snd_una + 1 &&
	   tcp_timer_is_active (tc, TCP_TIMER_RETRANSMIT),
	 "FIN without a buffer: state %s, FIN sent %u, pending %u, %u in "
	 "flight, retransmit timer %u, expected FIN_WAIT_1, sent, not "
	 "pending, only the FIN in flight, timer running",
	 sim_state (tc->state), !!(tc->flags & TCP_CONN_FINSNT),
	 !!(tc->flags & TCP_CONN_FINPNDG), tc->snd_nxt - tc->snd_una,
	 !!tcp_timer_is_active (tc, TCP_TIMER_RETRANSMIT));

  /* The retry: tcp_send_fin armed the retransmit timer for the allocation
   * error timeout, then the node's postponed dequeue re-armed it with the
   * RTO, as for a sent FIN */
  sim_run_until (t + rto * TCP_TICK - 0.05);
  CHECK (sim_n.fins == 0, "%u FINs before the RTO", sim_n.fins);
  sim_run_until (t + rto * TCP_TICK + 0.05);
  CHECK (sim_n.fins == 1 && tc->rto_boff == 1,
	 "retry: %u FINs, backoff %u, expected 1 and 1", sim_n.fins,
	 tc->rto_boff);

  sim_run_to_end (tc, TCP_STATE_FIN_WAIT_1, 0.1, t + 10 * FW1_SECS, &limit,
		  &end);
  want = t + sim_fin_rxt_limit_secs (rto);
  CHECK (limit && end,
	 "FIN never ACKed: retransmission limit at %.1f s, end at %.1f s "
	 "after the failed FIN (0: never)",
	 limit ? limit - t : 0, end ? end - t : 0);
  CHECK (limit > want - 0.15 && limit < want + 0.15,
	 "FIN's backoff at the limit %.2f s after the failed FIN, expected "
	 "%.2f s",
	 limit - t, want - t);
  CHECK (end >= limit && end <= limit + FW1_SECS + 0.2,
	 "ended %.1f s after the retransmission limit, expected at the next "
	 "fin-wait-1 check",
	 end && limit ? end - limit : 0);
  CHECK (sim_n.fins >= TCP_RTO_BOFF_MAX,
	 "our FIN sent %u times, expected the retry and %u retransmissions",
	 sim_n.fins, TCP_RTO_BOFF_MAX - 1);
  sim_expect_fin_limit_reset (tc);
  sim_retire (tc);
}

/* HAProxy's backend connection after forwarding the client's FIN with
 * request data queued: the server sends its whole response, with
 * `peer_fin` also its FIN, before ACKing our last request byte (FIN_WAIT_1
 * with our FIN pending: the peer's FIN is not notified). The app reads
 * slowly; the response is still in the RX FIFO, which with the peer's FIN
 * it fills, so our FIN advertises a zero window. The server's ACK of that
 * byte then sends our FIN (tcp_rcv_ack_closing), and its host is gone, or
 * a middlebox drops the FIN, which is never ACKed. At the FIN's
 * retransmission limit the connection is reset either way. Without the
 * peer's FIN the app is notified of the reset, and the connection is
 * removed. With it, the peer's stream did end, so the app is notified only
 * of that end, and the connection is kept, the response readable, then
 * EOF, as on Linux, until the app reads it all and closes or, with
 * `detach`, detaches or exits without reading it. */
static void
sim_fin_unacked_after_response (int peer_fin, int detach)
{
  tcp_connection_t *tc = sim_conn ();
  svm_fifo_t *rx = sim_session (tc)->rx_fifo;
  u32 response = peer_fin ? SIM_FIFO_SIZE : 48 << 10;
  f64 t, limit, end, want;
  u32 rto;

  sim_rxt_model = 1;
  sim_queue (tc, 64 << 10);
  sim_app_shut_wr (tc);
  sim_transmit (tc, 64 << 10);
  /* The response, in order, enqueued and not read yet */
  tc->rcv_nxt += response;
  rx->shr->tail += response;
  if (peer_fin)
    sim_peer_fin_in_fin_wait_1 (tc);
  CHECK (tc->state == TCP_STATE_FIN_WAIT_1 &&
	   (tc->flags & TCP_CONN_FINPNDG) &&
	   !!(tc->flags & TCP_CONN_FINRCVD) == !!peer_fin &&
	   (tc->flags & TCP_CONN_HALF_CLOSED) && sim_n.closing_ntf == 0,
	 "SHUT_WR with data queued, response%s: state %s, FIN pending %u, FIN "
	 "received %u, half-closed %u, DISCONNECTED %u",
	 peer_fin ? " and FIN" : "", sim_state (tc->state),
	 !!(tc->flags & TCP_CONN_FINPNDG), !!(tc->flags & TCP_CONN_FINRCVD),
	 !!(tc->flags & TCP_CONN_HALF_CLOSED), sim_n.closing_ntf);

  sim_run_until (sim_now + 0.01);
  t = sim_now;
  sim_peer_ack (tc, 64 << 10);
  rto = tc->rto;
  CHECK (tc->state == TCP_STATE_FIN_WAIT_1 &&
	   (tc->flags & TCP_CONN_FINSNT) && !(tc->flags & TCP_CONN_FINPNDG) &&
	   sim_queued (tc) == 0 && sim_n.fins == 1 &&
	   !!(tc->flags & TCP_CONN_ZERO_RWND_SENT) == !!peer_fin,
	 "all data ACKed: state %s, FIN sent %u, pending %u, %u queued, %u "
	 "FINs, zero window sent %u, expected FIN_WAIT_1 after our FIN",
	 sim_state (tc->state), !!(tc->flags & TCP_CONN_FINSNT),
	 !!(tc->flags & TCP_CONN_FINPNDG), sim_queued (tc), sim_n.fins,
	 !!(tc->flags & TCP_CONN_ZERO_RWND_SENT));

  sim_run_to_end (tc, TCP_STATE_FIN_WAIT_1, 0.1, t + 10 * FW1_SECS, &limit,
		  &end);
  want = t + sim_fin_rxt_limit_secs (rto);
  CHECK (limit && end,
	 "FIN never ACKed: retransmission limit at %.1f s, end at %.1f s "
	 "after our FIN (0: never)",
	 limit ? limit - t : 0, end ? end - t : 0);
  CHECK (limit > want - 0.15 && limit < want + 0.15,
	 "FIN's backoff at the limit %.2f s after it, expected %.2f s",
	 limit - t, want - t);
  CHECK (end >= limit && end <= limit + FW1_SECS + 0.2,
	 "ended %.1f s after the retransmission limit, expected at the next "
	 "wait-close check",
	 end && limit ? end - limit : 0);
  CHECK (sim_n.fins >= 1 + TCP_RTO_BOFF_MAX,
	 "our FIN sent %u times, expected it and %u retransmissions",
	 sim_n.fins, TCP_RTO_BOFF_MAX);
  if (peer_fin)
    {
      sim_expect_fin_limit_eof (tc, response);
      /* The app reads the whole response, then EOF, and closes */
      if (!detach)
	rx->shr->head += response;
      sim_expect_removed_once (tc, detach);
    }
  else
    sim_expect_fin_limit_reset (tc);
  sim_retire (tc);
}

static void
case_fin_wait_1_half_closed_peer_fin_then_fin_unacked (void)
{
  sim_fin_unacked_after_response (1, 0);
}

static void
case_fin_wait_1_half_closed_peer_fin_then_fin_unacked_detach (void)
{
  sim_fin_unacked_after_response (1, 1);
}

static void
case_fin_wait_1_half_closed_response_then_fin_unacked (void)
{
  sim_fin_unacked_after_response (0, 0);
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
 * its limit; once the backoff reaches it, the drain bound resets the
 * connection rather than end the truncated response with a FIN, and the
 * app is notified. */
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
  CHECK (tc->state == TCP_STATE_CLOSED && sim_n.resets == 1 &&
	   sim_n.fins == 0 && sim_n.closed_ntf == 1,
	 "at the end: state %s, %u resets, %u FINs, closed notified %u, "
	 "expected a reset and no FIN",
	 sim_state (tc->state), sim_n.resets, sim_n.fins, sim_n.closed_ntf);
  sim_run_until (end + 0.5);
  CHECK (sim_n.delete_req == 1, "removals %u", sim_n.delete_req);
  sim_retire (tc);
}

/* A full close with 256 KiB queued, then the peer's FIN: the drain bound
 * is the close-wait time (tcp_rcv_ack_closing). A segment and its first
 * retransmission are lost: with a 1 s RTO, the second retransmission goes
 * out 3 s after the segment, longer than the close-wait time without an
 * ACK of new data. The drain goes on while VPP retransmits within its
 * limit, and everything is delivered before our FIN. */
static void
case_fin_wait_1_closed_peer_fin_rxt_backoff (void)
{
  tcp_connection_t *tc = sim_conn ();
  u32 total = 256 << 10, end;
  f64 t;

  sim_rxt_model = 1;
  end = tc->snd_nxt + total;
  sim_queue (tc, total);
  t = sim_now;
  sim_app_close (tc);
  sim_transmit (tc, 64 << 10);
  sim_peer_fin_in_fin_wait_1 (tc);
  CHECK (tc->state == TCP_STATE_FIN_WAIT_1 &&
	   (tc->flags & TCP_CONN_FINPNDG) && (tc->flags & TCP_CONN_FINRCVD) &&
	   !(tc->flags & TCP_CONN_HALF_CLOSED),
	 "close with data queued, peer FIN: state %s, FIN pending %u, FIN "
	 "received %u, half-closed %u",
	 sim_state (tc->state), !!(tc->flags & TCP_CONN_FINPNDG),
	 !!(tc->flags & TCP_CONN_FINRCVD),
	 !!(tc->flags & TCP_CONN_HALF_CLOSED));

  /* Retransmit timeouts at 1 s (lost) and 3 s */
  sim_run_until (t + 3.05);
  CHECK (sim_n.rxt == 2 && tc->rto_boff == 2,
	 "%u retransmit timeouts, backoff %u, expected 2 and 2", sim_n.rxt,
	 tc->rto_boff);
  sim_expect_held (tc, TCP_STATE_FIN_WAIT_1,
		   "peer FIN, no ACK of new data for 1.5x close-wait time, "
		   "retransmitting");
  CHECK (sim_n.fins == 0, "FIN sent with data queued");

  /* The second retransmission gets through: all sent data is ACKed */
  sim_run_until (t + 3.06);
  sim_peer_ack (tc, tc->snd_nxt - tc->snd_una);
  sim_slow_reader (tc, 16 << 10, 0.5 * CW_SECS, sim_now + 30 * CW_SECS);
  CHECK (tc->state == TCP_STATE_FIN_WAIT_1 &&
	   (tc->flags & TCP_CONN_FINSNT) && tc->snd_una == end &&
	   sim_queued (tc) == 0,
	 "all data ACKed: state %s, FIN sent %u, %d of %u bytes ACKed, "
	 "expected FIN_WAIT_1 after our FIN",
	 sim_state (tc->state), !!(tc->flags & TCP_CONN_FINSNT),
	 (int) (tc->snd_una - (end - total)), total);
  CHECK (sim_n.closed_ntf == 0 && sim_n.resets == 0,
	 "closed notified %u, %u resets", sim_n.closed_ntf, sim_n.resets);
  sim_retire (tc);
}

/* HAProxy's backend connection: SHUT_WR with request data queued, the
 * server's FIN, then the app's close. The server reads some, and its ACK
 * of new data starts the close-wait drain bound; then its host is gone.
 * The drain goes on while VPP retransmits within its limit; once the
 * backoff reaches it, the drain bound resets the connection, and the app
 * is notified. */
static void
case_fin_wait_1_peer_fin_closed_dead_peer (void)
{
  tcp_connection_t *tc = sim_conn ();
  f64 t, limit, end;

  sim_rxt_model = 1;
  sim_queue (tc, 256 << 10);
  sim_app_shut_wr (tc);
  sim_peer_fin_in_fin_wait_1 (tc);
  sim_app_close (tc);
  CHECK (tc->state == TCP_STATE_FIN_WAIT_1 &&
	   (tc->flags & TCP_CONN_FINPNDG) && (tc->flags & TCP_CONN_FINRCVD) &&
	   !(tc->flags & TCP_CONN_HALF_CLOSED),
	 "SHUT_WR, peer FIN, close: state %s, FIN pending %u, FIN received "
	 "%u, half-closed %u",
	 sim_state (tc->state), !!(tc->flags & TCP_CONN_FINPNDG),
	 !!(tc->flags & TCP_CONN_FINRCVD),
	 !!(tc->flags & TCP_CONN_HALF_CLOSED));
  sim_transmit (tc, 16 << 10);
  sim_run_until (sim_now + 0.01);
  sim_peer_ack (tc, 16 << 10);
  t = sim_now;
  sim_transmit (tc, 64 << 10);

  sim_run_to_end (tc, TCP_STATE_FIN_WAIT_1, 0.1, t + 1000, &limit, &end);
  CHECK (limit && end,
	 "retransmission limit at %.1f s, end at %.1f s after the last "
	 "progress (0: never)",
	 limit ? limit - t : 0, end ? end - t : 0);
  CHECK (end > t + 10 * CW_SECS, "ended %.1f s after the last progress",
	 end - t);
  CHECK (end >= limit && end <= limit + CW_SECS + 0.2,
	 "ended %.1f s after the retransmission limit, expected at the next "
	 "drain bound check",
	 end && limit ? end - limit : 0);
  CHECK (sim_n.rxt == TCP_RTO_BOFF_MAX && sim_n.rxt_aborts == 0,
	 "%u retransmit timeouts, %u aborts, expected %u and none", sim_n.rxt,
	 sim_n.rxt_aborts, TCP_RTO_BOFF_MAX);
  CHECK (tc->state == TCP_STATE_CLOSED && sim_n.resets == 1 &&
	   sim_n.fins == 0 && sim_n.closed_ntf == 1,
	 "at the end: state %s, %u resets, %u FINs, closed notified %u, "
	 "expected a reset and no FIN",
	 sim_state (tc->state), sim_n.resets, sim_n.fins, sim_n.closed_ntf);
  sim_run_until (end + 0.5);
  CHECK (sim_n.delete_req == 1, "removals %u", sim_n.delete_req);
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

  sim_buffers_init ();

  /* Session layer: TCP in the transport table, one worker's sessions */
  transport_register_protocol (TRANSPORT_PROTO_TCP, &tcp_proto,
			       FIB_PROTOCOL_IP4, ~0);
  vec_validate (session_main.wrk, 0);
  /* Pacer updates in loss recovery read the worker's loop time */
  session_main.wrk[0].vm = &sim_vm;

  printf ("SIMULATED VPP TCP half-close timer tests: real tcp.c, "
	  "tcp_input.c and tcp_output.c's FIN sending, simulated clock, peer "
	  "and data transfer (no VPP process or network; FINs are built in "
	  "test buffers and dropped)\n");
  printf ("timers: close-wait %.0f s, fin-wait-1 %.0f s, fin-wait-2 %.0f s, "
	  "last-ack %.0f s\n",
	  CW_SECS, FW1_SECS, FW2_SECS, LA_SECS);

  sim_run ("peer FIN while the app sends: held past close-wait time, other "
	   "timers kept; drain bound from the app's close, nothing "
	   "retransmitted: reset, no FIN",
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
	   "retransmission limit, duplicate ACKs do not extend, then the "
	   "drain bound resets, no FIN",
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
  sim_run ("SHUT_WR, nothing queued, FIN never ACKed (real FIN "
	   "retransmissions): held past fin-wait-1 time, reset at the FIN's "
	   "retransmission limit, app notified of the reset",
	   case_fin_wait_1_half_closed_fin_unacked);
  sim_run ("SHUT_WR, nothing queued, FIN never ACKed while the peer sends "
	   "data every 5 s (real FIN retransmissions): backoff reset short "
	   "of the limit, reset at the FIN's undisturbed retransmission "
	   "limit, app notified of the reset",
	   case_fin_wait_1_half_closed_fin_unacked_peer_sends_data);
  sim_run ("SHUT_WR with data queued, FIN sent at the last ACK, then never "
	   "ACKed while the peer sends window updates every second (real "
	   "FIN retransmissions): reset at the FIN's undisturbed "
	   "retransmission limit, app notified of the reset",
	   case_fin_wait_1_half_closed_fin_unacked_peer_window_updates);
  sim_run ("SHUT_WR with data queued, drain past fin-wait-1 time, then FIN "
	   "never ACKed (real FIN retransmissions): reset at the FIN's "
	   "retransmission limit, app notified of the reset",
	   case_fin_wait_1_half_closed_fin_unacked_after_drain);
  sim_run ("SHUT_WR with data queued, no buffer for the FIN at the last ACK "
	   "(real allocation failure branch), then FIN never ACKed: FIN no "
	   "longer pending, reset at the FIN's retransmission limit, app "
	   "notified of the reset",
	   case_fin_wait_1_half_closed_fin_alloc_fail);
  sim_run ("SHUT_WR with data queued, whole response and peer FIN before "
	   "the last ACK, which sends our FIN, then FIN never ACKed (real "
	   "FIN retransmissions): reset at the FIN's retransmission limit, "
	   "app notified only of the peer's end (its DISCONNECTED), not of "
	   "the reset; kept with the response in the RX FIFO, no cleanup "
	   "until the app's close (session layer route), then removed once",
	   case_fin_wait_1_half_closed_peer_fin_then_fin_unacked);
  sim_run ("the same, but the app detaches without reading or closing: "
	   "removed once from the detach",
	   case_fin_wait_1_half_closed_peer_fin_then_fin_unacked_detach);
  sim_run ("SHUT_WR with data queued, whole response without peer FIN "
	   "before the last ACK, which sends our FIN, then FIN never ACKed "
	   "(real FIN retransmissions): reset at the FIN's retransmission "
	   "limit, app notified of the reset",
	   case_fin_wait_1_half_closed_response_then_fin_unacked);
  sim_run ("SHUT_WR with data queued, retransmissions lost past fin-wait-1 "
	   "time within the limit (modeled): no timeout, all delivered, "
	   "then FIN",
	   case_fin_wait_1_half_closed_rxt_within_limit);
  sim_run ("peer FIN, app closes with data queued, segment and first "
	   "retransmission lost (modeled): drain kept past close-wait time, "
	   "all delivered, then FIN",
	   case_close_wait_closed_rxt_backoff);
  sim_run ("peer FIN, app closes with data queued, peer dead (modeled "
	   "retransmissions): drain bound at the retransmission limit "
	   "resets, no FIN, app notified",
	   case_close_wait_closed_dead_peer);
  sim_run ("close with data queued, then peer FIN, segment and first "
	   "retransmission lost (modeled): drain kept past close-wait time, "
	   "all delivered, then FIN",
	   case_fin_wait_1_closed_peer_fin_rxt_backoff);
  sim_run ("SHUT_WR with data queued, peer FIN, app close, then peer dead "
	   "(modeled retransmissions): drain bound at the retransmission "
	   "limit resets, no FIN, app notified",
	   case_fin_wait_1_peer_fin_closed_dead_peer);

  printf ("SIMULATED: %d/%d cases passed, %d of %d checks failed\n",
	  sim_cases - sim_cases_failed, sim_cases, sim_failures, sim_checks);
  return sim_failures ? 1 : 0;
}
