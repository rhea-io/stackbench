/* Modified for StackBench on 2026-11-03; see upstream.json.
 * FD polling functions for socket-mux engines.
 *
 * Derived from ev_epoll.c (Copyright 2000-2014 Willy Tarreau <w@1wt.eu>).
 *
 * Each HAProxy thread is a network owner: it creates its own engine epoll
 * with mux_epoll_create1() on its own thread and only ever registers its own
 * descriptors there, indexed by their engine values. Registration is
 * level-triggered only. Nothing but engine descriptors is polled here: thread
 * wakeups use the atomic TH_FL_NOTIFIED doorbell, which is re-checked before
 * each network wait slice of at most 1 ms instead of using a wake pipe.
 *
 * This program is free software; you can redistribute it and/or
 * modify it under the terms of the GNU General Public License
 * as published by the Free Software Foundation; either version
 * 2 of the License, or (at your option) any later version.
 */

#include <socket_mux.h>

#include <haproxy/activity.h>
#include <haproxy/api.h>
#include <haproxy/clock.h>
#include <haproxy/errors.h>
#include <haproxy/fd.h>
#include <haproxy/global.h>
#include <haproxy/net_mux.h>
#include <haproxy/signal.h>
#include <haproxy/ticks.h>
#include <haproxy/task.h>
#include <haproxy/tools.h>

#ifndef EPOLLRDHUP
#define EPOLLRDHUP 0x2000
#endif

/* longest network wait before the doorbell is checked again (ms) */
#define MUX_POLL_SLICE_MS 1

/* private data, all owner-local */
static THREAD_LOCAL EPOLL_EVENT_TYPE *mux_events = NULL;
static THREAD_LOCAL int mux_epoll_fd = -1;
static THREAD_LOCAL int mux_wait_polls; /* the engine never waits (busy-polling) */

/* Unregisters <fd> from the owner's engine epoll before it is closed. Engines
 * are not required to drop registrations on close.
 */
static void __fd_clo(int fd)
{
	EPOLL_EVENT_TYPE ev = { };
	ulong m;

	m = _HA_ATOMIC_LOAD(&polled_mask[fd].poll_recv) | _HA_ATOMIC_LOAD(&polled_mask[fd].poll_send);
	if (!(m & ti->ltid_bit) || mux_epoll_fd < 0)
		return;
	mux_epoll_ctl(mux_epoll_fd, EPOLL_CTL_DEL, fd, &ev);
	_HA_ATOMIC_AND(&polled_mask[fd].poll_recv, ~ti->ltid_bit);
	_HA_ATOMIC_AND(&polled_mask[fd].poll_send, ~ti->ltid_bit);
}

static void _update_fd(int fd)
{
	int en, opcode;
	EPOLL_EVENT_TYPE ev = { };
	ulong pr, ps;

	en = fdtab[fd].state;
	pr = _HA_ATOMIC_LOAD(&polled_mask[fd].poll_recv);
	ps = _HA_ATOMIC_LOAD(&polled_mask[fd].poll_send);

	/* edge-triggered registration is rejected at configuration time */
	BUG_ON(en & FD_ET_POSSIBLE);

	/* if we're already polling or are going to poll for this FD and it's
	 * neither active nor ready, force it to be active so that we don't
	 * needlessly unsubscribe then re-subscribe it.
	 */
	if (!(en & (FD_EV_READY_R | FD_EV_SHUT_R | FD_EV_ERR_RW | FD_POLL_ERR)) &&
	    ((en & FD_EV_ACTIVE_W) || ((ps | pr) & ti->ltid_bit)))
		en |= FD_EV_ACTIVE_R;

	if ((ps | pr) & ti->ltid_bit) {
		if (!(fdtab[fd].thread_mask & ti->ltid_bit) || !(en & FD_EV_ACTIVE_RW)) {
			/* fd removed from poll list */
			opcode = EPOLL_CTL_DEL;
			if (pr & ti->ltid_bit)
				_HA_ATOMIC_AND(&polled_mask[fd].poll_recv, ~ti->ltid_bit);
			if (ps & ti->ltid_bit)
				_HA_ATOMIC_AND(&polled_mask[fd].poll_send, ~ti->ltid_bit);
		}
		else {
			if (((en & FD_EV_ACTIVE_R) != 0) == ((pr & ti->ltid_bit) != 0) &&
			    ((en & FD_EV_ACTIVE_W) != 0) == ((ps & ti->ltid_bit) != 0))
				return;
			if (en & FD_EV_ACTIVE_R) {
				if (!(pr & ti->ltid_bit))
					_HA_ATOMIC_OR(&polled_mask[fd].poll_recv, ti->ltid_bit);
			} else {
				if (pr & ti->ltid_bit)
					_HA_ATOMIC_AND(&polled_mask[fd].poll_recv, ~ti->ltid_bit);
			}
			if (en & FD_EV_ACTIVE_W) {
				if (!(ps & ti->ltid_bit))
					_HA_ATOMIC_OR(&polled_mask[fd].poll_send, ti->ltid_bit);
			} else {
				if (ps & ti->ltid_bit)
					_HA_ATOMIC_AND(&polled_mask[fd].poll_send, ~ti->ltid_bit);
			}
			/* fd status changed */
			opcode = EPOLL_CTL_MOD;
		}
	}
	else if ((fdtab[fd].thread_mask & ti->ltid_bit) && (en & FD_EV_ACTIVE_RW)) {
		/* new fd in the poll list */
		opcode = EPOLL_CTL_ADD;
		if (en & FD_EV_ACTIVE_R)
			_HA_ATOMIC_OR(&polled_mask[fd].poll_recv, ti->ltid_bit);
		if (en & FD_EV_ACTIVE_W)
			_HA_ATOMIC_OR(&polled_mask[fd].poll_send, ti->ltid_bit);
	}
	else {
		return;
	}

	/* construct the epoll events based on new state */
	if (en & FD_EV_ACTIVE_R)
		ev.events |= EPOLLIN | EPOLLRDHUP;

	if (en & FD_EV_ACTIVE_W)
		ev.events |= EPOLLOUT;

	ev.data.u64 = ((u64)fdtab[fd].generation << 32) + fd;
	if (mux_epoll_ctl(mux_epoll_fd, opcode, fd, &ev) != 0) {
		if (opcode == EPOLL_CTL_ADD && mux_errno() == EEXIST) {
			BUG_ON(mux_epoll_ctl(mux_epoll_fd, EPOLL_CTL_DEL, fd, &ev) != 0);
			BUG_ON(mux_epoll_ctl(mux_epoll_fd, EPOLL_CTL_ADD, fd, &ev) != 0);
		} else {
			BUG_ON(1, "mux_epoll_ctl() failed when it should not");
		}
	}
}

/* Applies this owner's pending polling updates. There is no shared update
 * list in socket-mux builds: every descriptor is only known by its owner.
 */
static void mux_apply_updates(void)
{
	int updt_idx;
	int fd;

	for (updt_idx = 0; updt_idx < fd_nbupdt; updt_idx++) {
		fd = fd_updt[updt_idx];

		if (!fd_grab_tgid(fd, tgid)) {
			/* was closed */
			activity[tid].poll_drop_fd++;
			continue;
		}

		_HA_ATOMIC_AND(&fdtab[fd].update_mask, ~ti->ltid_bit);

		if (fdtab[fd].owner)
			_update_fd(fd);
		else
			activity[tid].poll_drop_fd++;

		fd_drop_tgid(fd);
	}
	fd_nbupdt = 0;
}

/* Returns non-zero if the thread must stop waiting for network events: it
 * was notified (task, tasklet or stop request from another thread) or, on
 * thread 0, a signal is pending.
 */
static inline int mux_doorbell(void)
{
	if (_HA_ATOMIC_LOAD(&th_ctx->flags) & TH_FL_NOTIFIED)
		return 1;
	return tid == 0 && _HA_ATOMIC_LOAD(&signal_queue_len);
}

/*
 * socket-mux poller
 */
static void _do_poll(struct poller *p, int exp, int wake)
{
	int busy = mux_wait_polls || (global.tune.options & GTUNE_BUSY_POLLING);
	int status = 0;
	int fd;
	int count;
	int wait_time;
	int waited;

	mux_apply_updates();

	thread_idle_now();
	thread_harmless_now();

	/* Now let's wait for polled events, in slices of at most
	 * MUX_POLL_SLICE_MS, re-checking the doorbell before each blocking
	 * slice. A waker publishes its work then sets TH_FL_NOTIFIED; this
	 * thread cleared the flag before its last check for work, so either
	 * that check saw the work or the flag is seen here before the next
	 * slice. A non-blocking poll always runs so that network events are
	 * never starved by wakeups.
	 */
	wait_time = wake ? 0 : compute_poll_timeout(exp);
	waited = 0;
	clock_entering_poll();

	do {
		int timeout = busy ? 0 : MIN(wait_time - waited, MUX_POLL_SLICE_MS);

		if (timeout && mux_doorbell()) {
			clock_update_local_date(waited, 1);
			break;
		}

		status = mux_epoll_wait(mux_epoll_fd, mux_events, global.tune.maxpollevents, timeout);
		if (status < 0) {
			BUG_ON(mux_errno() != EINTR, "mux_epoll_wait() failed");
			status = 0;
		}
		waited += timeout;
		clock_update_local_date(waited, busy ? 1 : status);

		if (status) {
			activity[tid].poll_io++;
			break;
		}
		if (!wait_time || (!busy && waited >= wait_time))
			break;
		if (tick_isset(exp) && tick_is_expired(exp, now_ms))
			break;
		if (busy && mux_doorbell())
			break;
	} while (1);

	clock_update_global_date();
	fd_leaving_poll(wait_time, status);

	/* process polled events */

	for (count = 0; count < status; count++) {
		unsigned int n, e;
		uint64_t epoll_data;
		uint ev_gen, fd_gen;

		e = mux_events[count].events;
		epoll_data = mux_events[count].data.u64;

		/* epoll_data contains the fd's generation in the 32 upper bits
		 * and the fd in the 32 lower ones.
		 */
		fd = (uint32_t)epoll_data;
		BUG_ON(!fd_owned(fd), "engine reported an event for a descriptor this owner never registered");
		ev_gen = epoll_data >> 32;
		fd_gen = _HA_ATOMIC_LOAD(&fdtab[fd].generation);

		if (unlikely(ev_gen != fd_gen)) {
			/* this is a stale report for an older instance of this FD,
			 * we must ignore it.
			 */
			if (_HA_ATOMIC_LOAD(&fdtab[fd].owner))
				COUNT_IF(1, "mux report of an event on a stale fd reopened by the same owner");
			else if (ev_gen + 1 != fd_gen)
				COUNT_IF(1, "mux report of event on a closed recycled fd (rare)");
			else
				COUNT_IF(1, "mux report of event on a just closed fd (harmless)");
			continue;
		}

		if ((e & EPOLLRDHUP) && !(cur_poller.flags & HAP_POLL_F_RDHUP))
			_HA_ATOMIC_OR(&cur_poller.flags, HAP_POLL_F_RDHUP);

#ifdef DEBUG_FD
		_HA_ATOMIC_INC(&fdtab[fd].event_count);
#endif
		n = ((e & EPOLLIN)    ? FD_EV_READY_R : 0) |
		    ((e & EPOLLOUT)   ? FD_EV_READY_W : 0) |
		    ((e & EPOLLRDHUP) ? FD_EV_SHUT_R  : 0) |
		    ((e & EPOLLHUP)   ? FD_EV_SHUT_RW : 0) |
		    ((e & EPOLLERR)   ? FD_EV_ERR_RW  : 0);

		fd_update_events(fd, n);
	}
	/* the caller will take care of cached events */
}

/* Creates the owner's engine epoll; runs on the owner thread. */
static int init_mux_per_thread()
{
	mux_events = calloc(1, sizeof(*mux_events) * global.tune.maxpollevents);
	if (mux_events == NULL)
		goto fail_alloc;

	mux_epoll_fd = mux_epoll_create1(0);
	if (mux_epoll_fd < 0) {
		ha_alert("thread %u: cannot create the socket-mux epoll (%s).\n", tid, strerror(mux_errno()));
		goto fail_fd;
	}

	/* Engines which busy-poll return from every wait at once (F-Stack,
	 * Linux with busy polling): the time spent is then measured instead
	 * of assuming that each slice was waited for.
	 */
	mux_wait_polls = mux_epoll_timeout(MUX_POLL_SLICE_MS) == 0;
	return 1;

 fail_fd:
	ha_free(&mux_events);
 fail_alloc:
	return 0;
}

static void deinit_mux_per_thread()
{
	if (mux_epoll_fd >= 0) {
		mux_close(mux_epoll_fd);
		mux_epoll_fd = -1;
	}
	ha_free(&mux_events);
}

/* Applies the pending updates of the calling owner without waiting, then
 * hands each of its bound listeners with the engine epoll to the backend.
 * Called once the owner's listeners are enabled, before it reports ready.
 * Returns 0 on success or a negative errno.
 */
int mux_poller_attach_listener(int listen_fd)
{
	mux_apply_updates();
	return net_mux_owner_listen(listen_fd, mux_epoll_fd);
}

/*
 * Initialization of the socket-mux poller. This runs on the native
 * controller, which is not a network owner: no engine call is made here, the
 * engine epolls are created by each owner in its per-thread init.
 */
static int _do_init(struct poller *p)
{
	p->private = NULL;

	hap_register_per_thread_init(init_mux_per_thread);
	hap_register_per_thread_deinit(deinit_mux_per_thread);
	return 1;
}

static void _do_term(struct poller *p)
{
	p->private = NULL;
	p->pref = 0;
}

/* No engine call: the controller is not a network owner. */
static int _do_test(struct poller *p)
{
	return 1;
}

static void _do_register(void)
{
	struct poller *p;

	if (nbpollers >= MAX_POLLERS)
		return;

	p = &pollers[nbpollers++];

	p->name = "socket-mux";
	p->pref = 400;
	p->flags = HAP_POLL_F_ERRHUP; // note: RDHUP might be dynamically added
	p->private = NULL;

	p->clo  = __fd_clo;
	p->test = _do_test;
	p->init = _do_init;
	p->term = _do_term;
	p->poll = _do_poll;
	p->fork = NULL;
	p->fixup_tgid_takeover = NULL;
}

INITCALL0(STG_REGISTER, _do_register);

/*
 * Local variables:
 *  c-indent-level: 8
 *  c-basic-offset: 8
 * End:
 */
