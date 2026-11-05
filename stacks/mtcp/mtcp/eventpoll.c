#include <sys/queue.h>
#include <unistd.h>
#include <time.h>
#include <signal.h>
#include <assert.h>
#include <fcntl.h>

#include "mtcp.h"
#include "mtcp_api.h"
#include "socket.h"
#include "tcp_ring_buffer.h"
#include "tcp_stream.h"
#include "eventpoll.h"
#include "tcp_in.h"
#include "pipe.h"
#include "debug.h"
#include "equal_flow_tp.h"

#define MAX(a, b) ((a)>(b)?(a):(b))
#define MIN(a, b) ((a)<(b)?(a):(b))

#define SPIN_BEFORE_SLEEP FALSE
#define SPIN_THRESH 10000000

/*----------------------------------------------------------------------------*/
char *event_str[] = {"NONE", "IN", "PRI", "OUT", "ERR", "HUP", "RDHUP"};
/*----------------------------------------------------------------------------*/
char *
EventToString(uint32_t event)
{
	switch (event) {
		case MTCP_EPOLLNONE:
			return event_str[0];
			break;
		case MTCP_EPOLLIN:
			return event_str[1];
			break;
		case MTCP_EPOLLPRI:
			return event_str[2];
			break;
		case MTCP_EPOLLOUT:
			return event_str[3];
			break;
		case MTCP_EPOLLERR:
			return event_str[4];
			break;
		case MTCP_EPOLLHUP:
			return event_str[5];
			break;
		case MTCP_EPOLLRDHUP:
			return event_str[6];
			break;
		default:
			return "MULTIPLE";
	}

	assert(0);
	return NULL;
}
/*----------------------------------------------------------------------------*/
struct event_queue *
CreateEventQueue(int size)
{
	struct event_queue *eq;

	eq = (struct event_queue *)calloc(1, sizeof(struct event_queue));
	if (!eq)
		return NULL;

	eq->start = 0;
	eq->end = 0;
	eq->size = size;
	eq->events = (struct mtcp_epoll_event_int *)
			calloc(size, sizeof(struct mtcp_epoll_event_int));
	if (!eq->events) {
		free(eq);
		return NULL;
	}
	eq->num_events = 0;

	return eq;
}
/*----------------------------------------------------------------------------*/
void
DestroyEventQueue(struct event_queue *eq)
{
	if (eq->events)
		free(eq->events);

	free(eq);
}
/*----------------------------------------------------------------------------*/
int
mtcp_epoll_create1(mctx_t mctx, int flags)
{
	int rc;
	struct mtcp_conf mcfg;

	rc = 0;
	mtcp_getconf(&mcfg);

	switch (flags) {
	case 0:
		/* do nothing */
	case O_CLOEXEC:
		/*
		 * this won't work since mTCP apps
		 * assume that user does not fork/exec
		 */
		rc = mtcp_epoll_create(mctx, mcfg.max_concurrency * 3);
		break;
	default:
		TRACE_ERROR("[CPU %d] Invalid flags for %s set!\n",
			    mctx->cpu, __FUNCTION__);
		errno = EINVAL;
		rc = -1;
		break;
	}

	return rc;
}
/*----------------------------------------------------------------------------*/
int
mtcp_epoll_create(mctx_t mctx, int size)
{
	mtcp_manager_t mtcp = g_mtcp[mctx->cpu];
	struct mtcp_epoll *ep;
	socket_map_t epsocket;

	if (size <= 0) {
		errno = EINVAL;
		return -1;
	}

	epsocket = AllocateSocket(mctx, MTCP_SOCK_EPOLL, FALSE);
	if (!epsocket) {
		errno = ENFILE;
		return -1;
	}

	ep = (struct mtcp_epoll *)calloc(1, sizeof(struct mtcp_epoll));
	if (!ep) {
		FreeSocket(mctx, epsocket->id, FALSE);
		return -1;
	}

	/* create event queues */
	ep->usr_queue = CreateEventQueue(size);
	if (!ep->usr_queue) {
		FreeSocket(mctx, epsocket->id, FALSE);
		free(ep);
		return -1;
	}

	ep->usr_shadow_queue = CreateEventQueue(size);
	if (!ep->usr_shadow_queue) {
		DestroyEventQueue(ep->usr_queue);
		FreeSocket(mctx, epsocket->id, FALSE);
		free(ep);
		return -1;
	}

	ep->mtcp_queue = CreateEventQueue(size);
	if (!ep->mtcp_queue) {
		DestroyEventQueue(ep->usr_shadow_queue);
		DestroyEventQueue(ep->usr_queue);
		FreeSocket(mctx, epsocket->id, FALSE);
		free(ep);
		return -1;
	}

	ep->overflow_queue = CreateEventQueue(CONFIG.max_concurrency);
	if (!ep->overflow_queue) {
		DestroyEventQueue(ep->mtcp_queue);
		DestroyEventQueue(ep->usr_shadow_queue);
		DestroyEventQueue(ep->usr_queue);
		FreeSocket(mctx, epsocket->id, FALSE);
		free(ep);
		return -1;
	}

	TRACE_EPOLL("epoll structure of size %d created.\n", size);

	if (pthread_mutex_init(&mtcp->epoll_lock, NULL)) {
		DestroyEventQueue(ep->overflow_queue);
		DestroyEventQueue(ep->mtcp_queue);
		DestroyEventQueue(ep->usr_shadow_queue);
		DestroyEventQueue(ep->usr_queue);
		FreeSocket(mctx, epsocket->id, FALSE);
		free(ep);
		return -1;
	}
	if (pthread_cond_init(&ep->epoll_cond, NULL)) {
		pthread_mutex_destroy(&mtcp->epoll_lock);
		DestroyEventQueue(ep->overflow_queue);
		DestroyEventQueue(ep->mtcp_queue);
		DestroyEventQueue(ep->usr_shadow_queue);
		DestroyEventQueue(ep->usr_queue);
		FreeSocket(mctx, epsocket->id, FALSE);
		free(ep);
		return -1;
	}

	mtcp->ep = ep;
	epsocket->ep = ep;
	return epsocket->id;
}
/*----------------------------------------------------------------------------*/
int
CloseEpollSocket(mctx_t mctx, int epid)
{
	mtcp_manager_t mtcp;
	struct mtcp_epoll *ep;
	int i;

	mtcp = GetMTCPManager(mctx);
	if (!mtcp) {
		return -1;
	}

	ep = mtcp->smap[epid].ep;
	if (!ep) {
		errno = EINVAL;
		return -1;
	}

	pthread_mutex_lock(&mtcp->epoll_lock);

	DestroyEventQueue(ep->usr_queue);
	DestroyEventQueue(ep->usr_shadow_queue);
	DestroyEventQueue(ep->mtcp_queue);
	DestroyEventQueue(ep->overflow_queue);
	for (i = 0; i < CONFIG.max_concurrency; i++) {
		mtcp->smap[i].epoll = MTCP_EPOLLNONE;
		mtcp->smap[i].events = 0;
		mtcp->smap[i].fin_events = 0;
		mtcp->smap[i].epoll_queued = FALSE;
		mtcp->smap[i].queued_in_mtcp = FALSE;
		mtcp->smap[i].app_visible = FALSE;
	}

	mtcp->ep = NULL;
	mtcp->smap[epid].ep = NULL;
	pthread_cond_signal(&ep->epoll_cond);
	pthread_mutex_unlock(&mtcp->epoll_lock);

	pthread_cond_destroy(&ep->epoll_cond);
	// pthread_mutex_destroy(&mtcp->epoll_lock);
	free(ep);

	return 0;
}
/*----------------------------------------------------------------------------*/
int
mtcp_epoll_close(mctx_t mctx, int epid)
{
	return CloseEpollSocket(mctx, epid);
}
/*----------------------------------------------------------------------------*/
static int
RaisePendingStreamEvents(mtcp_manager_t mtcp,
		struct mtcp_epoll *ep, socket_map_t socket)
{
	tcp_stream *stream = socket->stream;
	uint8_t state;
	uint32_t terminal;

	if (!stream)
		return -1;
	state = atomic_load_explicit(&stream->state, memory_order_acquire);
	/* A held stream that ended stays ready until the application closes it. */
	if (state < TCP_ST_ESTABLISHED && state != TCP_ST_CLOSED)
		return -1;
	terminal = TCPTerminalEvents(state, stream->close_reason);

	TRACE_EPOLL("Stream %d at state %s\n",
			stream->id, TCPStateToString(stream));
	/* if there are payloads already read before epoll registration */
	/* generate read event */
	if (socket->epoll & MTCP_EPOLLIN) {
		struct tcp_recv_vars *rcvvar = stream->rcvvar;
		if (rcvvar->rcvbuf && rcvvar->rcvbuf->merged_len > 0) {
			TRACE_EPOLL("Socket %d: Has existing payloads\n", socket->id);
			AddEpollEventLocked(mtcp, ep, USR_SHADOW_EVENT_QUEUE, socket, MTCP_EPOLLIN);
			#if defined (TRACEPOINT_ENABLED)
				if (lttng_ust_tracepoint_enabled(mTCP, raise_epollin)) {
					lttng_ust_do_tracepoint(mTCP, raise_epollin, stream->id, socket->id);
				}
			#endif
		} else if (terminal & MTCP_EPOLLIN) {
			TRACE_EPOLL("Socket %d: Waiting for close\n", socket->id);
			AddEpollEventLocked(mtcp, ep, USR_SHADOW_EVENT_QUEUE, socket, MTCP_EPOLLIN);
			#if defined (TRACEPOINT_ENABLED)
				if (lttng_ust_tracepoint_enabled(mTCP, raise_epollin)) {
					lttng_ust_do_tracepoint(mTCP, raise_epollin, stream->id, socket->id);
				}
			#endif
		}
	}

	if (terminal) {
		uint32_t fin_events = socket->epoll & terminal;
		if (fin_events & ~MTCP_EPOLLIN)
			AddEpollEventLocked(mtcp, ep, USR_SHADOW_EVENT_QUEUE, socket,
					fin_events & ~MTCP_EPOLLIN);
		/* The producer may still be waiting to publish this same end. */
		socket->fin_events |= fin_events;
	}

	/* same thing to the write event */
	if (socket->epoll & MTCP_EPOLLOUT) {
		struct tcp_send_vars *sndvar = stream->sndvar;
		/* As on Linux, a shut-down sending direction is writable whether
		 * or not the buffer has room: writes fail at once with EPIPE. */
		if (!sndvar->sndbuf || (sndvar->sndbuf && sndvar->snd_wnd > 0) ||
				(socket->opts & MTCP_SHUT_WR)) {
			if (!(socket->events & MTCP_EPOLLOUT)) {
				TRACE_EPOLL("Socket %d: Adding write event\n", socket->id);
				AddEpollEventLocked(mtcp, ep, USR_SHADOW_EVENT_QUEUE, socket, MTCP_EPOLLOUT);
			}
		}
	}

	return 0;
}
static int
RaisePendingListenerEvents(mtcp_manager_t mtcp,
		struct mtcp_epoll *ep, socket_map_t socket)
{
	struct tcp_listener *listener = socket->listener;

	if (!listener)
		return -1;

	if (socket->epoll & MTCP_EPOLLIN) {
		if (!(socket->epoll & MTCP_EPOLLET) &&
			!StreamQueueIsEmpty(listener->acceptq)) {
			AddEpollEventLocked(mtcp, mtcp->ep,
					USR_SHADOW_EVENT_QUEUE,
					listener->socket, MTCP_EPOLLIN);
		}
	}

	return 0;
}
/*----------------------------------------------------------------------------*/
/* An app-raised bit must make an existing engine entry visible to waiters. */
static void
MakeEpollEventAppVisible(struct mtcp_epoll *ep, socket_map_t socket)
{
	if (!(socket->events & socket->epoll))
		return;
	if (socket->queued_in_mtcp && !socket->app_visible) {
		socket->app_visible = TRUE;
		ep->app_visible_mtcp++;
	}
	if (ep->waiting)
		pthread_cond_signal(&ep->epoll_cond);
}
/*----------------------------------------------------------------------------*/
int
mtcp_epoll_ctl(mctx_t mctx, int epid,
		int op, int sockid, struct mtcp_epoll_event *event)
{
	mtcp_manager_t mtcp;
	struct mtcp_epoll *ep;
	socket_map_t socket;
	uint32_t events;

	mtcp = GetMTCPManager(mctx);
	if (!mtcp) {
		return -1;
	}

	if (epid < 0 || epid >= CONFIG.max_concurrency) {
		TRACE_API("Epoll id %d out of range.\n", epid);
		errno = EBADF;
		return -1;
	}

	if (sockid < 0 || sockid >= CONFIG.max_concurrency) {
		TRACE_API("Socket id %d out of range.\n", sockid);
		errno = EBADF;
		return -1;
	}

	if (mtcp->smap[epid].socktype == MTCP_SOCK_UNUSED) {
		errno = EBADF;
		return -1;
	}

	if (mtcp->smap[epid].socktype != MTCP_SOCK_EPOLL) {
		errno = EINVAL;
		return -1;
	}

	ep = mtcp->smap[epid].ep;
	if (!ep || (!event && op != MTCP_EPOLL_CTL_DEL)) {
		errno = EINVAL;
		return -1;
	}
	socket = &mtcp->smap[sockid];
	pthread_mutex_lock(&mtcp->epoll_lock);

	if (op == MTCP_EPOLL_CTL_ADD) {
		if (socket->epoll) {
			pthread_mutex_unlock(&mtcp->epoll_lock);
			errno = EEXIST;
			return -1;
		}

		/* EPOLLERR and EPOLLHUP are registered as default */
		events = event->events;
		events |= (MTCP_EPOLLERR | MTCP_EPOLLHUP);
		socket->ep_data = event->data;
		socket->epoll = events;
		socket->fin_events = 0;

		TRACE_EPOLL("Adding epoll socket %d(type %d, data: %lx) ET: %u, IN: %u, OUT: %u\n",
				socket->id, socket->socktype, event->data.u64, socket->epoll & MTCP_EPOLLET,
				socket->epoll & MTCP_EPOLLIN, socket->epoll & MTCP_EPOLLOUT);

		if (socket->socktype == MTCP_SOCK_STREAM) {
			RaisePendingStreamEvents(mtcp, ep, socket);
		} else if (socket->socktype == MTCP_SOCK_PIPE) {
			RaisePendingPipeEvents(mctx, epid, sockid);
		} else if (socket->socktype == MTCP_SOCK_LISTENER) {
			RaisePendingListenerEvents(mtcp, ep, socket);
		}

	} else if (op == MTCP_EPOLL_CTL_MOD) {
		if (!socket->epoll) {
			pthread_mutex_unlock(&mtcp->epoll_lock);
			errno = ENOENT;
			return -1;
		}

		events = event->events;
		events |= (MTCP_EPOLLERR | MTCP_EPOLLHUP);
		socket->ep_data = event->data;
		socket->epoll = events;
		socket->events &= events;
		socket->fin_events = 0;

		if (socket->socktype == MTCP_SOCK_STREAM) {
			RaisePendingStreamEvents(mtcp, ep, socket);
		} else if (socket->socktype == MTCP_SOCK_PIPE) {
			RaisePendingPipeEvents(mctx, epid, sockid);
		} else if (socket->socktype == MTCP_SOCK_LISTENER) {
			RaisePendingListenerEvents(mtcp, ep, socket);
		}
		/* MOD rearms even a bit already pending in the engine queue. */
		if (socket->epoll_queued)
			MakeEpollEventAppVisible(ep, socket);

	} else if (op == MTCP_EPOLL_CTL_DEL) {
		if (!socket->epoll) {
			pthread_mutex_unlock(&mtcp->epoll_lock);
			errno = ENOENT;
			return -1;
		}

		socket->epoll = MTCP_EPOLLNONE;
		socket->events = 0;
		socket->fin_events = 0;
	}

	pthread_mutex_unlock(&mtcp->epoll_lock);
	return 0;
}
/*----------------------------------------------------------------------------*/
static void
RearmLevelTriggeredEvents(mctx_t mctx, int epid, mtcp_manager_t mtcp,
		struct mtcp_epoll *ep, socket_map_t socket)
{
	if (socket->epoll & (MTCP_EPOLLET | MTCP_EPOLLONESHOT))
		return;

	if (socket->socktype == MTCP_SOCK_STREAM) {
		RaisePendingStreamEvents(mtcp, ep, socket);
	} else if (socket->socktype == MTCP_SOCK_LISTENER) {
		RaisePendingListenerEvents(mtcp, ep, socket);
	} else if (socket->socktype == MTCP_SOCK_PIPE) {
		RaisePendingPipeEvents(mctx, epid, socket->id);
	}
}
/*----------------------------------------------------------------------------*/
static int
ConsumeEpollQueue(mctx_t mctx, int epid, mtcp_manager_t mtcp,
		struct mtcp_epoll *ep, struct event_queue *eq, int *remaining,
		struct mtcp_epoll_event *events, int maxevents)
{
	int delivered = 0;

	while (*remaining > 0 && delivered < maxevents) {
		socket_map_t socket = &mtcp->smap[eq->events[eq->start].sockid];
		uint32_t ready = socket->events & socket->epoll;
		int valid = socket->socktype != MTCP_SOCK_UNUSED && ready;

		/* Every queued socket has one entry, even if more bits arrived on
		 * another queue. Clear it before level-triggered rearming. */
		(*remaining)--;
		if (eq == ep->mtcp_queue) {
			socket->queued_in_mtcp = FALSE;
			if (socket->app_visible) {
				ep->app_visible_mtcp--;
				socket->app_visible = FALSE;
			}
		}
		socket->events = 0;
		socket->epoll_queued = FALSE;
		eq->start = (eq->start + 1) % eq->size;
		eq->num_events--;
		if (!valid) {
			ep->stat.invalidated++;
			continue;
		}

		events[delivered].events = ready;
		events[delivered].data = socket->ep_data;
		delivered++;
		ep->stat.handled++;
#if defined (TRACEPOINT_ENABLED)
		if (lttng_ust_tracepoint_enabled(mTCP, consume_epollin)) {
			lttng_ust_do_tracepoint(mTCP, consume_epollin, ready,
					socket->socktype == MTCP_SOCK_LISTENER ? 0 : socket->stream->id,
					socket->id);
		}
#endif
		RearmLevelTriggeredEvents(mctx, epid, mtcp, ep, socket);
	}
	return delivered;
}
/*----------------------------------------------------------------------------*/
int
mtcp_epoll_wait(mctx_t mctx, int epid,
		struct mtcp_epoll_event *events, int maxevents, int timeout)
{
	mtcp_manager_t mtcp;
	struct mtcp_epoll *ep;
	struct event_queue *eq;
	struct event_queue *eq_shadow;
	struct event_queue *eq_overflow;
	struct event_queue *queues[4];
	int remaining[4];
	int cnt, ret, i, next;

	mtcp = GetMTCPManager(mctx);
	if (!mtcp) {
		return -1;
	}

	if (epid < 0 || epid >= CONFIG.max_concurrency) {
		TRACE_API("Epoll id %d out of range.\n", epid);
		errno = EBADF;
		return -1;
	}

	if (mtcp->smap[epid].socktype == MTCP_SOCK_UNUSED) {
		errno = EBADF;
		return -1;
	}

	if (mtcp->smap[epid].socktype != MTCP_SOCK_EPOLL) {
		errno = EINVAL;
		return -1;
	}

	ep = mtcp->smap[epid].ep;
	if (!ep || !events || maxevents <= 0) {
		errno = EINVAL;
		return -1;
	}

	ep->stat.calls++;

#if SPIN_BEFORE_SLEEP
	int spin = 0;
	while (ep->num_events == 0 && spin < SPIN_THRESH) {
		spin++;
	}
#endif /* SPIN_BEFORE_SLEEP */

	if (pthread_mutex_lock(&mtcp->epoll_lock)) {
		if (errno == EDEADLK)
			perror("mtcp_epoll_wait: epoll_lock blocked\n");
		assert(0);
	}

wait:
	eq = ep->usr_queue;
	eq_shadow = ep->usr_shadow_queue;
	eq_overflow = ep->overflow_queue;

	/* wait until event occurs */
	while (eq->num_events == 0 && eq_shadow->num_events == 0 &&
			eq_overflow->num_events == 0 && ep->app_visible_mtcp == 0 &&
			timeout != 0) {

#if INTR_SLEEPING_MTCP
		/* signal to mtcp thread if it is sleeping */
		if (mtcp->wakeup_flag && mtcp->is_sleeping) {
			pthread_kill(mtcp->ctx->thread, SIGUSR1);
		}
#endif
		ep->stat.waits++;
		ep->waiting = TRUE;
		if (timeout > 0) {
			struct timespec deadline;

			clock_gettime(CLOCK_REALTIME, &deadline);
			if (timeout >= 1000) {
				int sec;
				sec = timeout / 1000;
				deadline.tv_sec += sec;
				timeout -= sec * 1000;
			}

			deadline.tv_nsec += timeout * 1000000;

			if (deadline.tv_nsec >= 1000000000) {
				deadline.tv_sec++;
				deadline.tv_nsec -= 1000000000;
			}

			//deadline.tv_sec = mtcp->cur_tv.tv_sec;
			//deadline.tv_nsec = (mtcp->cur_tv.tv_usec + timeout * 1000) * 1000;

			ret = pthread_cond_timedwait(&ep->epoll_cond,
					&mtcp->epoll_lock, &deadline);

			if (ret && ret != ETIMEDOUT) {
				/* errno set by pthread_cond_timedwait() */
				pthread_mutex_unlock(&mtcp->epoll_lock);
				TRACE_ERROR("pthread_cond_timedwait failed. ret: %d, error: %s\n",
						ret, strerror(errno));
				return -1;
			}
			timeout = 0;
		} else if (timeout < 0) {
			ret = pthread_cond_wait(&ep->epoll_cond, &mtcp->epoll_lock);
			if (ret) {
				/* errno set by pthread_cond_wait() */
				pthread_mutex_unlock(&mtcp->epoll_lock);
				TRACE_ERROR("pthread_cond_wait failed. ret: %d, error: %s\n",
						ret, strerror(errno));
				return -1;
			}
		}
		ep->waiting = FALSE;

		if (mtcp->ctx->done || mtcp->ctx->exit || mtcp->ctx->interrupt) {
			mtcp->ctx->interrupt = FALSE;
			//ret = pthread_cond_signal(&ep->epoll_cond);
			pthread_mutex_unlock(&mtcp->epoll_lock);
			errno = EINTR;
			return -1;
		}

	}

	/* Snapshot before rearming and rotate among queues so continuously ready
	 * level-triggered sockets cannot starve retained edge-triggered events. */
	queues[0] = eq;
	queues[1] = eq_shadow;
	queues[2] = eq_overflow;
	queues[3] = ep->mtcp_queue;
	for (i = 0; i < 3; i++)
		remaining[i] = queues[i]->num_events;
	/* A visible entry can be behind engine-only entries in the FIFO. */
	remaining[3] = ep->app_visible_mtcp ? queues[3]->num_events : 0;
	cnt = 0;
	while (cnt < maxevents && (remaining[0] || remaining[1] ||
			remaining[2] || remaining[3])) {
		next = ep->next_queue;
		for (i = 0; i < 4 && !remaining[next]; i++)
			next = (next + 1) % 4;
		cnt += ConsumeEpollQueue(mctx, epid, mtcp, ep, queues[next],
				&remaining[next], events + cnt, 1);
		ep->next_queue = (next + 1) % 4;
	}

	if (cnt == 0 && timeout != 0)
		goto wait;

	pthread_mutex_unlock(&mtcp->epoll_lock);

	return cnt;
}
/*----------------------------------------------------------------------------*/
int
AddEpollEventLocked(mtcp_manager_t mtcp, struct mtcp_epoll *ep,
		int queue_type, socket_map_t socket, uint32_t event)
{
	struct event_queue *eq;
	int index;

	if (!ep || !socket || !event)
		return -1;

	ep->stat.issued++;
	event &= socket->epoll;
	if (!event)
		return 0;

	/* One queue entry represents all pending bits for this socket, including
	 * readiness raised by different producers before the entry is consumed. */
	if (socket->epoll_queued) {
		socket->events |= event;
		if (queue_type != MTCP_EVENT_QUEUE)
			MakeEpollEventAppVisible(ep, socket);
		return 0;
	}

	if (queue_type == MTCP_EVENT_QUEUE) {
		eq = ep->mtcp_queue;
	} else if (queue_type == USR_EVENT_QUEUE) {
		eq = ep->usr_queue;
	} else if (queue_type == USR_SHADOW_EVENT_QUEUE) {
		eq = ep->usr_shadow_queue;
	} else {
		TRACE_ERROR("Non-existing event queue type!\n");
		return -1;
	}

	if (eq->num_events >= eq->size) {
		/* There cannot be more queued sockets than the socket map size. */
		eq = ep->overflow_queue;
		assert(eq->num_events < eq->size);
	}

	index = eq->end++;
	socket->events = event;
	socket->epoll_queued = TRUE;
	socket->queued_in_mtcp = (eq == ep->mtcp_queue);
	socket->app_visible = FALSE;
	eq->events[index].sockid = socket->id;
	eq->events[index].ev.events = event;
	eq->events[index].ev.data = socket->ep_data;

	if (eq->end >= eq->size)
		eq->end = 0;
	eq->num_events++;

	TRACE_EPOLL("Socket %d New event: %s, start: %u, end: %u, num: %u\n",
			eq->events[index].sockid,
			EventToString(eq->events[index].ev.events),
			eq->start, eq->end, eq->num_events);

	if (ep->waiting && eq != ep->mtcp_queue)
		pthread_cond_signal(&ep->epoll_cond);
	ep->stat.registered++;
	return 0;
}
/*----------------------------------------------------------------------------*/
int
AddEpollStreamEvent(mtcp_manager_t mtcp, socket_map_t socket,
		uintptr_t stream_identity, uint64_t generation, uint32_t event)
{
	struct mtcp_epoll *ep = mtcp->ep;
	int published = FALSE;

	if (!ep)
		return FALSE;
	pthread_mutex_lock(&mtcp->epoll_lock);
	/* The engine's old stream may already have been retired. */
	if (mtcp->ep == ep && socket->socktype == MTCP_SOCK_STREAM &&
			socket->generation == generation &&
			(uintptr_t)socket->stream == stream_identity &&
			(socket->epoll & event)) {
		AddEpollEventLocked(mtcp, ep, MTCP_EVENT_QUEUE, socket, event);
		published = TRUE;
	}
	pthread_mutex_unlock(&mtcp->epoll_lock);
	return published;
}
/*----------------------------------------------------------------------------*/
void
AddEpollStreamCloseEvent(mtcp_manager_t mtcp, socket_map_t socket,
		uintptr_t stream_identity, uint64_t generation, uint32_t events)
{
	struct mtcp_epoll *ep = mtcp->ep;

	if (!ep)
		return;
	pthread_mutex_lock(&mtcp->epoll_lock);
	/* Do not dereference the old stream: close can retire it while we wait. */
	if (mtcp->ep == ep && socket->socktype == MTCP_SOCK_STREAM &&
			socket->generation == generation &&
			(uintptr_t)socket->stream == stream_identity) {
		events &= socket->epoll;
		/* A new end condition (peer FIN, both directions closed, error)
		 * reports all current end readiness, as Linux does, but only once. */
		if (events & ~socket->fin_events) {
			socket->fin_events |= events;
			AddEpollEventLocked(mtcp, ep, MTCP_EVENT_QUEUE, socket, events);
		}
	}
	pthread_mutex_unlock(&mtcp->epoll_lock);
}
/*----------------------------------------------------------------------------*/
int
AddEpollEvent(mtcp_manager_t mtcp, struct mtcp_epoll *ep,
		int queue_type, socket_map_t socket, uint32_t event)
{
	int ret;

	if (!ep || !socket || !event)
		return -1;
	pthread_mutex_lock(&mtcp->epoll_lock);
	ret = mtcp->ep == ep ?
			AddEpollEventLocked(mtcp, ep, queue_type, socket, event) : -1;
	pthread_mutex_unlock(&mtcp->epoll_lock);
	return ret;
}
