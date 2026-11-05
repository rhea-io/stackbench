#ifndef EVENTPOLL_H
#define EVENTPOLL_H

#include "mtcp_api.h"
#include "mtcp_epoll.h"

/*----------------------------------------------------------------------------*/
struct mtcp_epoll_stat
{
	uint64_t calls;
	uint64_t waits;
	uint64_t wakes;

	uint64_t issued;
	uint64_t registered;
	uint64_t invalidated;
	uint64_t handled;
};
/*----------------------------------------------------------------------------*/
struct mtcp_epoll_event_int
{
	struct mtcp_epoll_event ev;
	int sockid;
};
/*----------------------------------------------------------------------------*/
enum event_queue_type
{
	USR_EVENT_QUEUE = 0,
	USR_SHADOW_EVENT_QUEUE = 1,
	MTCP_EVENT_QUEUE = 2
};
/*----------------------------------------------------------------------------*/
struct event_queue
{
	struct mtcp_epoll_event_int *events;
	int start;			// starting index
	int end;			// ending index

	int size;			// max size
	int num_events;		// number of events
};
/*----------------------------------------------------------------------------*/
struct mtcp_epoll
{
	struct event_queue *usr_queue;
	struct event_queue *usr_shadow_queue;
	struct event_queue *mtcp_queue;
	/* At most one entry per socket can be queued across all queues. */
	struct event_queue *overflow_queue;

	uint8_t waiting;
	uint8_t next_queue;
	int app_visible_mtcp;		/* engine entries also raised by the app */
	struct mtcp_epoll_stat stat;

	pthread_cond_t epoll_cond;
};
/*----------------------------------------------------------------------------*/

struct mtcp_manager;
struct socket_map;

/* Caller holds mtcp->epoll_lock. */
int
AddEpollEventLocked(struct mtcp_manager *mtcp, struct mtcp_epoll *ep,
		int queue_type, struct socket_map *socket, uint32_t event);

/* The stream identity is captured before it may be freed. */
int
AddEpollStreamEvent(struct mtcp_manager *mtcp, struct socket_map *socket,
		uintptr_t stream_identity, uint64_t generation, uint32_t event);

/* Publishes the stream's terminal readiness once per registration. */
void
AddEpollStreamCloseEvent(struct mtcp_manager *mtcp, struct socket_map *socket,
		uintptr_t stream_identity, uint64_t generation, uint32_t events);

int
CloseEpollSocket(mctx_t mctx, int epid);

#endif /* EVENTPOLL_H */
