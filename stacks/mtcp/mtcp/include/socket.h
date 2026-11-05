#ifndef SOCKET_H
#define SOCKET_H

#include <sys/queue.h>
#include "mtcp_api.h"
#include "mtcp_epoll.h"
#include "tcp_stream_queue.h"

/*----------------------------------------------------------------------------*/
enum socket_opts
{
	MTCP_NONBLOCK		= 0x01,
	MTCP_ADDR_BIND		= 0x02,
	MTCP_ABORT_ON_CLOSE = 0x04,
	MTCP_SHUT_WR		= 0x08,	/* application shut down sending */
};
/*----------------------------------------------------------------------------*/
struct socket_map
{
	int id;
	int socktype;
	uint32_t opts;

	struct sockaddr_in saddr;

	union {
		struct tcp_stream *stream;
		struct tcp_listener *listener;
		struct mtcp_epoll *ep;
		struct pipe *pp;
	};

	uint32_t epoll;			/* registered events */
	uint32_t events;		/* available events */
	uint32_t fin_events;		/* terminal readiness published for this registration */
	uint64_t generation;		/* incremented on every allocation */
	uint8_t epoll_queued;		/* one queue entry owns all available events */
	/* Queue ownership survives close/reuse until the entry is retired. */
	uint8_t queued_in_mtcp;
	uint8_t app_visible;
	mtcp_epoll_data_t ep_data;

	TAILQ_ENTRY (socket_map) free_smap_link;

};
/*----------------------------------------------------------------------------*/
typedef struct socket_map * socket_map_t;
struct mtcp_manager;
struct tcp_stream;
/*----------------------------------------------------------------------------*/
void
AttachStreamSocket(struct mtcp_manager *mtcp, socket_map_t socket,
		struct tcp_stream *stream);
/*----------------------------------------------------------------------------*/
socket_map_t
AllocateSocket(mctx_t mctx, int socktype, int need_lock);
/*----------------------------------------------------------------------------*/
void
FreeSocket(mctx_t mctx, int sockid, int need_lock);
/*----------------------------------------------------------------------------*/
socket_map_t
GetSocket(mctx_t mctx, int sockid);
/*----------------------------------------------------------------------------*/
struct tcp_listener
{
	int sockid;
	socket_map_t socket;

	int backlog;
	int closed; /* Protected by accept_lock, including shutdown wakeups. */
	stream_queue_t acceptq;
	/* Engine-owned membership, including accepted streams until detach. */
	TAILQ_HEAD(, tcp_stream) streams;

	pthread_mutex_t accept_lock;
	pthread_cond_t accept_cond;

	TAILQ_ENTRY(tcp_listener) he_link;	/* hash table entry link */
};
/*----------------------------------------------------------------------------*/

#endif /* SOCKET_H */
