#include "mtcp.h"
#include "socket.h"
#include "tcp_stream.h"
#include "debug.h"

/*---------------------------------------------------------------------------*/
socket_map_t
AllocateSocket(mctx_t mctx, int socktype, int need_lock)
{
	mtcp_manager_t mtcp = g_mtcp[mctx->cpu];
	socket_map_t socket = NULL;
	int epoll_locked = FALSE;

	if (need_lock)
		pthread_mutex_lock(&mtcp->ctx->smap_lock);

	while (socket == NULL) {
		socket = TAILQ_FIRST(&mtcp->free_smap);
		if (!socket) {
			if (need_lock)
				pthread_mutex_unlock(&mtcp->ctx->smap_lock);

			TRACE_ERROR("The concurrent sockets are at maximum.\n");
			return NULL;
		}

		TAILQ_REMOVE(&mtcp->free_smap, socket, free_smap_link);

		/* if there is not invalidated events, insert the socket to the end */
		/* and find another socket in the free smap list */
		if (socket->events) {
			TRACE_INFO("There are still not invalidate events remaining.\n");
			TRACE_DBG("There are still not invalidate events remaining.\n");
			TAILQ_INSERT_TAIL(&mtcp->free_smap, socket, free_smap_link);
			socket = NULL;
		}
	}

	if (need_lock)
		pthread_mutex_unlock(&mtcp->ctx->smap_lock);

	if (mtcp->ep) {
		pthread_mutex_lock(&mtcp->epoll_lock);
		epoll_locked = TRUE;
	}
	socket->socktype = socktype;
	socket->generation++;
	socket->opts = 0;
	socket->stream = NULL;
	socket->epoll = 0;
	socket->events = 0;
	socket->fin_events = 0;
	/* A stale queue entry keeps its slot until consumed, even after reuse. */
	memset(&socket->ep_data, 0, sizeof(mtcp_epoll_data_t));
	if (epoll_locked)
		pthread_mutex_unlock(&mtcp->epoll_lock);

	/*
	 * reset a few fields (needed for client socket)
	 * addr = INADDR_ANY, port = INPORT_ANY
	 */
	memset(&socket->saddr, 0, sizeof(struct sockaddr_in));

	return socket;
}
/*---------------------------------------------------------------------------*/
void
AttachStreamSocket(mtcp_manager_t mtcp, socket_map_t socket, tcp_stream *stream)
{
	int epoll_locked = FALSE;

	if (mtcp->ep) {
		pthread_mutex_lock(&mtcp->epoll_lock);
		epoll_locked = TRUE;
	}
	socket->stream = stream;
	stream->socket_generation = socket->generation;
	/* From here until its close or abort is consumed, only the application
	 * may end the stream's lifetime. */
	__atomic_store_n(&stream->app_owned, TRUE, __ATOMIC_RELEASE);
	__atomic_store_n(&stream->socket, socket, __ATOMIC_RELEASE);
	if (epoll_locked)
		pthread_mutex_unlock(&mtcp->epoll_lock);
}
/*---------------------------------------------------------------------------*/
void
FreeSocket(mctx_t mctx, int sockid, int need_lock)
{
	mtcp_manager_t mtcp = g_mtcp[mctx->cpu];
	socket_map_t socket = &mtcp->smap[sockid];
	int epoll_locked = FALSE;

	if (socket->socktype == MTCP_SOCK_UNUSED) {
		return;
	}

	if (mtcp->ep) {
		pthread_mutex_lock(&mtcp->epoll_lock);
		epoll_locked = TRUE;
	}
	socket->socktype = MTCP_SOCK_UNUSED;
	socket->epoll = MTCP_EPOLLNONE;
	socket->events = 0;
	socket->fin_events = 0;
	socket->stream = NULL;
	if (epoll_locked)
		pthread_mutex_unlock(&mtcp->epoll_lock);

	if (need_lock)
		pthread_mutex_lock(&mtcp->ctx->smap_lock);

	/* insert into free stream map */
	TAILQ_INSERT_TAIL(&mtcp->free_smap, socket, free_smap_link);

	if (need_lock)
		pthread_mutex_unlock(&mtcp->ctx->smap_lock);
}
/*---------------------------------------------------------------------------*/
socket_map_t
GetSocket(mctx_t mctx, int sockid)
{
	if (sockid < 0 || sockid >= CONFIG.max_concurrency) {
		errno = EBADF;
		return NULL;
	}

	return &g_mtcp[mctx->cpu]->smap[sockid];
}
