#define _GNU_SOURCE
/* Real receive ring, TCP payload handler, read readiness and mtcp_recv;
 * packet input is simulated. */
#include <assert.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "mtcp.h"
#include "tcp_stream.h"
#include "tcp_in.h"
#include "tcp_out.h"
#include "timer.h"
#include "eventpoll.h"
#include "pipe.h"
#include "tcp_rb_frag_queue.h"
#include "debug.h"

struct mtcp_config CONFIG;
static struct mtcp_manager manager;
static int engine_events, shadow_events, engine_rdhup, shadow_rdhup;
struct test_pool { size_t size; };

mem_pool_t MPCreate(char *name, int size, size_t total)
{
	struct test_pool *pool = malloc(sizeof(*pool));
	(void)name; (void)total;
	assert(pool);
	pool->size = size;
	return (mem_pool_t)pool;
}
void *MPAllocateChunk(mem_pool_t p)
{ return calloc(1, ((struct test_pool *)p)->size); }
void MPFreeChunk(mem_pool_t p, void *chunk) { (void)p; free(chunk); }
void MPDestroy(mem_pool_t p) { free(p); }
mtcp_manager_t GetMTCPManager(mctx_t ctx) { (void)ctx; return &manager; }
int PipeRead(mctx_t ctx, int id, char *buf, int len)
{ (void)ctx; (void)id; (void)buf; (void)len; abort(); }
int StreamEnqueue(stream_queue_t q, tcp_stream *s)
{ (void)q; (void)s; abort(); }
int AddEpollEvent(mtcp_manager_t m, struct mtcp_epoll *ep, int q,
		socket_map_t socket, uint32_t event)
{
	(void)m; (void)ep; (void)socket;
	assert(event && !(event & ~(MTCP_EPOLLIN | MTCP_EPOLLRDHUP)));
	if (q == MTCP_EVENT_QUEUE) {
		if (event & MTCP_EPOLLIN) engine_events++;
		if (event & MTCP_EPOLLRDHUP) engine_rdhup++;
	} else if (q == USR_SHADOW_EVENT_QUEUE) {
		if (event & MTCP_EPOLLIN) shadow_events++;
		if (event & MTCP_EPOLLRDHUP) shadow_rdhup++;
	} else {
		abort();
	}
	return 0;
}
int AddEpollEventLocked(mtcp_manager_t m, struct mtcp_epoll *ep, int q,
		socket_map_t socket, uint32_t event)
{ return AddEpollEvent(m, ep, q, socket, event); }
int AddEpollStreamEvent(mtcp_manager_t m, socket_map_t socket,
		uintptr_t stream_identity, uint64_t generation, uint32_t event)
{
	(void)stream_identity; (void)generation;
	if (!(socket->epoll & event))
		return 0;
	AddEpollEvent(m, NULL, MTCP_EVENT_QUEUE, socket, event);
	return 1;
}
void AddEpollStreamCloseEvent(mtcp_manager_t m, socket_map_t socket,
		uintptr_t stream_identity, uint64_t generation, int peer_finished)
{
	(void)stream_identity; (void)generation; (void)peer_finished;
	uint32_t events = socket->epoll & (MTCP_EPOLLIN | MTCP_EPOLLRDHUP);
	if (events)
		AddEpollEvent(m, NULL, MTCP_EVENT_QUEUE, socket, events);
}
void RaiseErrorEvent(mtcp_manager_t m, tcp_stream *s) { (void)m; (void)s; abort(); }
void DestroyUnacceptedTCPStream(mtcp_manager_t m, tcp_stream *s)
{ (void)m; (void)s; abort(); }
void EnqueueACK(mtcp_manager_t m, tcp_stream *s, uint32_t t, uint8_t opt)
{ (void)m; (void)s; (void)t; (void)opt; }
void AddtoControlList(mtcp_manager_t m, tcp_stream *s, uint32_t t)
{ (void)m; (void)s; (void)t; }
void AddtoTimewaitList(mtcp_manager_t m, tcp_stream *s, uint32_t t)
{ (void)m; (void)s; (void)t; }
static void ProcessACK(mtcp_manager_t m, tcp_stream *s, uint32_t t,
		struct tcphdr *tcp, uint32_t seq, uint32_t ack, uint16_t wnd, int len)
{ (void)m; (void)s; (void)t; (void)tcp; (void)seq; (void)ack; (void)wnd; (void)len; abort(); }

/* Include the implementation so the test can release its manager and pools. */
#include "../mtcp/tcp_ring_buffer.c"
#include "read-event.inc"
#include "receive.inc"
#include "handler.inc"
#include "read.inc"
#include "pending.inc"

int main(void)
{
	struct mtcp_thread_context ctx = {0};
	struct socket_map socket = {0};
	struct tcp_recv_vars rcv = {0};
	struct tcp_send_vars snd = {0}, other_snd = {0};
	struct tcp_recv_vars other_rcv = {0};
	tcp_stream stream = {0}, other = {0};
	struct tcphdr peer = {0};
	struct iovec iov[2];
	struct fragment_ctx *frag;
	rb_manager_t rbm;
	char result[16] = {0};

	CONFIG.max_concurrency = 1;
	manager.ctx = &ctx;
	manager.smap = &socket;
	rbm = manager.rbm_rcv = RBManagerCreate(&manager, 64, 16);
	assert(rbm);
	socket.socktype = MTCP_SOCK_STREAM;
	socket.opts = MTCP_NONBLOCK;
	socket.epoll = MTCP_EPOLLIN;
	socket.stream = &stream;
	stream.socket = &socket;
	stream.rcvvar = &rcv;
	stream.sndvar = &snd;
	stream.state = TCP_ST_FIN_WAIT_1;
	stream.rcv_nxt = 1000;
	rcv.irs = 999;
	rcv.rcv_wnd = 64;
	assert(pthread_spin_init(&rcv.read_lock, PTHREAD_PROCESS_PRIVATE) == 0);

	assert(ProcessTCPPayload(&manager, &stream, 1,
			(uint8_t *)"response", 1000, 8) == TRUE);
	assert(engine_events == 1 && rcv.rcvbuf->merged_len == 8);
	assert(mtcp_recv(NULL, 0, result, 3, 0) == 3);
	assert(!memcmp(result, "res", 3) && shadow_events == 1);
	assert(mtcp_recv(NULL, 0, result, 5, MSG_PEEK) == 5);
	assert(!memcmp(result, "ponse", 5) && rcv.rcvbuf->merged_len == 5);
	iov[0].iov_base = result;
	iov[0].iov_len = 2;
	iov[1].iov_base = result + 2;
	iov[1].iov_len = 3;
	assert(mtcp_readv(NULL, 0, iov, 2) == 5);
	assert(!memcmp(result, "ponse", 5));
	errno = 0;
	assert(mtcp_recv(NULL, 0, result, sizeof(result), 0) == -1 && errno == EAGAIN);

	stream.state = TCP_ST_FIN_WAIT_2;
	socket.epoll |= MTCP_EPOLLRDHUP;
	peer.ack = peer.fin = 1;
	Handle_TCP_ST_FIN_WAIT_2(&manager, 2, &stream, &peer, 1008, 0,
			(uint8_t *)"tail", 4, 4096);
	assert(engine_events == 3 && engine_rdhup == 1);
	assert(stream.state == TCP_ST_TIME_WAIT && stream.rcv_nxt == 1013);
	iov[0].iov_len = 2;
	iov[1].iov_len = 2;
	/* Draining payload after FIN must not invent another edge. */
	socket.epoll |= MTCP_EPOLLET;
	int before = shadow_events;
	assert(mtcp_recv(NULL, 0, result, sizeof(result), 0) == 4);
	assert(shadow_events == before);
	assert(!memcmp(result, "tail", 4));
	assert(mtcp_recv(NULL, 0, result, sizeof(result), 0) == 0);
	assert(mtcp_readv(NULL, 0, iov, 2) == 0);
	socket.epoll &= ~MTCP_EPOLLET;
	assert(RaisePendingStreamEvents(&manager, NULL, &socket) == 0);
	assert(shadow_rdhup == 1 && shadow_events >= 2);

	/* A separate full-close stream still consumes data without a reader. */
	other.state = TCP_ST_FIN_WAIT_2;
	other.rcvvar = &other_rcv;
	other.sndvar = &other_snd;
	other.rcv_nxt = 2000;
	other_rcv.irs = 1999;
	other_rcv.rcv_wnd = 64;
	assert(pthread_spin_init(&other_rcv.read_lock, PTHREAD_PROCESS_PRIVATE) == 0);
	__atomic_store_n(&other.closed, TRUE, __ATOMIC_RELEASE);
	assert(ProcessTCPPayload(&manager, &other, 3,
			(uint8_t *)"discard", 2000, 7) == TRUE);
	assert(engine_events == 3 && other_rcv.rcvbuf->merged_len == 0);
	assert(other.rcv_nxt == 2007);
	RBFree(rbm, other_rcv.rcvbuf);
	pthread_spin_destroy(&other_rcv.read_lock);

	/* A peer FIN before local close reports both readable EOF and RDHUP. */
	other.state = TCP_ST_ESTABLISHED;
	__atomic_store_n(&other.closed, FALSE, __ATOMIC_RELEASE);
	other.rcv_nxt = 3000;
	other.socket = &socket;
	Handle_TCP_ST_ESTABLISHED(&manager, 4, &other, &peer, 3000, 0, NULL, 0, 4096);
	assert(other.state == TCP_ST_CLOSE_WAIT && other.rcv_nxt == 3001);
	assert(engine_events == 4 && engine_rdhup == 2);

	RBFree(rbm, rcv.rcvbuf);
	while ((frag = RBFragDequeue(rbm->free_fragq)))
		MPFreeChunk(rbm->frag_mp, frag);
	while ((frag = RBFragDequeue(rbm->free_fragq_int)))
		MPFreeChunk(rbm->frag_mp, frag);
	DestroyRBFragQueue(rbm->free_fragq);
	DestroyRBFragQueue(rbm->free_fragq_int);
	MPDestroy(rbm->mp);
	MPDestroy(rbm->frag_mp);
	free(rbm);
	pthread_spin_destroy(&rcv.read_lock);
	puts("PASS simulated FIN_WAIT response, native reads, peer EOF and readiness");
	return 0;
}
