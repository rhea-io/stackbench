#define _GNU_SOURCE
/* Production epoll queues and FIN handlers; packet delivery is simulated. */
#include <assert.h>
#include <sched.h>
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

#define NSOCK 8
struct mtcp_config CONFIG;
struct mtcp_manager *g_mtcp[MAX_CPUS];
static struct mtcp_manager manager;
static struct mtcp_thread_context engine;
static struct mtcp_context app;
static struct socket_map sockets[NSOCK];
static tcp_stream streams[NSOCK];
static struct tcp_send_vars send_vars[NSOCK];
static struct tcp_recv_vars recv_vars[NSOCK];
static int use_native_payload;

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
int StreamQueueIsEmpty(stream_queue_t q) { (void)q; abort(); }
int StreamEnqueue(stream_queue_t q, tcp_stream *s) { (void)q; (void)s; return 0; }
static int CloseListeningSocket(mctx_t m, int id) { (void)m; (void)id; abort(); }
void AddtoControlList(mtcp_manager_t m, tcp_stream *s, uint32_t t)
{ (void)m; (void)s; (void)t; }
void AddtoTimewaitList(mtcp_manager_t m, tcp_stream *s, uint32_t t)
{ (void)m; (void)s; (void)t; }
void RemoveFromRTOList(mtcp_manager_t m, tcp_stream *s)
{ (void)m; (void)s; abort(); }
void EnqueueACK(mtcp_manager_t m, tcp_stream *s, uint32_t t, uint8_t o)
{ (void)m; (void)s; (void)t; (void)o; }
void DestroyUnacceptedTCPStream(mtcp_manager_t m, tcp_stream *s)
{ (void)m; (void)s; abort(); }
static void ProcessACK(mtcp_manager_t m, tcp_stream *s, uint32_t t,
		struct tcphdr *tcp, uint32_t seq, uint32_t ack, uint16_t wnd, int len)
{ (void)m; (void)s; (void)t; (void)tcp; (void)seq; (void)ack; (void)wnd; (void)len; abort(); }

#include "../mtcp/tcp_ring_buffer.c"
#include "read-event.inc"
#define ProcessTCPPayload NativeProcessTCPPayload
#include "receive.inc"
#undef ProcessTCPPayload

/* Most cases simulate buffered payload; the reuse race uses the real handler. */
static int ProcessTCPPayload(mtcp_manager_t m, tcp_stream *s, uint32_t t,
		uint8_t *data, uint32_t seq, int len)
{
	if (use_native_payload)
		return NativeProcessTCPPayload(m, s, t, data, seq, len);
	(void)t; (void)data;
	assert(seq == s->rcv_nxt && len > 0);
	s->rcv_nxt += len;
	RaiseReadEvent(m, s);
	return TRUE;
}
#include "fin-handler.inc"
#include "flush.inc"
#include "close.inc"

/* Pause after the producer has copied its identity and before queue locking. */
static pthread_mutex_t gate_lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t gate_cond = PTHREAD_COND_INITIALIZER;
static int gate_enabled, gate_reached;
static uint32_t gate_event;

static void pause_producer(uint32_t event)
{
	pthread_mutex_lock(&gate_lock);
	if (gate_enabled && gate_event == event) {
		gate_reached = 1;
		pthread_cond_signal(&gate_cond);
		while (gate_enabled)
			pthread_cond_wait(&gate_cond, &gate_lock);
	}
	pthread_mutex_unlock(&gate_lock);
}

int __real_AddEpollStreamEvent(mtcp_manager_t, socket_map_t,
		uintptr_t, uint64_t, uint32_t);
int __wrap_AddEpollStreamEvent(mtcp_manager_t m, socket_map_t socket,
		uintptr_t stream_identity, uint64_t generation, uint32_t event)
{
	pause_producer(event);
	return __real_AddEpollStreamEvent(m, socket, stream_identity, generation, event);
}

void __real_AddEpollStreamCloseEvent(mtcp_manager_t, socket_map_t,
		uintptr_t, uint64_t, uint32_t);
void __wrap_AddEpollStreamCloseEvent(mtcp_manager_t m, socket_map_t socket,
		uintptr_t stream_identity, uint64_t generation, uint32_t events)
{
	pause_producer(0);
	__real_AddEpollStreamCloseEvent(m, socket, stream_identity, generation, events);
}

static void arm_gate(uint32_t event)
{
	pthread_mutex_lock(&gate_lock);
	gate_enabled = 1;
	gate_reached = 0;
	gate_event = event;
	pthread_mutex_unlock(&gate_lock);
}

static void wait_for_gate(void)
{
	pthread_mutex_lock(&gate_lock);
	while (!gate_reached)
		pthread_cond_wait(&gate_cond, &gate_lock);
	pthread_mutex_unlock(&gate_lock);
}

static void release_gate(void)
{
	pthread_mutex_lock(&gate_lock);
	gate_enabled = 0;
	pthread_cond_signal(&gate_cond);
	pthread_mutex_unlock(&gate_lock);
}

static void register_stream(int epid, int id, uint32_t mask, uint64_t data)
{
	struct mtcp_epoll_event ev = { .events = mask, .data.u64 = data };
	assert(mtcp_epoll_ctl(&app, epid, MTCP_EPOLL_CTL_ADD, id, &ev) == 0);
}

static void modify_stream(int epid, int id, uint32_t mask, uint64_t data)
{
	struct mtcp_epoll_event ev = { .events = mask, .data.u64 = data };
	assert(mtcp_epoll_ctl(&app, epid, MTCP_EPOLL_CTL_MOD, id, &ev) == 0);
}

static void fin(int id, int payload)
{
	struct tcphdr tcp = {0};
	char bytes[] = "abc";
	tcp.fin = tcp.ack = 1;
	if (streams[id].state == TCP_ST_FIN_WAIT_1) {
		Handle_TCP_ST_FIN_WAIT_1(&manager, 1, &streams[id], &tcp,
				streams[id].rcv_nxt, 0, (uint8_t *)bytes, payload, 0);
		assert(streams[id].state == TCP_ST_CLOSING);
	} else if (streams[id].state == TCP_ST_FIN_WAIT_2) {
		Handle_TCP_ST_FIN_WAIT_2(&manager, 1, &streams[id], &tcp,
				streams[id].rcv_nxt, 0, (uint8_t *)bytes, payload, 0);
		assert(streams[id].state == TCP_ST_TIME_WAIT);
	} else {
		Handle_TCP_ST_ESTABLISHED(&manager, 1, &streams[id], &tcp,
				streams[id].rcv_nxt, 0, (uint8_t *)bytes, payload, 0);
		assert(streams[id].state == TCP_ST_CLOSE_WAIT);
	}
}

static void expect_one(int epid, uint64_t data, uint32_t mask)
{
	struct mtcp_epoll_event ev = {0};
	assert(mtcp_epoll_wait(&app, epid, &ev, 1, 0) == 1);
	assert(ev.data.u64 == data && ev.events == mask);
}

static void expect_empty(int epid)
{
	struct mtcp_epoll_event ev = {0};
	assert(mtcp_epoll_wait(&app, epid, &ev, 1, 0) == 0);
}

struct wait_result {
	int epid;
	int count;
	struct mtcp_epoll_event event;
};

static void *wait_for_event(void *arg)
{
	struct wait_result *result = arg;
	result->count = mtcp_epoll_wait(&app, result->epid, &result->event, 1, 3000);
	return NULL;
}

static void wait_until_blocked(struct mtcp_epoll *ep)
{
	int i;
	for (i = 0; i < 1000000; i++) {
		int waiting;
		pthread_mutex_lock(&manager.epoll_lock);
		waiting = ep->waiting;
		pthread_mutex_unlock(&manager.epoll_lock);
		if (waiting)
			return;
		sched_yield();
	}
	assert(!"waiter did not block");
}

static socket_map_t new_stream_socket(tcp_stream *stream, int id)
{
	socket_map_t socket = &sockets[id];
	memset(stream, 0, sizeof(*stream));
	memset(&send_vars[id], 0, sizeof(send_vars[id]));
	memset(&recv_vars[id], 0, sizeof(recv_vars[id]));
	stream->state = TCP_ST_ESTABLISHED;
	stream->sndvar = &send_vars[id];
	stream->rcvvar = &recv_vars[id];
	stream->rcv_nxt = 100 * id;
	AttachStreamSocket(&manager, socket, stream);
	return socket;
}

static void *produce_fin(void *arg)
{
	fin(*(int *)arg, 0);
	return NULL;
}

static void *produce_close(void *arg)
{
	RaiseCloseEvent(&manager, arg);
	return NULL;
}

struct notification {
	tcp_stream *stream;
	uint32_t event;
};

static void *produce_notification(void *arg)
{
	struct notification *n = arg;
	if (n->event == MTCP_EPOLLIN)
		RaiseReadEvent(&manager, n->stream);
	else if (n->event == MTCP_EPOLLOUT)
		RaiseWriteEvent(&manager, n->stream);
	else {
		assert(n->event == MTCP_EPOLLERR);
		RaiseErrorEvent(&manager, n->stream);
	}
	return NULL;
}

static void *produce_data_fin(void *arg)
{
	tcp_stream *stream = arg;
	struct tcphdr tcp = {0};
	uint8_t payload[] = "abc";

	tcp.fin = tcp.ack = 1;
	Handle_TCP_ST_ESTABLISHED(&manager, 1, stream, &tcp,
			stream->rcv_nxt, 0, payload, 3, 0);
	return NULL;
}

static void test_registration_race(int epid, int modify)
{
	const uint32_t both = MTCP_EPOLLIN | MTCP_EPOLLRDHUP;
	socket_map_t socket = AllocateSocket(&app, MTCP_SOCK_STREAM, FALSE);
	pthread_t producer;
	int id = socket->id;

	new_stream_socket(&streams[id], id);
	if (modify)
		register_stream(epid, id, MTCP_EPOLLET, 900 + id);
	arm_gate(0);
	assert(pthread_create(&producer, NULL, produce_fin, &id) == 0);
	wait_for_gate();
	if (modify)
		modify_stream(epid, id, MTCP_EPOLLET | both, 900 + id);
	else
		register_stream(epid, id, MTCP_EPOLLET | both, 900 + id);
	/* FIN is visible while its engine producer is still paused. */
	expect_one(epid, 900 + id, both);
	expect_empty(epid);
	release_gate();
	assert(pthread_join(producer, NULL) == 0);
	FlushEpollEvents(&manager, 6);
	expect_empty(epid);
	FreeSocket(&app, id, FALSE);
}

static void test_close_reuse(int epid, int same_address)
{
	const uint32_t both = MTCP_EPOLLIN | MTCP_EPOLLRDHUP;
	socket_map_t socket = AllocateSocket(&app, MTCP_SOCK_STREAM, FALSE);
	socket_map_t spare;
	tcp_stream *old = calloc(1, sizeof(*old));
	tcp_stream *replacement;
	pthread_t producer;
	int id = socket->id;

	assert(old);
	new_stream_socket(old, id);
	old->state = TCP_ST_CLOSE_WAIT;
	register_stream(epid, id, MTCP_EPOLLET | both, 1000 + id);
	expect_one(epid, 1000 + id, both);
	arm_gate(0);
	assert(pthread_create(&producer, NULL, produce_close, old) == 0);
	wait_for_gate();
	/* Use ordinary production close, then recycle the exact descriptor. */
	assert(mtcp_close(&app, id) == 0);
	if (!same_address)
		free(old);
	spare = AllocateSocket(&app, MTCP_SOCK_STREAM, FALSE);
	assert(spare && spare->id != id);
	socket = AllocateSocket(&app, MTCP_SOCK_STREAM, FALSE);
	assert(socket && socket->id == id);
	replacement = same_address ? old : calloc(1, sizeof(*replacement));
	assert(replacement);
	new_stream_socket(replacement, id);
	register_stream(epid, id, MTCP_EPOLLET | both, 1100 + id);
	release_gate();
	assert(pthread_join(producer, NULL) == 0);
	FlushEpollEvents(&manager, 7);
	expect_empty(epid);
	/* A FIN belonging to the replacement still produces an event. */
	atomic_store_explicit(&replacement->state, TCP_ST_CLOSE_WAIT, memory_order_release);
	RaiseCloseEvent(&manager, replacement);
	FlushEpollEvents(&manager, 8);
	expect_one(epid, 1100 + id, both);
	expect_empty(epid);
	FreeSocket(&app, id, FALSE);
	FreeSocket(&app, spare->id, FALSE);
	free(replacement);
}

static void test_notification_reuse(int epid, uint32_t event, int same_address)
{
	const uint32_t interest = MTCP_EPOLLIN | MTCP_EPOLLOUT | MTCP_EPOLLRDHUP;
	socket_map_t socket = AllocateSocket(&app, MTCP_SOCK_STREAM, FALSE);
	socket_map_t spare;
	tcp_stream *old = calloc(1, sizeof(*old));
	tcp_stream *replacement;
	struct notification n = { .stream = old, .event = event };
	pthread_t producer;
	int id = socket->id;

	assert(old);
	new_stream_socket(old, id);
	register_stream(epid, id, MTCP_EPOLLET | interest, 1700 + id);
	expect_one(epid, 1700 + id, MTCP_EPOLLOUT);
	arm_gate(event);
	assert(pthread_create(&producer, NULL, produce_notification, &n) == 0);
	wait_for_gate();
	assert(mtcp_close(&app, id) == 0);
	/* The publisher must not dereference the retired stream after the gate. */
	if (!same_address)
		free(old);
	spare = AllocateSocket(&app, MTCP_SOCK_STREAM, FALSE);
	assert(spare && spare->id != id);
	socket = AllocateSocket(&app, MTCP_SOCK_STREAM, FALSE);
	assert(socket && socket->id == id);
	replacement = same_address ? old : calloc(1, sizeof(*replacement));
	assert(replacement);
	new_stream_socket(replacement, id);
	register_stream(epid, id, MTCP_EPOLLET | interest, 1800 + id);
	expect_one(epid, 1800 + id, MTCP_EPOLLOUT);
	release_gate();
	assert(pthread_join(producer, NULL) == 0);
	FlushEpollEvents(&manager, 10);
	expect_empty(epid);

	/* The same notification from the replacement remains deliverable. */
	n.stream = replacement;
	produce_notification(&n);
	FlushEpollEvents(&manager, 11);
	expect_one(epid, 1800 + id, event);
	expect_empty(epid);
	FreeSocket(&app, id, FALSE);
	FreeSocket(&app, spare->id, FALSE);
	free(replacement);
}

static void test_data_fin_reuse(int epid)
{
	const uint32_t both = MTCP_EPOLLIN | MTCP_EPOLLRDHUP;
	socket_map_t socket = AllocateSocket(&app, MTCP_SOCK_STREAM, FALSE);
	socket_map_t spare;
	tcp_stream *old = calloc(1, sizeof(*old));
	tcp_stream *replacement = calloc(1, sizeof(*replacement));
	struct tcp_recv_vars old_recv = {0};
	struct tcp_send_vars old_send = {0};
	struct fragment_ctx *frag;
	rb_manager_t rbm;
	pthread_t producer;
	int id = socket->id;

	assert(old && replacement);
	new_stream_socket(old, id);
	old->rcvvar = &old_recv;
	old->sndvar = &old_send;
	old_recv.irs = old->rcv_nxt - 1;
	old_recv.rcv_wnd = 64;
	assert(pthread_spin_init(&old_recv.read_lock, PTHREAD_PROCESS_PRIVATE) == 0);
	rbm = manager.rbm_rcv = RBManagerCreate(&manager, 64, 16);
	assert(rbm);
	register_stream(epid, id, MTCP_EPOLLET | both, 1900 + id);
	use_native_payload = 1;
	arm_gate(MTCP_EPOLLIN);
	assert(pthread_create(&producer, NULL, produce_data_fin, old) == 0);
	wait_for_gate();
	assert(old_recv.rcvbuf && old_recv.rcvbuf->merged_len == 3);
	assert(mtcp_close(&app, id) == 0);
	spare = AllocateSocket(&app, MTCP_SOCK_STREAM, FALSE);
	assert(spare && spare->id != id);
	socket = AllocateSocket(&app, MTCP_SOCK_STREAM, FALSE);
	assert(socket && socket->id == id);
	new_stream_socket(replacement, id);
	register_stream(epid, id, MTCP_EPOLLET | both, 2000 + id);
	release_gate();
	assert(pthread_join(producer, NULL) == 0);
	use_native_payload = 0;
	assert(old->state == TCP_ST_CLOSE_WAIT);
	FlushEpollEvents(&manager, 12);
	expect_empty(epid);
	RaiseReadEvent(&manager, replacement);
	FlushEpollEvents(&manager, 13);
	expect_one(epid, 2000 + id, MTCP_EPOLLIN);
	expect_empty(epid);

	FreeSocket(&app, id, FALSE);
	FreeSocket(&app, spare->id, FALSE);
	RBFree(rbm, old_recv.rcvbuf);
	while ((frag = RBFragDequeue(rbm->free_fragq)))
		MPFreeChunk(rbm->frag_mp, frag);
	while ((frag = RBFragDequeue(rbm->free_fragq_int)))
		MPFreeChunk(rbm->frag_mp, frag);
	DestroyRBFragQueue(rbm->free_fragq);
	DestroyRBFragQueue(rbm->free_fragq_int);
	MPDestroy(rbm->mp);
	MPDestroy(rbm->frag_mp);
	free(rbm);
	manager.rbm_rcv = NULL;
	pthread_spin_destroy(&old_recv.read_lock);
	free(old);
	free(replacement);
}

static void test_mod_promotion(int epid, int edge, int blocked)
{
	const uint32_t both = MTCP_EPOLLIN | MTCP_EPOLLRDHUP;
	const uint32_t all = both | MTCP_EPOLLOUT;
	socket_map_t socket = AllocateSocket(&app, MTCP_SOCK_STREAM, FALSE);
	struct mtcp_epoll *ep = manager.ep;
	struct wait_result result = { .epid = epid };
	pthread_t waiter;
	int id = socket->id;

	new_stream_socket(&streams[id], id);
	register_stream(epid, id, MTCP_EPOLLET | MTCP_EPOLLOUT, 1200 + id);
	expect_one(epid, 1200 + id, MTCP_EPOLLOUT);
	/* This OUT is in the real engine queue, not yet flushed. */
	AddEpollEvent(&manager, ep, MTCP_EVENT_QUEUE, socket, MTCP_EPOLLOUT);
	fin(id, 0);
	assert(ep->mtcp_queue->num_events == 1);
	if (blocked) {
		assert(pthread_create(&waiter, NULL, wait_for_event, &result) == 0);
		wait_until_blocked(ep);
	}
	modify_stream(epid, id, (edge ? MTCP_EPOLLET : 0) | all, 1300 + id);
	if (blocked) {
		assert(pthread_join(waiter, NULL) == 0);
		assert(result.count == 1 && result.event.data.u64 == (uint64_t)(1300 + id) &&
				result.event.events == all);
	} else {
		expect_one(epid, 1300 + id, all);
	}
	if (!edge)
		expect_one(epid, 1300 + id, all);
	assert(mtcp_epoll_ctl(&app, epid, MTCP_EPOLL_CTL_DEL, id, NULL) == 0);
	FlushEpollEvents(&manager, 9);
	expect_empty(epid);
	FreeSocket(&app, id, FALSE);
}

static void test_visible_bookkeeping(int epid)
{
	struct mtcp_epoll *ep = manager.ep;
	socket_map_t first = AllocateSocket(&app, MTCP_SOCK_STREAM, FALSE);
	socket_map_t second = AllocateSocket(&app, MTCP_SOCK_STREAM, FALSE);
	struct mtcp_epoll_event ev;
	unsigned seen = 0;
	int i;

	assert(first && second);
	new_stream_socket(&streams[first->id], first->id);
	new_stream_socket(&streams[second->id], second->id);
	register_stream(epid, first->id, MTCP_EPOLLET | MTCP_EPOLLOUT, 1401);
	expect_one(epid, 1401, MTCP_EPOLLOUT);
	register_stream(epid, second->id, MTCP_EPOLLET | MTCP_EPOLLOUT, 1402);
	expect_one(epid, 1402, MTCP_EPOLLOUT);
	AddEpollEvent(&manager, ep, MTCP_EVENT_QUEUE, first, MTCP_EPOLLOUT);
	AddEpollEvent(&manager, ep, MTCP_EVENT_QUEUE, second, MTCP_EPOLLOUT);
	/* MOD of an already-pending OUT must expose it even without a new bit. */
	modify_stream(epid, second->id, MTCP_EPOLLET | MTCP_EPOLLOUT, 1502);
	assert(ep->app_visible_mtcp == 1 && ep->mtcp_queue->num_events == 2);
	for (i = 0; i < 2; i++) {
		assert(mtcp_epoll_wait(&app, epid, &ev, 1, 0) == 1);
		assert(ev.events == MTCP_EPOLLOUT);
		if (ev.data.u64 == 1401) {
			assert(!(seen & 1));
			seen |= 1;
		} else {
			assert(ev.data.u64 == 1502 && !(seen & 2));
			seen |= 2;
		}
	}
	assert(seen == 3 && ep->app_visible_mtcp == 0);
	expect_empty(epid);

	/* Engine flushing must transfer visibility bookkeeping to the user queue. */
	AddEpollEvent(&manager, ep, MTCP_EVENT_QUEUE, first, MTCP_EPOLLOUT);
	modify_stream(epid, first->id, MTCP_EPOLLET | MTCP_EPOLLOUT, 1601);
	assert(ep->app_visible_mtcp == 1);
	FlushEpollEvents(&manager, 9);
	assert(ep->app_visible_mtcp == 0);
	expect_one(epid, 1601, MTCP_EPOLLOUT);
	expect_empty(epid);

	/* Deleting an app-visible entry must let wait retire it as invalid. */
	AddEpollEvent(&manager, ep, MTCP_EVENT_QUEUE, second, MTCP_EPOLLOUT);
	modify_stream(epid, second->id, MTCP_EPOLLET | MTCP_EPOLLOUT, 1602);
	assert(mtcp_epoll_ctl(&app, epid, MTCP_EPOLL_CTL_DEL, second->id, NULL) == 0);
	expect_empty(epid);
	assert(ep->app_visible_mtcp == 0);
	FreeSocket(&app, first->id, FALSE);
	FreeSocket(&app, second->id, FALSE);
}

int main(void)
{
	const uint32_t both = MTCP_EPOLLIN | MTCP_EPOLLRDHUP;
	/* After our FIN too (CLOSING, TIME_WAIT), both directions are closed. */
	const uint32_t ended = both | MTCP_EPOLLHUP;
	const uint32_t et = MTCP_EPOLLET;
	struct mtcp_epoll *ep;
	struct mtcp_epoll_event ev, batch[4];
	struct socket_map *socket;
	struct wait_result result = {0};
	pthread_t waiter;
	unsigned seen;
	char byte;
	int pipes[2];
	int epid, i;

	CONFIG.max_concurrency = NSOCK;
	manager.ctx = &engine;
	manager.smap = sockets;
	g_mtcp[0] = &manager;
	TAILQ_INIT(&manager.free_smap);
	for (i = 0; i < NSOCK; i++) {
		sockets[i].id = i;
		TAILQ_INSERT_TAIL(&manager.free_smap, &sockets[i], free_smap_link);
	}
	epid = mtcp_epoll_create(&app, 2);
	assert(epid == 0);
	ep = manager.ep;
	assert(ep->mtcp_queue->size == 2 && ep->usr_queue->size == 2);
	for (i = 1; i <= 6; i++) {
		socket = AllocateSocket(&app, MTCP_SOCK_STREAM, FALSE);
		assert(socket && socket->id == i);
		streams[i].state = TCP_ST_ESTABLISHED;
		streams[i].socket = socket;
		streams[i].socket_generation = socket->generation;
		streams[i].sndvar = &send_vars[i];
		streams[i].rcvvar = &recv_vars[i];
		streams[i].rcv_nxt = 100 * i;
		socket->stream = &streams[i];
	}
	register_stream(epid, 1, et | both, 101);
	register_stream(epid, 2, et | both, 102);
	register_stream(epid, 3, et | MTCP_EPOLLIN, 103);
	register_stream(epid, 4, et | MTCP_EPOLLRDHUP, 104);
	register_stream(epid, 5, et, 105);
	register_stream(epid, 6, et | both, 106);

	/* Payload first queues IN; FIN joins that entry. The second FIN fits. */
	fin(1, 3);
	streams[2].state = TCP_ST_FIN_WAIT_2;
	fin(2, 0);
	assert(ep->mtcp_queue->num_events == 2 && ep->overflow_queue->num_events == 0);
	assert(sockets[1].events == both && sockets[2].events == ended);
	RaiseCloseEvent(&manager, &streams[1]);
	assert(ep->mtcp_queue->num_events == 2);

	/* More FINs really saturate the engine queue. Preserve exact interests. */
	fin(3, 0);
	fin(4, 0);
	fin(5, 0);
	fin(6, 0);
	assert(ep->mtcp_queue->num_events == 2 && ep->overflow_queue->num_events == 3);
	FlushEpollEvents(&manager, 2);
	seen = 0;
	for (i = 0; i < 5; i++) {
		int id;
		uint32_t expected;
		assert(mtcp_epoll_wait(&app, epid, &ev, 1, 0) == 1);
		id = (int)ev.data.u64 - 100;
		assert(id >= 1 && id <= 6 && id != 5 && !(seen & (1U << id)));
		seen |= 1U << id;
		expected = id == 3 ? MTCP_EPOLLIN : id == 4 ? MTCP_EPOLLRDHUP :
				id == 2 ? ended : both;
		assert(ev.events == expected);
	}
	assert(seen == ((1U << 1) | (1U << 2) | (1U << 3) | (1U << 4) | (1U << 6)));
	expect_empty(epid);

	/* Coalesce a FIN with IN already flushed to the user queue. */
	streams[1].state = TCP_ST_FIN_WAIT_1;
	/* This fixture reuses the stream to simulate a separate FIN. */
	sockets[1].fin_events = 0;
	RaiseReadEvent(&manager, &streams[1]);
	FlushEpollEvents(&manager, 3);
	fin(1, 0);
	expect_one(epid, 101, ended);
	expect_empty(epid);

	/* MOD/DEL must filter stale bits and use the current registration data.
	 * HUP is always registered, as in Linux. */
	modify_stream(epid, 1, et | both, 201);
	modify_stream(epid, 1, et | MTCP_EPOLLIN, 301);
	expect_one(epid, 301, MTCP_EPOLLIN | MTCP_EPOLLHUP);
	expect_empty(epid);
	modify_stream(epid, 2, et | both, 202);
	assert(mtcp_epoll_ctl(&app, epid, MTCP_EPOLL_CTL_DEL, 2, NULL) == 0);
	register_stream(epid, 2, et | MTCP_EPOLLRDHUP, 302);
	expect_one(epid, 302, MTCP_EPOLLRDHUP | MTCP_EPOLLHUP);
	expect_empty(epid);

	/* Level-triggered EOF rearms once per wait, not twice in the same wait. */
	modify_stream(epid, 3, both, 303);
	assert(mtcp_epoll_wait(&app, epid, batch, 4, 0) == 1);
	assert(batch[0].data.u64 == 303 && batch[0].events == both);
	expect_one(epid, 303, both);
	/* Keep a level event continuously ready while an edge is in overflow. */
	/* Inject independent queue events to exercise overflow fairness. */
	AddEpollEvent(&manager, ep, MTCP_EVENT_QUEUE, &sockets[4], MTCP_EPOLLRDHUP);
	AddEpollEvent(&manager, ep, MTCP_EVENT_QUEUE, &sockets[6], both);
	AddEpollEvent(&manager, ep, MTCP_EVENT_QUEUE, &sockets[2], MTCP_EPOLLRDHUP);
	assert(ep->mtcp_queue->num_events == 2 && ep->overflow_queue->num_events == 1);
	seen = 0;
	for (i = 0; i < 2; i++) {
		assert(mtcp_epoll_wait(&app, epid, &ev, 1, 0) == 1);
		if (ev.data.u64 == 303) {
			assert(ev.events == both && !(seen & 1));
			seen |= 1;
		} else {
			assert(ev.data.u64 == 302 && ev.events == MTCP_EPOLLRDHUP && !(seen & 2));
			seen |= 2;
		}
	}
	assert(seen == 3);
	assert(mtcp_epoll_ctl(&app, epid, MTCP_EPOLL_CTL_DEL, 3, NULL) == 0);
	FlushEpollEvents(&manager, 4);
	for (i = 0; i < 2; i++)
		assert(mtcp_epoll_wait(&app, epid, &ev, 1, 0) == 1);
	expect_empty(epid);

	/* A blocked application must wake when a full engine queue overflows. */
	result.epid = epid;
	assert(pthread_create(&waiter, NULL, wait_for_event, &result) == 0);
	for (i = 0; i < 1000000; i++) {
		int waiting;
		pthread_mutex_lock(&manager.epoll_lock);
		waiting = ep->waiting;
		pthread_mutex_unlock(&manager.epoll_lock);
		if (waiting)
			break;
		sched_yield();
	}
	assert(i < 1000000);
	AddEpollEvent(&manager, ep, MTCP_EVENT_QUEUE, &sockets[4], MTCP_EPOLLRDHUP);
	AddEpollEvent(&manager, ep, MTCP_EVENT_QUEUE, &sockets[6], both);
	AddEpollEvent(&manager, ep, MTCP_EVENT_QUEUE, &sockets[2], MTCP_EPOLLRDHUP);
	assert(pthread_join(waiter, NULL) == 0);
	assert(result.count == 1 && result.event.data.u64 == 302 &&
			result.event.events == MTCP_EPOLLRDHUP);
	FlushEpollEvents(&manager, 5);
	seen = 0;
	for (i = 0; i < 2; i++) {
		assert(mtcp_epoll_wait(&app, epid, &ev, 1, 0) == 1);
		if (ev.data.u64 == 104) {
			assert(ev.events == MTCP_EPOLLRDHUP && !(seen & 1));
			seen |= 1;
		} else {
			assert(ev.data.u64 == 106 && ev.events == both && !(seen & 2));
			seen |= 2;
		}
	}
	assert(seen == 3);
	expect_empty(epid);

	/* Reusing a descriptor with an old queued entry cannot duplicate or
	 * deliver that old entry to the new registration. */
	modify_stream(epid, 6, et | both, 206);
	FreeSocket(&app, 6, FALSE);
	assert(AllocateSocket(&app, MTCP_SOCK_STREAM, FALSE)->id == 7);
	socket = AllocateSocket(&app, MTCP_SOCK_STREAM, FALSE);
	assert(socket->id == 6);
	streams[6].state = TCP_ST_ESTABLISHED;
	streams[6].socket = socket;
	streams[6].socket_generation = socket->generation;
	socket->stream = &streams[6];
	register_stream(epid, 6, et | both, 406);
	expect_empty(epid);
	fin(6, 0);
	FlushEpollEvents(&manager, 4);
	expect_one(epid, 406, both);
	expect_empty(epid);
	modify_stream(epid, 6, et | both, 506);
	FreeSocket(&app, 6, FALSE);
	socket = AllocateSocket(&app, MTCP_SOCK_STREAM, FALSE);
	assert(socket->id == 6);
	streams[6].state = TCP_ST_ESTABLISHED;
	streams[6].socket = socket;
	streams[6].socket_generation = socket->generation;
	socket->stream = &streams[6];
	register_stream(epid, 6, et | both, 606);
	fin(6, 0);
	expect_one(epid, 606, both);
	expect_empty(epid);

	/* Native mTCP pipes use the same production registration/rearm path. */
	FreeSocket(&app, 7, FALSE);
	FreeSocket(&app, 5, FALSE);
	assert(mtcp_pipe(&app, pipes) == 0);
	sockets[pipes[0]].opts = MTCP_NONBLOCK;
	sockets[pipes[1]].opts = MTCP_NONBLOCK;
	assert(PipeWrite(&app, pipes[1], "x", 1) == 1);
	register_stream(epid, pipes[0], MTCP_EPOLLIN, 707);
	expect_one(epid, 707, MTCP_EPOLLIN);
	expect_one(epid, 707, MTCP_EPOLLIN);
	assert(PipeRead(&app, pipes[0], &byte, 1) == 1 && byte == 'x');
	assert(mtcp_epoll_ctl(&app, epid, MTCP_EPOLL_CTL_DEL, pipes[0], NULL) == 0);
	expect_empty(epid);
	register_stream(epid, pipes[0], et | MTCP_EPOLLIN, 808);
	assert(PipeWrite(&app, pipes[1], "y", 1) == 1);
	expect_one(epid, 808, MTCP_EPOLLIN);
	assert(PipeRead(&app, pipes[0], &byte, 1) == 1 && byte == 'y');
	expect_empty(epid);
	assert(PipeClose(&app, pipes[1]) == 0);
	assert(PipeClose(&app, pipes[0]) == 0);
	FreeSocket(&app, pipes[0], FALSE);
	FreeSocket(&app, pipes[1], FALSE);
	expect_empty(epid);

	test_registration_race(epid, 0);
	test_registration_race(epid, 1);
	test_close_reuse(epid, 0);
	test_close_reuse(epid, 1);
	test_data_fin_reuse(epid);
	for (i = 0; i < 2; i++) {
		test_notification_reuse(epid, MTCP_EPOLLIN, i);
		test_notification_reuse(epid, MTCP_EPOLLOUT, i);
		test_notification_reuse(epid, MTCP_EPOLLERR, i);
	}
	for (i = 0; i < 4; i++)
		test_mod_promotion(epid, i & 1, i & 2);
	test_visible_bookkeeping(epid);

	assert(mtcp_epoll_close(&app, epid) == 0);
	/* The engine tests mtcp->ep before FlushEpollEvents takes the lock, so a
	 * concurrent close leaves the flush with no epoll; it must still unlock. */
	assert(manager.ep == NULL);
	FlushEpollEvents(&manager, 14);
	assert(pthread_mutex_trylock(&manager.epoll_lock) == 0);
	pthread_mutex_unlock(&manager.epoll_lock);
	assert(pthread_mutex_destroy(&manager.epoll_lock) == 0);
	puts("PASS simulated FINs: production payload and epoll queues, races, saturation and masks");
	return 0;
}
