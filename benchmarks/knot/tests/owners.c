#include "knot_bench.h"

#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <pthread.h>
#include <sched.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <sys/syscall.h>
#include <unistd.h>
#include <lmdb.h>
#include <socket_mux.h>
#include <socket_mux_worker.h>

/* Compile-time symbol substitution is confined to this test target. Every fake
 * owner has identical handle integers; the real runtime must never cross them. */
struct stack_worker {
	pthread_t thread;
	stack_worker_fn function;
	void *argument;
	unsigned index;
	atomic_bool ready, exited;
	bool listener, epoll, client, listener_added, client_added, nodelay;
	uint32_t interests;
	uint64_t key;
	unsigned received, sent, io_calls, connections, responses, aborted, admission_calls;
	unsigned reuseport_calls, listener_opens, listener_closes, binds;
	void *pending;
	unsigned payload_allocations;
	unsigned rounds, clock_reads;
	uint8_t output[KB_WIRE_MAX + 2];
};
struct stack_worker_group { struct stack_worker owners[2]; unsigned count; };
static _Thread_local struct stack_worker *current;
static unsigned fault, responses, closes;
static bool aborted_accept_case, unsupported_reuseport;
static atomic_uint established;
static atomic_bool recovered;
static const uint8_t request[] = {
	0,34,0x12,0,1,0,0,1,0,0,0,0,0,0,
	3,'w','w','w',7,'e','x','a','m','p','l','e',4,'t','e','s','t',0,0,1,0,1
};
enum { ANSWER = 2 + sizeof(request) - 2 + 16 };
/* What the one client of a single owner does, instead of the piecemeal client
 * below: its queries arrive in <segments>, each once everything before is
 * served, and it has room for <rooms>[0] bytes of answers, then for more each
 * time an answer waits. The epoll is level triggered. Time is the owner's: a wait that finds
 * nothing takes its whole timeout. */
static struct peer {
	size_t segments[24], rooms[24]; /* 0 ends the list */
	bool stays;       /* no close after the last segment: the server must */
	uint32_t with_fin; /* the backend's events beside EPOLLIN once the FIN is there */
	bool reset;       /* EPOLLERR once everything is served */
	bool busy;        /* a backend that only advances while polled */
	unsigned segment, opened, step_ms;
	size_t arrived, taken, room;
	unsigned events, mods, recvs, sends;
	bool fin, was_reset;
	uint64_t now, accepted_at, closed_at;
	atomic_bool done;
} *peer;
static void check_answer(const uint8_t *output, unsigned id)
{
	static const uint8_t record[] = {0xc0,0x0c,0,1,0,1,0,0,1,44,0,4,192,0,2,80};
	size_t length = ((size_t)output[0] << 8) | output[1];
	assert(length + 2 == ANSWER && output[2] == 0x12 && output[3] == id);
	assert((output[4] & 0x84) == 0x84 && output[5] == 0);
	assert(memcmp(output + 6, "\0\1\0\1\0\0\0\0", 8) == 0);
	assert(memcmp(output + 14, request + 14, sizeof(request) - 14) == 0);
	assert(memcmp(output + sizeof(request), record, sizeof(record)) == 0);
}
/* The peer's next step, once the server has nothing left to do for it. */
static bool peer_step(void)
{
	bool moved = false, waits = current->interests & EPOLLOUT;
	if ((!peer->opened || waits) && peer->rooms[peer->opened]) { peer->room += peer->rooms[peer->opened++]; moved = true; }
	else if (waits) { return false; }
	else if (peer->segments[peer->segment]) { peer->arrived += peer->segments[peer->segment++]; moved = true; }
	else if (peer->reset && !peer->was_reset) { peer->was_reset = moved = true; }
	else if (!peer->stays && !peer->reset && !peer->fin) { peer->fin = moved = true; }
	if (moved) { peer->now += peer->step_ms; }
	return moved;
}
static uint32_t peer_ready(void)
{
	uint32_t ready = 0;
	if (peer->taken < peer->arrived || peer->fin) { ready |= current->interests & EPOLLIN; }
	if (peer->room) { ready |= current->interests & EPOLLOUT; }
	if (peer->fin) { ready |= peer->with_fin; }
	if (peer->was_reset) { ready |= EPOLLIN | EPOLLERR | EPOLLHUP; }
	return ready;
}
int clock_gettime(clockid_t clock, struct timespec *time)
{
	/* The controller's: once the peer is done, every look is an hour later,
	 * so that its duration ends whether it began before or after that. */
	static uint64_t hours;
	uint64_t now = 0;
	if (!peer) { return syscall(SYS_clock_gettime, clock, time); }
	if (current) { ++current->clock_reads; now = peer->now; }
	else if (atomic_load(&peer->done)) { now = 3600000 * ++hours; }
	*time = (struct timespec){.tv_sec=now / 1000, .tv_nsec=now % 1000 * 1000000};
	return 0;
}
static int failed(unsigned stage)
{
	assert(current);
	if (fault == stage && current->index == 1) { errno = EOPNOTSUPP; return 1; }
	return 0;
}
void *__real_kb_malloc(size_t);
void __real_kb_free(void *);
void *__wrap_kb_malloc(size_t size)
{
	assert(current);
	/* Track connection buffers from framing.c, independently of worker scratch. */
	if (!current->client) { return __real_kb_malloc(size); }
	assert(!current->pending);
	unsigned stage = current->payload_allocations++ % 2 ? 14 : 13;
	if (failed(stage)) { return NULL; }
	current->pending = __real_kb_malloc(size);
	assert(current->pending);
	return current->pending;
}
void __wrap_kb_free(void *ptr)
{
	if (ptr && current && ptr == current->pending) { current->pending = NULL; }
	__real_kb_free(ptr);
}
/* Every controller loads its configuration into a database that Knot unlinks
 * once it is open. Nothing can read it after a crash, so it isn't synced: 35
 * controllers' 140 synced writes make this test's time that of a busy disk. */
int __real_mdb_env_open(MDB_env *, const char *, unsigned, mdb_mode_t);
int __wrap_mdb_env_open(MDB_env *env, const char *path, unsigned flags, mdb_mode_t mode)
{
	return __real_mdb_env_open(env, path, flags | MDB_NOSYNC, mode);
}
int mux_socket(int domain, int type, int protocol)
{
	assert(current && domain == AF_INET && type == SOCK_STREAM && protocol == 0);
	if (failed(1)) { return -1; }
	assert(!current->listener); current->listener = true; ++current->listener_opens; return 10;
}
int mux_close(int fd)
{
	assert(current);
	if (fd == 10) { assert(current->listener); current->listener = false; ++current->listener_closes; }
	else if (fd == 11) { assert(current->epoll); current->epoll = false; }
	else {
		assert(fd == 12 && current->client);
		if (peer) { peer->closed_at = peer->now; atomic_store(&peer->done, true); }
		else if (current->sent && !fault) {
			assert(current->sent == ANSWER);
			check_answer(current->output, current->index);
			++current->responses;
		}
		current->client = false;
	}
	return 0;
}
int mux_fcntl(int fd, int command, ...)
{
	assert(current && command == F_SETFL && (fd == 10 || fd == 12)); return 0;
}
int mux_setsockopt(int fd, int level, int option, const void *value, socklen_t size)
{
	assert(current && size == sizeof(int) && *(const int *)value == 1);
	if (fd == 12) {
		assert(current->client && level == IPPROTO_TCP && option == TCP_NODELAY);
		current->nodelay = true;
		if (fault == 16) { errno = ECONNRESET; return -1; } /* Reset before the accept. */
		return failed(15) ? -1 : 0;
	}
	assert(fd == 10 && level == SOL_SOCKET && option == SO_REUSEPORT);
	++current->reuseport_calls;
	if (unsupported_reuseport) { errno = ENOPROTOOPT; return -1; }
	return failed(2) ? -1 : 0;
}
int mux_bind(int fd, const struct sockaddr *address, socklen_t length)
{
	assert(current && fd == 10 && address->sa_family == AF_INET && length > 0);
	++current->binds;
	return failed(3) ? -1 : 0;
}
int mux_listen(int fd, int backlog) { assert(fd == 10 && backlog > 0); return failed(4) ? -1 : 0; }
int mux_listen_postprocess(int fd) { assert(fd == 10); return failed(5) ? -1 : 0; }
int mux_epoll_create1(int flags)
{
	assert(current && !flags && !current->epoll);
	if (failed(6)) { return -1; }
	current->epoll = true; return 11;
}
int mux_epoll_ctl(int epoll, int operation, int fd, struct epoll_event *event)
{
	assert(current && epoll == 11 && current->epoll);
	if (fd == 10) {
		assert(current->listener);
		if (operation == EPOLL_CTL_ADD) {
			assert(event->data.u64 == 0 && event->events == EPOLLIN);
			if (failed(7)) { return -1; }
			current->listener_added = true;
		} else {
			assert(operation == EPOLL_CTL_DEL);
			if (!current->listener_added) { errno = ENOENT; return -1; }
			current->listener_added = false;
		}
	} else {
		assert(fd == 12 && current->client);
		if (operation == EPOLL_CTL_DEL) { assert(current->client_added); current->client_added = false; }
		else {
			assert(event && event->data.u64 > 0);
			if (peer) { peer->mods += operation == EPOLL_CTL_MOD; }
			current->client_added = true; current->interests = event->events; current->key = event->data.u64;
			atomic_fetch_or(&established, 1u << current->index);
		}
	}
	return 0;
}
int mux_worker_listen_epoll(struct stack_worker *worker, int listener, int epoll)
{
	assert(worker == current && listener == 10 && epoll == 11 && current->listener_added);
	return failed(8) ? -EOPNOTSUPP : 0;
}
int mux_accept(int fd, struct sockaddr *address, socklen_t *length)
{
	assert(current && fd == 10 && current->listener && *length >= sizeof(struct sockaddr_in));
	assert(++current->admission_calls <= 16);
	if (failed(9)) { return -1; }
	/* Fail pending accepts while both owners retain their established client.
	 * More than one batch verifies that errors cannot monopolize an owner. */
	if (aborted_accept_case && current->index == 1 && current->client &&
	    atomic_load(&established) == 3 && current->aborted < 17) {
		if (++current->aborted == 17) { atomic_store(&recovered, true); }
		errno = ECONNABORTED;
		return -1;
	}
	if (current->client || current->connections == (aborted_accept_case ? 2u : 1u)) {
		errno = EAGAIN; return -1;
	}
	if (peer) { peer->accepted_at = peer->now; }
	current->client = true;
	current->nodelay = false;
	++current->connections;
	current->received = current->sent = current->io_calls = 0;
	memset(address, 0, *length); address->sa_family = AF_INET;
	return 12;
}
ssize_t mux_recv(int fd, void *buffer, size_t size, int flags)
{
	assert(current && fd == 12 && current->client && current->nodelay && !flags && size > 0);
	if (failed(10)) { return -1; }
	if (peer) {
		++peer->recvs;
		assert(!peer->was_reset && !(current->interests & EPOLLOUT)); /* No query while an answer waits. */
		if (peer->taken == peer->arrived) {
			if (peer->fin) { return 0; }
			errno = EAGAIN; return -1;
		}
		if (size > peer->arrived - peer->taken) { size = peer->arrived - peer->taken; }
		for (size_t i = 0; i < size; ++i, ++peer->taken) {
			size_t at = peer->taken % sizeof(request);
			((uint8_t *)buffer)[i] = at == 3 ? peer->taken / sizeof(request) : request[at];
		}
		return size;
	}
	if (++current->io_calls % 3 == 0) { errno = EAGAIN; return -1; }
	if (current->received == sizeof(request)) { return 0; }
	uint8_t byte = request[current->received];
	if (current->received == 3) { byte = current->index; }
	*(uint8_t *)buffer = byte; ++current->received; return 1;
}
ssize_t mux_send(int fd, const void *buffer, size_t size, int flags)
{
	assert(current && fd == 12 && current->client && flags == MSG_NOSIGNAL);
	if (failed(11)) { return -1; }
	if (peer) {
		++peer->sends;
		if (!peer->room) { errno = EAGAIN; return -1; }
		if (size > peer->room) { size = peer->room; }
		assert(current->sent + size <= sizeof(current->output));
		memcpy(current->output + current->sent, buffer, size);
		current->sent += size; peer->room -= size;
		return size;
	}
	if (++current->io_calls % 3 == 0) { errno = EAGAIN; return -1; }
	if (size > 3) { size = 3; }
	assert(current->sent + size <= sizeof(current->output));
	memcpy(current->output + current->sent, buffer, size); current->sent += size;
	return size;
}
int mux_epoll_wait(int fd, struct epoll_event *events, int maximum, int timeout)
{
	assert(current && fd == 11 && current->epoll && maximum > 0);
	assert(peer && peer->busy ? timeout == 0 : timeout > 0 && timeout <= 10);
	current->admission_calls = 0;
	++current->rounds;
	if (failed(12)) { return -1; }
	if ((!current->client && current->connections < (aborted_accept_case ? 2u : 1u)) ||
	    (aborted_accept_case && current->index == 1 && atomic_load(&established) == 3 && current->aborted < 17)) {
		*events = (struct epoll_event){.events=EPOLLIN, .data.u64=0}; return 1;
	}
	/* Keep both first clients alive until the failed pending accepts drain. */
	if (aborted_accept_case && !atomic_load(&recovered)) { sched_yield(); return 0; }
	if (peer && current->client_added) {
		uint32_t ready = peer_ready();
		if (!ready && peer_step()) { ready = peer_ready(); }
		if (!ready) { peer->now += timeout ? timeout : 1; return 0; }
		++peer->events;
		*events = (struct epoll_event){.events=ready, .data.u64=current->key}; return 1;
	}
	if (current->client_added) {
		*events = (struct epoll_event){.events=current->interests, .data.u64=current->key}; return 1;
	}
	sched_yield();
	return 0;
}
unsigned mux_worker_capabilities(void) { return peer && peer->busy ? MUX_WORKER_BUSY_POLL : 0; }
/* The owner waits in its epoll only: a yield is a sleep on some backends. */
void mux_worker_yield(void) { assert(!"yield of an owner"); }
void mux_worker_ready(struct stack_worker *worker)
{
	assert(worker == current && current->listener_added && current->epoll);
	atomic_store(&worker->ready, true);
}
static void *entry(void *argument)
{
	current = argument;
	current->function(current, current->argument);
	assert(!current->listener && !current->epoll && !current->client && !current->pending);
	assert(!current->listener_added && !current->client_added);
	atomic_store(&current->exited, true);
	return NULL;
}
int mux_workers_start(struct stack_worker_group **out, unsigned count,
                      const struct stack_worker_config *configs, stack_worker_fn function)
{
	assert(!current && (count == 1 || count == 2));
	struct stack_worker_group *group = calloc(1, sizeof(*group));
	assert(group); group->count = count; *out = group;
	for (unsigned i = 0; i < count; ++i) {
		assert(configs[i].index == i && configs[i].cpu == -1);
		group->owners[i].index = i; group->owners[i].function = function;
		group->owners[i].argument = configs[i].arg;
		assert(pthread_create(&group->owners[i].thread, NULL, entry, &group->owners[i]) == 0);
	}
	for (unsigned i = 0; i < count; ++i) {
		while (!atomic_load(&group->owners[i].ready)) {
			if (atomic_load(&group->owners[i].exited)) { return -ECANCELED; }
			sched_yield();
		}
	}
	return 0;
}
int mux_workers_join(struct stack_worker_group *group)
{
	assert(!current);
	for (unsigned i = 0; i < group->count; ++i) {
		struct stack_worker *owner = &group->owners[i];
		assert(pthread_join(owner->thread, NULL) == 0);
		assert(!owner->listener && !owner->epoll && !owner->client && !owner->pending);
		assert(!owner->listener_added && !owner->client_added);
		assert(owner->listener_opens == (fault == 1 && i == 1 ? 0u : 1u));
		assert(owner->listener_closes == owner->listener_opens);
		assert(owner->reuseport_calls == (group->count > 1 ? owner->listener_opens : 0u));
		if (peer) {
			/* One clock read a round, and those of the start. */
			assert(owner->clock_reads <= owner->rounds + 1);
			for (unsigned id = 0; id < owner->sent / ANSWER; ++id) { check_answer(owner->output + id * ANSWER, id); }
			responses += owner->sent / ANSWER;
		} else if (unsupported_reuseport && group->count > 1) {
			assert(!atomic_load(&owner->ready) && !owner->binds && !owner->connections && !owner->responses);
		} else if (!fault) {
			assert(atomic_load(&owner->ready) && owner->binds == 1);
			assert(owner->responses == (aborted_accept_case ? 2u : 1u));
			assert(owner->aborted == (aborted_accept_case && i == 1 ? 17u : 0u));
			responses += owner->responses;
		}
		++closes;
	}
	free(group); return 0;
}
int mux_controller_run(int argc, char **argv, int (*function)(int, char **)) { return function(argc, argv); }
static char **serve_arguments;
static struct peer serve_peer(struct peer script)
{
	responses = closes = 0;
	peer = &script;
	assert(kb_controller(7, serve_arguments) == 0);
	assert(closes == 1 && atomic_load(&script.done));
	peer = NULL;
	return script;
}
static void peers(void)
{
	enum { QUERY = sizeof(request), PLENTY = 60000 };
	/* A query in one piece: one event, two reads, one send, no change of
	 * the interest. The second event is the peer's close. */
	for (unsigned busy = 0; busy < 2; ++busy) {
		struct peer one = serve_peer((struct peer){.segments={QUERY}, .rooms={PLENTY}, .busy=busy});
		assert(responses == 1 && one.events == 2 && one.recvs == 3 && one.sends == 1 && !one.mods);
	}
	/* Length and body apart: an event for each segment. */
	struct peer apart = serve_peer((struct peer){.segments={2, QUERY - 2}, .rooms={PLENTY}});
	assert(responses == 1 && apart.events == 3 && apart.sends == 1 && !apart.mods);
	/* Two and many queries in a segment: one per event, none lost, also where
	 * the backend reports the end of the connection beside them. */
	struct peer two = serve_peer((struct peer){.segments={2 * QUERY}, .rooms={PLENTY}});
	assert(responses == 2 && two.events == 3 && two.recvs == 5 && two.sends == 2 && !two.mods);
	struct peer many = serve_peer((struct peer){.segments={20 * QUERY}, .rooms={PLENTY}, .with_fin=EPOLLRDHUP | EPOLLHUP});
	assert(responses == 20 && many.events == 21 && many.recvs == 41 && many.sends == 20 && !many.mods);
	/* Segments that end anywhere in a query. */
	struct peer cut = serve_peer((struct peer){.segments={1, QUERY, 5, 2 * QUERY - 7, 1, 2 * QUERY}, .rooms={PLENTY}});
	assert(responses == 5 && cut.sends == 5 && !cut.mods);
	/* An answer that doesn't fit, in whole or in part: EPOLLOUT until it is
	 * out, then EPOLLIN, once each, and the queries behind it in order. */
	for (size_t fits = 0; fits < ANSWER; fits += 13) {
		struct peer full = serve_peer((struct peer){.segments={3 * QUERY},
		                                            .rooms={ANSWER + fits, fits ? 1 : 2, 7, PLENTY}});
		assert(responses == 3 && full.mods == 2);
	}
	/* A reset closes without a read. */
	struct peer reset = serve_peer((struct peer){.segments={QUERY}, .rooms={PLENTY}, .reset=true});
	assert(responses == 1 && reset.events == 2 && reset.recvs == 2);
	/* A client that asks every 300 ms for 6 s outlives the sweeps. */
	struct peer busy = {.rooms={PLENTY}, .step_ms=300};
	for (unsigned i = 0; i < 20; ++i) { busy.segments[i] = QUERY; }
	busy = serve_peer(busy);
	assert(responses == 20 && busy.fin && busy.closed_at - busy.accepted_at >= 6000);
	/* The deadline (1000 ms, --idle-ms) is noticed by a sweep every 2 s: an
	 * idle client, one that trickles a byte every 300 ms, one that doesn't
	 * read its answer. Neither bytes nor a partial send move it. */
	const struct peer late[] = {
		{.rooms={PLENTY}, .stays=true},
		{.segments={1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1,1}, .rooms={PLENTY}, .stays=true, .step_ms=300},
		{.segments={2 * QUERY}, .rooms={ANSWER + 9, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1}, .stays=true, .step_ms=300},
	};
	for (unsigned i = 0; i < sizeof(late) / sizeof(*late); ++i) {
		struct peer slow = serve_peer(late[i]);
		uint64_t open = slow.closed_at - slow.accepted_at;
		assert(open >= 1000 && open <= 1000 + 300 + 2000 + 300);
		assert(responses == (i == 2 ? 1u : 0u));
	}
}
int main(int argc, char **argv)
{
	assert(argc == 2);
	char path[] = "knot-owner-XXXXXX";
	int fd = mkstemp(path); assert(fd >= 0);
	FILE *file = fdopen(fd, "w"); assert(file);
	fprintf(file, "zone:\n  - domain: example.test\n    file: %s\n", argv[1]);
	assert(fclose(file) == 0);
	char *arguments[] = {"owner-contract", "--config", path, "--workers", "2", "--duration-ms", "100", NULL};
	/* KNOT_MUX_STATS: each owner's accepted connections, written whole at exit. */
	char stats[] = "knot-stats-XXXXXX";
	int stats_fd = mkstemp(stats); assert(stats_fd >= 0 && close(stats_fd) == 0);
	assert(setenv("KNOT_MUX_STATS", stats, 1) == 0);
	assert(kb_controller(7, arguments) == 0);
	assert(responses == 2 && closes == 2);
	assert(unsetenv("KNOT_MUX_STATS") == 0);
	char written[128] = {0};
	FILE *counts = fopen(stats, "r"); assert(counts);
	assert(fread(written, 1, sizeof(written) - 1, counts) > 0 && fclose(counts) == 0);
	assert(strcmp(written, "{\"owners\": [{\"accepted\": 1}, {\"accepted\": 1}]}\n") == 0);
	assert(unlink(stats) == 0);
	aborted_accept_case = true;
	responses = closes = 0;
	atomic_store(&established, 0);
	assert(kb_controller(7, arguments) == 0);
	assert(responses == 4 && closes == 2 && atomic_load(&recovered));
	aborted_accept_case = false;
	unsupported_reuseport = true;
	arguments[4] = "1";
	responses = closes = 0;
	assert(kb_controller(7, arguments) == 0);
	assert(responses == 1 && closes == 1);
	arguments[4] = "2";
	responses = closes = 0;
	assert(kb_controller(7, arguments) != 0);
	assert(responses == 0 && closes == 2);
	unsupported_reuseport = false;
	arguments[4] = "1";
	serve_arguments = arguments;
	peers();
	arguments[4] = "2";
	for (fault = 1; fault <= 16; ++fault) {
		responses = closes = 0;
		int result = kb_controller(7, arguments);
		assert((fault == 10 || fault == 11 || fault == 13 || fault == 14 || fault == 16) ? result == 0 : result != 0);
		assert(closes == 2);
	}
	assert(unlink(path) == 0);
	puts("PASS real owner loop with overlapping fds, per-owner accepted statistics, single-owner unsupported reuseport, required multi-owner reuseport failure, bounded aborted accepts, subsequent clients, partial IO, one query per event with two reads, one send and no epoll_ctl, EPOLLOUT only for an answer that doesn't fit, deadlines of idle, trickling and unread clients by sweep, no yield, one clock read per round, buffer cleanup, TCP_NODELAY before the first read and 16 startup/runtime/allocation failures");
	return 0;
}
