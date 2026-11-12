#include "knot_bench.h"

#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <pthread.h>
#include <sched.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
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
	bool listener, epoll, client, listener_added, client_added;
	uint32_t interests;
	uint64_t key;
	unsigned received, sent, io_calls, connections, responses, aborted, admission_calls;
	unsigned reuseport_calls, listener_opens, listener_closes, binds;
	void *pending;
	unsigned payload_allocations;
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
		if (current->sent && !fault) {
			size_t length = ((size_t)current->output[0] << 8) | current->output[1];
			assert(current->sent == length + 2 && current->output[2] == 0x12 && current->output[3] == current->index);
			assert((current->output[4] & 0x84) == 0x84 && current->output[5] == 0);
			const uint8_t answer[] = {0xc0,0x0c,0,1,0,1,0,0,1,44,0,4,192,0,2,80};
			assert(length == sizeof(request) - 2 + sizeof(answer));
			assert(memcmp(current->output + 6, "\0\1\0\1\0\0\0\0", 8) == 0);
			assert(memcmp(current->output + 14, request + 14, sizeof(request) - 14) == 0);
			assert(memcmp(current->output + sizeof(request), answer, sizeof(answer)) == 0);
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
	assert(current && fd == 10 && level == SOL_SOCKET && option == SO_REUSEPORT);
	assert(size == sizeof(int) && *(const int *)value == 1);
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
	current->client = true;
	++current->connections;
	current->received = current->sent = current->io_calls = 0;
	memset(address, 0, *length); address->sa_family = AF_INET;
	return 12;
}
ssize_t mux_recv(int fd, void *buffer, size_t size, int flags)
{
	assert(current && fd == 12 && current->client && !flags && size > 0);
	if (failed(10)) { return -1; }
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
	if (++current->io_calls % 3 == 0) { errno = EAGAIN; return -1; }
	if (size > 3) { size = 3; }
	assert(current->sent + size <= sizeof(current->output));
	memcpy(current->output + current->sent, buffer, size); current->sent += size;
	return size;
}
int mux_epoll_wait(int fd, struct epoll_event *events, int maximum, int timeout)
{
	assert(current && fd == 11 && current->epoll && maximum > 0 && timeout <= 10);
	current->admission_calls = 0;
	if (failed(12)) { return -1; }
	if ((!current->client && current->connections < (aborted_accept_case ? 2u : 1u)) ||
	    (aborted_accept_case && current->index == 1 && atomic_load(&established) == 3 && current->aborted < 17)) {
		*events = (struct epoll_event){.events=EPOLLIN, .data.u64=0}; return 1;
	}
	/* Keep both first clients alive until the failed pending accepts drain. */
	if (aborted_accept_case && !atomic_load(&recovered)) { return 0; }
	if (current->client_added) {
		*events = (struct epoll_event){.events=current->interests, .data.u64=current->key}; return 1;
	}
	return 0;
}
unsigned mux_worker_capabilities(void) { return 0; }
void mux_worker_yield(void) { assert(current); sched_yield(); }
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
		if (unsupported_reuseport && group->count > 1) {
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
	for (fault = 1; fault <= 14; ++fault) {
		responses = closes = 0;
		int result = kb_controller(7, arguments);
		assert((fault == 10 || fault == 11 || fault >= 13) ? result == 0 : result != 0);
		assert(closes == 2);
	}
	assert(unlink(path) == 0);
	puts("PASS real owner loop with overlapping fds, per-owner accepted statistics, single-owner unsupported reuseport, required multi-owner reuseport failure, bounded aborted accepts, subsequent clients, partial IO, buffer cleanup and 14 startup/runtime/allocation failures");
	return 0;
}
