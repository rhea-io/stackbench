#include "knot_bench.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <netinet/tcp.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>
#include <evalsync.h>
#include <socket_mux.h>
#include <socket_mux_worker.h>

#ifndef KB_BACKEND
#error KB_BACKEND must identify the selected backend
#endif

/* The most owners --workers asks for. */
#define KB_MAX_WORKERS 4
/* How often the controller rewrites the owners' statistics (KNOT_MUX_STATS). */
#define KB_STATS_PERIOD_MS 500
/* How often an owner looks for connections past their deadline, Knot's
 * TCP_SWEEP_INTERVAL: one is closed up to this much later. */
#define KB_SWEEP_MS 2000
/* A load opens all its connections at once: room for --max-clients of them
 * (mtd's backlog too). */
#define KB_BACKLOG 4096
/* Events of one round: Knot's first fdset size (FDSET_RESIZE_STEP). */
#define KB_EVENTS 256

struct kb_service;
/* One owner's argument and counts: written by that owner only (relaxed), read
 * by the controller's statistics writer. A cache line of its own, apart from
 * the other owners' counts and the service's stop flag every owner polls. */
struct kb_worker {
	_Alignas(64) _Atomic uint64_t accepted;
	struct kb_service *service;
};
struct kb_service {
	struct kb_engine *engine;
	struct sockaddr_in address;
	unsigned workers, limit, idle_ms, duration_ms;
	atomic_bool stop;
	atomic_int error;
	struct kb_worker owners[KB_MAX_WORKERS];
};
struct kb_owner {
	struct kb_service *service;
	_Atomic uint64_t *accepted;
	struct kb_query *query;
	struct kb_connection **clients;
	/* A query's body, and an answer behind its length. */
	uint8_t *input, *output;
	/* The time the round's events were there: one clock read per round. */
	uint64_t now;
	int listener, epoll;
	bool listener_added;
};
static volatile sig_atomic_t interrupted;

static void signal_stop(int signum) { (void)signum; interrupted = 1; }
static uint64_t now_ms(void)
{
	struct timespec now;
	clock_gettime(CLOCK_MONOTONIC, &now);
	return (uint64_t)now.tv_sec * 1000 + now.tv_nsec / 1000000;
}

__attribute__((noinline)) int kb_guard_enter(void) { return mux_worker_critical_enter(); }
__attribute__((noinline)) void kb_guard_exit(int token) { mux_worker_critical_exit(token); }
__attribute__((noinline)) void *kb_malloc(size_t size)
{
	int token = kb_guard_enter();
	void *ptr = malloc(size);
	kb_guard_exit(token);
	return ptr;
}
__attribute__((noinline)) void *kb_calloc(size_t count, size_t size)
{
	int token = kb_guard_enter();
	void *ptr = calloc(count, size);
	kb_guard_exit(token);
	return ptr;
}
__attribute__((noinline)) void kb_free(void *ptr)
{
	int token = kb_guard_enter();
	free(ptr);
	kb_guard_exit(token);
}
const char *kb_backend(void) { return KB_BACKEND; }
int kb_run(int argc, char **argv) { return mux_controller_run(argc, argv, kb_controller); }

static ssize_t receive(void *owner, int fd, void *buf, size_t size)
{
	(void)owner;
	return mux_recv(fd, buf, size, 0);
}
static ssize_t transmit(void *owner, int fd, const void *buf, size_t size)
{
	(void)owner;
	return mux_send(fd, buf, size, MSG_NOSIGNAL);
}
static int io_error(void *owner) { (void)owner; return mux_errno(); }
static bool retry(int error) { return error == EAGAIN || error == EWOULDBLOCK || error == EINTR; }
static void fail(struct kb_owner *owner, int error)
{
	int expected = 0;
	atomic_compare_exchange_strong(&owner->service->error, &expected, error ? error : EIO);
	atomic_store(&owner->service->stop, true);
}
static int interest(struct kb_owner *owner, unsigned slot, uint32_t events, int operation)
{
	struct epoll_event event = { .events = events, .data.u64 = slot + 1 };
	return mux_epoll_ctl(owner->epoll, operation, owner->clients[slot]->fd, &event);
}
static void close_client(struct kb_owner *owner, unsigned slot)
{
	struct kb_connection *client = owner->clients[slot];
	if (client) {
		/* Explicitly detach before close; both handles belong to this owner. */
		if (mux_epoll_ctl(owner->epoll, EPOLL_CTL_DEL, client->fd, NULL) < 0) {
			fail(owner, mux_errno());
		}
		if (mux_close(client->fd) < 0) {
			fail(owner, mux_errno());
		}
		kb_next_query(client);
		kb_free(client);
		owner->clients[slot] = NULL;
	}
}
static void accept_clients(struct kb_owner *owner)
{
	struct kb_service *service = owner->service;
	/* Bound admission work too, including during connection-limit overload. */
	for (unsigned batch = 0; batch < 16; ++batch) {
		struct sockaddr_storage remote = { 0 };
		socklen_t length = sizeof(remote);
		int fd = mux_accept(owner->listener, (struct sockaddr *)&remote, &length);
		if (fd < 0) {
			int error = mux_errno();
			/* A failed pending connection does not invalidate the listener. */
			if (error == ECONNABORTED) { continue; }
			if (!retry(error)) {
				fail(owner, error);
			}
			return;
		}
		/* Every accepted connection, admitted or not. */
		atomic_store_explicit(owner->accepted,
		                      atomic_load_explicit(owner->accepted, memory_order_relaxed) + 1,
		                      memory_order_relaxed);
		unsigned slot = 0;
		while (slot < service->limit && owner->clients[slot]) {
			++slot;
		}
		if (slot == service->limit) {
			if (mux_close(fd) < 0) { fail(owner, mux_errno()); }
			continue;
		}
		struct kb_connection *client = kb_calloc(1, sizeof(*client));
		if (client == NULL) {
			mux_close(fd);
			fail(owner, ENOMEM);
			return;
		}
		client->fd = fd;
		client->remote = remote;
		memcpy(&client->local, &service->address, sizeof(service->address));
		client->deadline = owner->now + service->idle_ms;
		/* As the other applications, on every stack, though knotd doesn't:
		 * several stacks have no Nagle, and with it answers wait for the
		 * client's delayed ACK. A stack that refuses it stops the server; a
		 * connection already reset (F-Stack tells here) fails its first read. */
		int nodelay = 1;
		if ((mux_setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &nodelay, sizeof(nodelay)) < 0 &&
		     mux_errno() != ECONNRESET) ||
		    mux_fcntl(fd, F_SETFL, O_NONBLOCK) < 0) {
			int error = mux_errno();
			mux_close(fd);
			kb_free(client);
			fail(owner, error);
			return;
		}
		owner->clients[slot] = client;
		if (interest(owner, slot, EPOLLIN, EPOLL_CTL_ADD) < 0) {
			int error = mux_errno();
			mux_close(fd);
			kb_free(client);
			owner->clients[slot] = NULL;
			fail(owner, error);
			return;
		}
	}
}
/* One query per connection and event, as Knot: every backend's epoll is level
 * triggered and reports a query left in the buffer again in the next round. */
static void serve(struct kb_owner *owner, unsigned slot, uint32_t events)
{
	struct kb_connection *client = owner->clients[slot];
	if (client == NULL) { return; }
	const struct kb_io io = { owner, receive, transmit, io_error };
	if (events & EPOLLERR) {
		close_client(owner, slot);
		return;
	}
	/* A frame or send gets a fixed deadline, not extended by trickle bytes. */
	int result;
	if (client->output) {
		result = kb_transmit(client, &io);
		if (result == 1) {
			kb_next_query(client);
			client->deadline = owner->now + owner->service->idle_ms;
			if (interest(owner, slot, EPOLLIN, EPOLL_CTL_MOD) < 0) {
				fail(owner, mux_errno());
			}
		}
	} else {
		result = kb_receive(client, &io, owner->input);
		if (result == 1) {
			size_t size = kb_answer(owner->service->engine, owner->query,
			                       client->input ? client->input : owner->input, client->body_size,
			                       owner->output + 2, &client->remote, &client->local);
			result = kb_respond(client, &io, owner->output, size);
			client->deadline = owner->now + owner->service->idle_ms;
			/* The rest of the answer waits for room. */
			if (result == 0 && interest(owner, slot, EPOLLOUT, EPOLL_CTL_MOD) < 0) {
				fail(owner, mux_errno());
			}
		}
	}
	if (result < 0) { close_client(owner, slot); }
}

static void run_owner(struct mux_worker *worker, void *argument)
{
	struct kb_worker *self = argument;
	struct kb_service *service = self->service;
	struct kb_owner owner = { .service = service, .accepted = &self->accepted, .listener = -1, .epoll = -1 };
	owner.query = kb_query_new((mux_worker_capabilities() & MUX_WORKER_NATIVE_TLS) != 0);
	owner.clients = kb_calloc(service->limit, sizeof(*owner.clients));
	owner.input = kb_malloc(KB_WIRE_MAX);
	owner.output = kb_malloc(KB_WIRE_MAX + 2);
	if (owner.query == NULL || owner.clients == NULL || owner.input == NULL || owner.output == NULL) {
		fail(&owner, ENOMEM); goto cleanup;
	}
	owner.listener = mux_socket(AF_INET, SOCK_STREAM, 0);
	if (owner.listener < 0) { fail(&owner, mux_errno()); goto cleanup; }
	int one = 1;
	if ((mux_worker_capabilities() & MUX_WORKER_NATIVE_SOCKETS) &&
	    mux_setsockopt(owner.listener, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one)) < 0) {
		fail(&owner, mux_errno()); goto cleanup;
	}
	if (mux_fcntl(owner.listener, F_SETFL, O_NONBLOCK) < 0 ||
	    (service->workers > 1 &&
	     mux_setsockopt(owner.listener, SOL_SOCKET, SO_REUSEPORT, &one, sizeof(one)) < 0) ||
	    mux_bind(owner.listener, (struct sockaddr *)&service->address, sizeof(service->address)) < 0 ||
	    mux_listen(owner.listener, KB_BACKLOG) < 0 || mux_listen_postprocess(owner.listener) < 0) {
		fail(&owner, mux_errno()); goto cleanup;
	}
	owner.epoll = mux_epoll_create1(0);
	if (owner.epoll < 0) { fail(&owner, mux_errno()); goto cleanup; }
	struct epoll_event listen_event = { .events = EPOLLIN, .data.u64 = 0 };
	if (mux_epoll_ctl(owner.epoll, EPOLL_CTL_ADD, owner.listener, &listen_event) < 0) {
		fail(&owner, mux_errno()); goto cleanup;
	}
	owner.listener_added = true;
	int ret = mux_worker_listen_epoll(worker, owner.listener, owner.epoll);
	if (ret != 0) { fail(&owner, ret < 0 ? -ret : ret); goto cleanup; }
	if (atomic_load(&service->stop)) { goto cleanup; }
	mux_worker_ready(worker);
	/* Stacks that advance only while polled never wait. The others wait in
	 * mux_epoll_wait, which also lets Caladan's and Seastar's runtimes run:
	 * no yield of our own, which on some stacks is a sleep of 55 us. */
	const int timeout = mux_worker_capabilities() & MUX_WORKER_BUSY_POLL ? 0 : 10;
	uint64_t sweep = now_ms() + KB_SWEEP_MS;
	while (!atomic_load(&service->stop)) {
		struct epoll_event events[KB_EVENTS];
		int count = mux_epoll_wait(owner.epoll, events, KB_EVENTS, timeout);
		if (count < 0) {
			int error = mux_errno();
			if (!retry(error)) { fail(&owner, error); }
			continue;
		}
		owner.now = now_ms();
		for (int i = 0; i < count && !atomic_load(&service->stop); ++i) {
			uint64_t key = events[i].data.u64;
			if (key == 0) { accept_clients(&owner); }
			else if (key <= service->limit) { serve(&owner, key - 1, events[i].events); }
		}
		if (owner.now >= sweep) {
			for (unsigned i = 0; i < service->limit; ++i) {
				if (owner.clients[i] && owner.now >= owner.clients[i]->deadline) { close_client(&owner, i); }
			}
			sweep = owner.now + KB_SWEEP_MS;
		}
	}
cleanup:
	if (owner.clients) {
		for (unsigned i = 0; i < service->limit; ++i) { close_client(&owner, i); }
	}
	if (owner.listener >= 0) {
		if (owner.listener_added && mux_epoll_ctl(owner.epoll, EPOLL_CTL_DEL, owner.listener, NULL) < 0) {
			fail(&owner, mux_errno());
		}
		if (mux_close(owner.listener) < 0) { fail(&owner, mux_errno()); }
	}
	if (owner.epoll >= 0 && mux_close(owner.epoll) < 0) { fail(&owner, mux_errno()); }
	kb_query_free(owner.query);
	kb_free(owner.input);
	kb_free(owner.output);
	kb_free(owner.clients);
}

static unsigned number(const char *value, unsigned maximum)
{
	char *end;
	errno = 0;
	unsigned long parsed = strtoul(value, &end, 10);
	return errno || !*value || *end || parsed == 0 || parsed > maximum ? 0 : parsed;
}
/* The owners' statistics at <path>, rewritten whole by a rename: each owner's
 * accepted connections so far, {"owners": [{"accepted": N}, ...]} in owner
 * order. Returns 0, or -1 with errno. */
static int write_stats(const char *path, struct kb_service *service)
{
	size_t length = strlen(path);
	char *temporary = malloc(length + sizeof(".XXXXXX"));
	if (temporary == NULL) { return -1; }
	memcpy(temporary, path, length);
	memcpy(temporary + length, ".XXXXXX", sizeof(".XXXXXX"));
	int fd = mkstemp(temporary), error = 0;
	FILE *file = fd < 0 ? NULL : fdopen(fd, "w");
	if (file == NULL) {
		error = errno;
		if (fd >= 0) { close(fd); unlink(temporary); }
	} else {
		fchmod(fd, 0644);
		fputs("{\"owners\": [", file);
		for (unsigned i = 0; i < service->workers; ++i) {
			fprintf(file, "%s{\"accepted\": %" PRIu64 "}", i ? ", " : "",
			        atomic_load_explicit(&service->owners[i].accepted, memory_order_relaxed));
		}
		fputs("]}\n", file);
		if (ferror(file)) { error = errno ? errno : EIO; }
		if (fclose(file) != 0 && !error) { error = errno; }
		if (!error && rename(temporary, path) != 0) { error = errno; }
		if (error) { unlink(temporary); }
	}
	free(temporary);
	errno = error;
	return error ? -1 : 0;
}
int kb_controller(int argc, char **argv)
{
	struct kb_service service = { .workers = 1, .limit = 128, .idle_ms = 1000 };
	service.address.sin_family = AF_INET;
	service.address.sin_port = htons(5353);
	inet_pton(AF_INET, "127.0.0.1", &service.address.sin_addr);
	const char *config = NULL;
	for (int i = 1; i < argc; ++i) {
		if (strcmp(argv[i], "--version") == 0) {
			printf("Knot DNS 3.6.2 / Stackbench TCP / %s\n", kb_backend());
			return 0;
		}
		if (i + 1 == argc) { return 2; }
		const char *option = argv[i++], *value = argv[i];
		if (!strcmp(option, "--config")) { config = value; }
		else if (!strcmp(option, "--address")) {
			if (inet_pton(AF_INET, value, &service.address.sin_addr) != 1) { return 2; }
		} else if (!strcmp(option, "--port")) {
			unsigned port = number(value, 65535);
			if (!port) { return 2; }
			service.address.sin_port = htons(port);
		} else if (!strcmp(option, "--workers")) {
			service.workers = number(value, KB_MAX_WORKERS);
			if (!service.workers) { return 2; }
		} else if (!strcmp(option, "--max-clients")) {
			service.limit = number(value, 4096);
			if (!service.limit) { return 2; }
		} else if (!strcmp(option, "--idle-ms")) {
			service.idle_ms = number(value, 600000);
			if (!service.idle_ms) { return 2; }
		} else if (!strcmp(option, "--duration-ms")) {
			service.duration_ms = number(value, 3600000);
			if (!service.duration_ms) { return 2; }
		} else { return 2; }
	}
	if (config == NULL) { return 2; }
	struct sigaction action = { .sa_handler = signal_stop };
	sigemptyset(&action.sa_mask);
	sigaction(SIGTERM, &action, NULL);
	sigaction(SIGINT, &action, NULL);
	signal(SIGPIPE, SIG_IGN);
	service.engine = kb_engine_load(config);
	if (service.engine == NULL) { return 1; }
	/* Where KNOT_MUX_STATS names a file, the controller rewrites the owners'
	 * statistics there every KB_STATS_PERIOD_MS while serving, and once more
	 * after the owners joined. */
	const char *stats = getenv("KNOT_MUX_STATS");
	if (stats != NULL && *stats == '\0') { stats = NULL; }
	bool served = false, warned = false;
	struct mux_worker_config configs[KB_MAX_WORKERS];
	for (unsigned i = 0; i < service.workers; ++i) {
		service.owners[i].service = &service;
		configs[i] = (struct mux_worker_config){ .index = i, .cpu = -1, .arg = &service.owners[i] };
	}
	struct mux_worker_group *group = NULL;
	int result = mux_workers_start(&group, service.workers, configs, run_owner);
	bool coordinated = getenv("EVALSYNC_EXPERIMENT_ID") && getenv("EVALSYNC_CLIENT_ID");
	bool measuring = false;
	if (result == 0 && !atomic_load(&service.error) && !interrupted) {
		if (coordinated) {
			result = evalsync_init_env();
			if (result == 0) { result = evalsync_ready(); }
			if (result == 0) { result = evalsync_measure_start(); measuring = result == 0; }
		}
		if (result == 0) {
			printf("Knot DNS 3.6.2 backend=%s workers=%u ready\n", kb_backend(), service.workers);
			fflush(stdout);
			served = true;
			uint64_t deadline = service.duration_ms ? now_ms() + service.duration_ms : UINT64_MAX;
			uint64_t rewrite = 0;
			while (!interrupted && !atomic_load(&service.stop) && now_ms() < deadline) {
				if (stats && now_ms() >= rewrite) {
					if (write_stats(stats, &service) != 0 && !warned) {
						warned = true;
						fprintf(stderr, "Knot owners: cannot write %s: %s\n", stats, strerror(errno));
					}
					rewrite = now_ms() + KB_STATS_PERIOD_MS;
				}
				struct timespec delay = { .tv_nsec = 10000000 };
				nanosleep(&delay, NULL);
			}
		}
	}
	atomic_store(&service.stop, true);
	if (group) {
		int joined = mux_workers_join(group);
		if (result == 0) { result = joined; }
	}
	if (stats && served && write_stats(stats, &service) != 0) {
		fprintf(stderr, "Knot owners: cannot write %s: %s\n", stats, strerror(errno));
		if (result == 0) { result = -EIO; }
	}
	if (measuring) {
		if (result || atomic_load(&service.error)) { evalsync_abort(); }
		else if (evalsync_measure_end() != 0 || evalsync_stop() != 0) { result = -EIO; }
	}
	if (coordinated) { evalsync_fini(); }
	kb_engine_free(service.engine);
	int error = atomic_load(&service.error);
	if (result || error) {
		fprintf(stderr, "Knot worker lifecycle failed: start/join=%d network=%d\n", result, error);
		return 1;
	}
	return 0;
}
