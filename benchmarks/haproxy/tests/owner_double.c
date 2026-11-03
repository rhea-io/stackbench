/*
 * SIMULATION ONLY: hermetic socket-mux test double for the HAProxy port.
 *
 * It replaces the socket-mux and stack-executor entry points used by the
 * patched HAProxy so that the real HAProxy binary can be checked for
 * owner-local descriptor state without a userspace network engine. It is not
 * a network engine and its results are never evidence for a real backend.
 *
 * - Every owner (worker) numbers its handles independently from the same
 *   base, lowest free first, so two owners hold identical integers.
 * - Handles are backed by kernel sockets the double keeps to itself; the
 *   handle integers are never native descriptors of the process.
 * - The controller holds a native canary socketpair at the integers owners
 *   use for their first client and server connections, with unread bytes
 *   queued on both ends, and placeholder native descriptors on every other
 *   handle integer. Each must still be open and unchanged at exit.
 * - Every call records the owner thread issuing it. A call from a thread
 *   that is not an owner, or on a handle the calling owner does not hold,
 *   is a violation, as is any libc socket call (linked with --wrap) on a
 *   handle integer.
 * - Receive flags other than MSG_DONTWAIT/MSG_PEEK, send flags other than
 *   MSG_DONTWAIT/MSG_NOSIGNAL, edge-triggered registrations and network
 *   waits longer than the 1 ms doorbell slice are violations too.
 * - TEST OVERRIDE (net_mux.c NET_MUX_TEST_FD_RANGE): each owner's descriptor
 *   range is the handle range, which does not start at 0, so the owners'
 *   tables are reserved for it alone and indexed from its base, as on VPP.
 *
 * - Like Seastar's executor, the double runs a fixed number of shards: a
 *   worker spawned on an index which names no shard is refused with
 *   -EINVAL, one on a busy shard with -EBUSY. HAProxy probes them on the
 *   controller (TEST OVERRIDE NET_MUX_TEST_SHARDS) before any owner starts.
 * - Each owner's yields before its initialization (its descriptor-range
 *   query) are counted, which shows whether it waited for its init turn.
 * - The controller entry's return is reported: the point at which the real
 *   executors run their cleanup after the entry.
 *
 * Violations print a message and exit with status 86. The trace file named
 * by HAPTEST_TRACE receives one line per owner-visible event.
 *
 * Environment:
 *   HAPTEST_TRACE        trace file (optional)
 *   HAPTEST_HANDLE_BASE  first handle integer (default 64)
 *   HAPTEST_SLOTS        handle integers per owner (default 256)
 *   HAPTEST_OVER_HANDLE  first accept on owner 0 returns this integer
 *   HAPTEST_STALE_EVENTS replay the last event of a closed handle once its
 *                        integer is reused by the same owner
 *   HAPTEST_START_DELAY_MS once every owner is ready, wait this long before
 *                        reporting the start to the controller
 *   HAPTEST_CONCURRENT_START start every owner at once, then wait for all of
 *                        them, as Seastar's executor does (default: each
 *                        once the previous one is ready, as the others do)
 *   HAPTEST_OWNER0_INIT_DELAY_MS owner 0 waits this long when its
 *                        initialization starts, holding the init turn
 *   HAPTEST_SHARDS       shards of the simulated executor (required once
 *                        HAProxy probes them)
 */

#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <stdarg.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/ioctl.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/uio.h>
#include <unistd.h>

#include <socket_mux.h>
#include <socket_mux_worker.h>

#define DBL_MAX_OWNERS 4
#define DBL_MAX_SLOTS  1024
#define DBL_CANARY_LEN 8

enum { DBL_FREE = 0, DBL_SOCK, DBL_EPOLL };

struct dbl_slot {
	int kind;
	int real;              /* backing kernel descriptor */
	int listening;
	unsigned long serial;  /* allocation number, to detect reuse */
	int registered;        /* last registration still in place */
	uint64_t last_data;    /* last registered user data */
	int has_data;
	unsigned long long rx, tx;
	unsigned drains;
};

struct dbl_stale {
	int handle;
	unsigned long serial;  /* allocation that was closed */
	uint64_t data;
	int pending;
};

struct dbl_owner {
	struct dbl_slot slot[DBL_MAX_SLOTS];
	struct dbl_slot over;  /* HAPTEST_OVER_HANDLE */
	unsigned long serials;
	struct dbl_stale stale[16];
};

struct stack_worker {
	pthread_t thread;
	struct stack_worker_config config;
	stack_worker_fn fn;
	atomic_int ready;
	int error;
	int listened;
	int standalone;        /* spawned, not an owner */
};

struct stack_worker_group {
	unsigned count;
	struct stack_worker workers[];
};

static struct dbl_owner owners[DBL_MAX_OWNERS];
static __thread int self = -1;
static __thread struct stack_worker *current;
static __thread int init_started, init_yields;
static int base = 64, slots = 256, over_handle = -1, stale_events, start_delay;
static int concurrent_start, owner0_init_delay, shards = -1;
static struct stack_worker_group *live_group;
static atomic_int over_used;
static FILE *trace;
static pthread_mutex_t trace_lock = PTHREAD_MUTEX_INITIALIZER;
static struct { dev_t dev; ino_t ino; } guard_id[DBL_MAX_SLOTS];
static int canary[2];

/* libc entry points reached through --wrap */
int __real_close(int fd);
int __real_socket(int domain, int type, int protocol);
int __real_shutdown(int fd, int how);
int __real_bind(int fd, const struct sockaddr *addr, socklen_t len);
int __real_connect(int fd, const struct sockaddr *addr, socklen_t len);
int __real_listen(int fd, int backlog);
int __real_accept(int fd, struct sockaddr *addr, socklen_t *len);
int __real_accept4(int fd, struct sockaddr *addr, socklen_t *len, int flags);
ssize_t __real_recv(int fd, void *buf, size_t len, int flags);
ssize_t __real_recvfrom(int fd, void *buf, size_t len, int flags, struct sockaddr *addr, socklen_t *alen);
ssize_t __real_recvmsg(int fd, struct msghdr *msg, int flags);
ssize_t __real_send(int fd, const void *buf, size_t len, int flags);
ssize_t __real_sendto(int fd, const void *buf, size_t len, int flags, const struct sockaddr *addr, socklen_t alen);
ssize_t __real_sendmsg(int fd, const struct msghdr *msg, int flags);
int __real_setsockopt(int fd, int level, int name, const void *val, socklen_t len);
int __real_getsockopt(int fd, int level, int name, void *val, socklen_t *len);
int __real_getsockname(int fd, struct sockaddr *addr, socklen_t *len);
int __real_getpeername(int fd, struct sockaddr *addr, socklen_t *len);
ssize_t __real_read(int fd, void *buf, size_t len);
ssize_t __real_write(int fd, const void *buf, size_t len);
ssize_t __real_readv(int fd, const struct iovec *iov, int cnt);
ssize_t __real_writev(int fd, const struct iovec *iov, int cnt);
int __real_epoll_ctl(int ep, int op, int fd, struct epoll_event *ev);
int __real_epoll_wait(int ep, struct epoll_event *ev, int max, int timeout);
int __real_fcntl(int fd, int cmd, ...);

static void tracef(const char *fmt, ...) __attribute__((format(printf, 1, 2)));
static void tracef(const char *fmt, ...)
{
	va_list ap;

	if (!trace)
		return;
	pthread_mutex_lock(&trace_lock);
	va_start(ap, fmt);
	vfprintf(trace, fmt, ap);
	va_end(ap);
	fputc('\n', trace);
	pthread_mutex_unlock(&trace_lock);
}

static void violation(const char *fmt, ...) __attribute__((noreturn, format(printf, 1, 2)));
static void violation(const char *fmt, ...)
{
	char msg[512];
	va_list ap;

	va_start(ap, fmt);
	vsnprintf(msg, sizeof(msg), fmt, ap);
	va_end(ap);
	fprintf(stderr, "socket-mux test double (simulation): VIOLATION: %s\n", msg);
	tracef("violation %s", msg);
	if (trace)
		fflush(trace);
	_exit(86);
}

static int guarded(int fd)
{
	return (fd >= base && fd < base + slots) || (over_handle >= 0 && fd == over_handle);
}

static void native_check(const char *op, int fd)
{
	if (guarded(fd))
		violation("libc %s() on descriptor %d, an engine handle integer held natively by the canary%s",
		          op, fd, self >= 0 ? " (from an owner thread)" : "");
}

static int env_int(const char *name, int def)
{
	const char *v = getenv(name);

	return v && *v ? atoi(v) : def;
}

/* Returns the calling owner, or reports a violation for <op>. */
static struct dbl_owner *caller(const char *op, int handle)
{
	if (self < 0 || !current)
		violation("%s(%d) called outside of a network owner", op, handle);
	return &owners[self];
}

/* Returns the calling owner's slot for <handle>, which must hold <kind>. */
static struct dbl_slot *own(const char *op, int handle, int kind)
{
	struct dbl_owner *o = caller(op, handle);
	struct dbl_slot *s;

	if (over_handle >= 0 && handle == over_handle) {
		s = &o->over;
		if (s->kind == DBL_FREE)
			violation("owner %d: %s(%d) on a handle it does not hold", self, op, handle);
		if (strcmp(op, "fcntl") != 0 && strcmp(op, "close") != 0)
			violation("owner %d: %s(%d) on a handle outside of its descriptor table, which must only be closed",
			          self, op, handle);
		return s;
	}
	if (handle < base || handle >= base + slots)
		violation("owner %d: %s(%d) on a handle it never received", self, op, handle);
	s = &o->slot[handle - base];
	if (s->kind == DBL_FREE)
		violation("owner %d: %s(%d) on a handle it does not hold", self, op, handle);
	if (kind && s->kind != kind)
		violation("owner %d: %s(%d) on a handle of the wrong kind", self, op, handle);
	return s;
}

static int alloc_handle(int kind, int real)
{
	struct dbl_owner *o = &owners[self];
	int i;

	for (i = 0; i < slots; i++) {
		struct dbl_slot *s = &o->slot[i];

		if (s->kind != DBL_FREE)
			continue;
		memset(s, 0, sizeof(*s));
		s->kind = kind;
		s->real = real;
		s->serial = ++o->serials;
		return base + i;
	}
	__real_close(real);
	errno = EMFILE;
	return -1;
}

/* socket-mux operations */

int mux_socket(int domain, int type, int protocol)
{
	int real, h;

	caller("socket", -1);
	real = __real_socket(domain, type | SOCK_CLOEXEC, protocol);
	if (real < 0)
		return -1;
	h = alloc_handle(DBL_SOCK, real);
	tracef("socket owner=%d h=%d", self, h);
	return h;
}

int mux_close(int fd)
{
	struct dbl_slot *s = own("close", fd, 0);
	struct dbl_owner *o = &owners[self];
	int ret, i;

	ret = __real_close(s->real);
	tracef("close owner=%d h=%d kind=%s rx=%llu tx=%llu drains=%u", self, fd,
	       s->kind == DBL_EPOLL ? "epoll" : s->listening ? "listener" : "socket",
	       s->rx, s->tx, s->drains);
	if (stale_events && s->has_data && s != &o->over) {
		for (i = 0; i < 16; i++) {
			if (!o->stale[i].pending) {
				o->stale[i] = (struct dbl_stale){ fd, s->serial, s->last_data, 1 };
				break;
			}
		}
	}
	s->kind = DBL_FREE;
	return ret;
}

int mux_shutdown(int fd, int how)
{
	struct dbl_slot *s = own("shutdown", fd, DBL_SOCK);

	tracef("shutdown owner=%d h=%d how=%d", self, fd, how);
	return __real_shutdown(s->real, how);
}

int mux_bind(int fd, const struct sockaddr *addr, socklen_t len)
{
	return __real_bind(own("bind", fd, DBL_SOCK)->real, addr, len);
}

int mux_connect(int fd, const struct sockaddr *addr, socklen_t len)
{
	struct dbl_slot *s = own("connect", fd, DBL_SOCK);
	int ret = __real_connect(s->real, addr, len);
	int err = errno;

	tracef("connect owner=%d h=%d", self, fd);
	errno = err;
	return ret;
}

int mux_listen(int fd, int backlog)
{
	struct dbl_slot *s = own("listen", fd, DBL_SOCK);
	int ret = __real_listen(s->real, backlog);

	if (ret == 0) {
		s->listening = 1;
		tracef("listen owner=%d h=%d", self, fd);
	}
	return ret;
}

int mux_listen_postprocess(int fd)
{
	if (!own("listen_postprocess", fd, DBL_SOCK)->listening)
		violation("owner %d: listen post-processing on handle %d before listen()", self, fd);
	return 0;
}

int mux_accept(int fd, struct sockaddr *addr, socklen_t *len)
{
	struct dbl_slot *s = own("accept", fd, DBL_SOCK);
	int real, h;

	if (!s->listening)
		violation("owner %d: accept on handle %d which is not listening", self, fd);
	/* like Linux and gVisor: the accepted socket is blocking */
	real = __real_accept4(s->real, addr, len, SOCK_CLOEXEC);
	if (real < 0)
		return -1;
	if (over_handle >= 0 && self == 0 && !atomic_exchange(&over_used, 1)) {
		struct dbl_slot *ov = &owners[self].over;

		memset(ov, 0, sizeof(*ov));
		ov->kind = DBL_SOCK;
		ov->real = real;
		tracef("accept owner=%d h=%d", self, over_handle);
		return over_handle;
	}
	h = alloc_handle(DBL_SOCK, real);
	tracef("accept owner=%d h=%d", self, h);
	return h;
}

int mux_fcntl(int fd, int cmd, ...)
{
	struct dbl_slot *s = own("fcntl", fd, DBL_SOCK);
	va_list ap;
	long arg;

	va_start(ap, cmd);
	arg = va_arg(ap, long);
	va_end(ap);
	if (cmd != F_GETFL && cmd != F_SETFL)
		violation("owner %d: fcntl(%d, %d) is not a socket-mux operation", self, fd, cmd);
	return __real_fcntl(s->real, cmd, arg);
}

int mux_getsockopt(int fd, int level, int name, void *val, socklen_t *len)
{
	return __real_getsockopt(own("getsockopt", fd, DBL_SOCK)->real, level, name, val, len);
}

int mux_setsockopt(int fd, int level, int name, const void *val, socklen_t len)
{
	return __real_setsockopt(own("setsockopt", fd, DBL_SOCK)->real, level, name, val, len);
}

int mux_getsockname(int fd, struct sockaddr *addr, socklen_t *len)
{
	return __real_getsockname(own("getsockname", fd, DBL_SOCK)->real, addr, len);
}

int mux_getpeername(int fd, struct sockaddr *addr, socklen_t *len)
{
	return __real_getpeername(own("getpeername", fd, DBL_SOCK)->real, addr, len);
}

ssize_t mux_recv(int fd, void *buf, size_t len, int flags)
{
	struct dbl_slot *s = own("recv", fd, DBL_SOCK);
	ssize_t ret;
	int err;

	if (flags & ~(MSG_DONTWAIT | MSG_PEEK))
		violation("owner %d: recv(%d) with flags 0x%x, engines only accept MSG_DONTWAIT and MSG_PEEK",
		          self, fd, flags);
	ret = __real_recv(s->real, buf, len, flags);
	err = errno;
	if (ret > 0 && !(flags & MSG_PEEK))
		s->rx += ret;
	if (flags == MSG_DONTWAIT) {
		/* only sock_drain() uses exactly these flags */
		s->drains++;
		tracef("drain owner=%d h=%d ret=%zd", self, fd, ret);
	}
	errno = err;
	return ret;
}

ssize_t mux_send(int fd, const void *buf, size_t len, int flags)
{
	struct dbl_slot *s = own("send", fd, DBL_SOCK);
	ssize_t ret;

	if (flags & ~(MSG_DONTWAIT | MSG_NOSIGNAL))
		violation("owner %d: send(%d) with flags 0x%x, engines reject MSG_MORE and other flags",
		          self, fd, flags);
	ret = __real_send(s->real, buf, len, flags | MSG_NOSIGNAL);
	if (ret > 0)
		s->tx += ret;
	return ret;
}

int mux_epoll_create1(int flags)
{
	int real, h;

	caller("epoll_create1", -1);
	real = epoll_create1(EPOLL_CLOEXEC);
	if (real < 0)
		return -1;
	h = alloc_handle(DBL_EPOLL, real);
	tracef("epoll owner=%d h=%d", self, h);
	return h;
}

int mux_epoll_ctl(int epfd, int op, int fd, struct epoll_event *event)
{
	struct dbl_slot *ep = own("epoll_ctl", epfd, DBL_EPOLL);
	struct dbl_slot *s = own("epoll_ctl", fd, DBL_SOCK);
	int ret;

	if (s == &owners[self].over)
		violation("owner %d: registered handle %d, which is outside of its descriptor table", self, fd);
	if (event && (event->events & EPOLLET))
		violation("owner %d: edge-triggered registration of handle %d", self, fd);
	ret = __real_epoll_ctl(ep->real, op, s->real, event);
	if (ret == 0) {
		if (op == EPOLL_CTL_DEL)
			s->registered = 0;
		else {
			s->registered = 1;
			s->last_data = event->data.u64;
			s->has_data = 1;
		}
		if (s->listening)
			tracef("listener-poll owner=%d h=%d op=%s events=0x%x", self, fd,
			       op == EPOLL_CTL_ADD ? "add" : op == EPOLL_CTL_MOD ? "mod" : "del",
			       op == EPOLL_CTL_DEL ? 0 : event->events);
	}
	return ret;
}

int mux_epoll_timeout(int timeout)
{
	/* like the kernel: waits are honoured */
	return timeout;
}

int mux_epoll_wait(int epfd, struct epoll_event *events, int maxevents, int timeout)
{
	struct dbl_slot *ep = own("epoll_wait", epfd, DBL_EPOLL);
	struct dbl_owner *o = &owners[self];
	int injected = 0, ret, i;

	if (timeout < 0 || timeout > 1)
		violation("owner %d: network wait of %d ms, longer than the 1 ms doorbell slice", self, timeout);
	for (i = 0; i < 16 && injected < maxevents - 1; i++) {
		struct dbl_stale *st = &o->stale[i];
		struct dbl_slot *s;

		if (!st->pending)
			continue;
		s = &o->slot[st->handle - base];
		if (s->kind != DBL_SOCK || s->serial == st->serial || !s->registered)
			continue;
		/* the integer was reused: replay the old instance's event */
		events[injected].events = EPOLLIN | EPOLLOUT | EPOLLERR | EPOLLHUP | EPOLLRDHUP;
		events[injected].data.u64 = st->data;
		injected++;
		st->pending = 0;
		tracef("stale-injected owner=%d h=%d", self, st->handle);
	}
	ret = __real_epoll_wait(ep->real, events + injected, maxevents - injected, injected ? 0 : timeout);
	if (ret < 0)
		return injected ? injected : ret;
	return ret + injected;
}

/* TEST OVERRIDE of net_fd_range(): the handle range of the calling owner.
 * HAPTEST_OVER_HANDLE lies outside of it.
 */
int haptest_fd_range(int *first, int *count)
{
	caller("fd_range", -1);
	if (!init_started) {
		init_started = 1;
		if (self == 0 && owner0_init_delay) {
			tracef("init-delay owner=0 ms=%d", owner0_init_delay);
			usleep(owner0_init_delay * 1000);
		}
		tracef("init-start owner=%d after-yields=%d", self, init_yields);
	}
	*first = base;
	*count = slots;
	tracef("fd-range owner=%d first=%d count=%d", self, base, slots);
	return 0;
}

/* stack-executor operations */

static void *owner_entry(void *arg)
{
	struct stack_worker *w = arg;
	int i, expected = 0;

	current = w;
	self = w->config.index;
	tracef("owner-start owner=%d", self);
	w->fn(w, w->config.arg);
	if (!init_started)
		tracef("init-never owner=%d after-yields=%d", self, init_yields);
	for (i = 0; i < slots; i++)
		if (owners[self].slot[i].kind != DBL_FREE)
			violation("owner %d returned with handle %d still open", self, base + i);
	if (owners[self].over.kind != DBL_FREE)
		violation("owner %d returned with handle %d still open", self, over_handle);
	tracef("owner-exit owner=%d", self);
	atomic_compare_exchange_strong(&w->ready, &expected, -ECANCELED);
	self = -1;
	current = NULL;
	return NULL;
}

int stack_workers_start(struct stack_worker_group **out, unsigned count,
                        const struct stack_worker_config *configs, stack_worker_fn fn)
{
	struct stack_worker_group *g;
	unsigned i;
	int ret;

	*out = NULL;
	if (self >= 0)
		return -EPERM;
	if (!count || count > DBL_MAX_OWNERS)
		return -EINVAL;
	g = calloc(1, sizeof(*g) + count * sizeof(g->workers[0]));
	if (!g)
		return -ENOMEM;
	for (i = 0; i < count; i++) {
		if (configs[i].index != i || configs[i].cpu != -1)
			violation("owner %u started with index %u cpu %d", i, configs[i].index, configs[i].cpu);
		g->workers[i].config = configs[i];
		g->workers[i].fn = fn;
	}
	live_group = g;
	if (concurrent_start) {
		/* like Seastar's executor: every owner at once, then each
		 * one's readiness, returning the first failure seen
		 */
		for (i = 0; i < count; i++) {
			ret = pthread_create(&g->workers[i].thread, NULL, owner_entry, &g->workers[i]);
			if (ret)
				return *out ? -ret : (live_group = NULL, free(g), -ret);
			g->count++;
			*out = g;
		}
		tracef("start-concurrent owners=%u", count);
		for (;;) {
			unsigned ready = 0;

			for (i = 0; i < count; i++) {
				ret = atomic_load(&g->workers[i].ready);
				if (ret < 0)
					return ret;
				ready += ret == 1;
			}
			if (ready == count)
				break;
			usleep(100);
		}
	}
	/* like the other executors: one owner at a time, each once the
	 * previous one reported ready
	 */
	for (i = 0; !concurrent_start && i < count; i++) {
		ret = pthread_create(&g->workers[i].thread, NULL, owner_entry, &g->workers[i]);
		if (ret)
			return *out ? -ret : (live_group = NULL, free(g), -ret);
		g->count++;
		*out = g;
		while (!(ret = atomic_load(&g->workers[i].ready)))
			usleep(100);
		if (ret < 0)
			return ret;
	}
	if (start_delay) {
		tracef("start-delay ms=%d", start_delay);
		usleep(start_delay * 1000);
	}
	return 0;
}

void stack_worker_ready(struct stack_worker *w)
{
	int expected = 0;

	if (w != current)
		violation("ready reported for another owner");
	if (w->standalone)
		tracef("probe-ready shard=%u", w->config.index);
	else
		tracef("ready owner=%d listeners=%d", self, w->listened);
	atomic_compare_exchange_strong(&w->ready, &expected, 1);
}

int stack_worker_listen_epoll(struct stack_worker *w, int listenfd, int epollfd)
{
	if (w != current)
		violation("listen_epoll for another owner");
	if (!own("listen_epoll", listenfd, DBL_SOCK)->listening)
		violation("owner %d: listen_epoll on handle %d which is not listening", self, listenfd);
	own("listen_epoll", epollfd, DBL_EPOLL);
	w->listened++;
	tracef("listen-epoll owner=%d h=%d epoll=%d", self, listenfd, epollfd);
	return 0;
}

int stack_workers_join(struct stack_worker_group *g)
{
	int error = 0;
	unsigned i;

	if (self >= 0)
		return -EPERM;
	for (i = 0; i < g->count; i++) {
		int ready;

		pthread_join(g->workers[i].thread, NULL);
		ready = atomic_load(&g->workers[i].ready);
		if (!error && ready < 0 && ready != -ECANCELED)
			error = ready;
	}
	if (g == live_group)
		live_group = NULL;
	free(g);
	return error;
}

static void *spawned_entry(void *arg)
{
	struct stack_worker *w = arg;
	int expected = 0;

	/* not an owner: any engine call is a violation */
	current = w;
	w->fn(w, w->config.arg);
	atomic_compare_exchange_strong(&w->ready, &expected, -ECANCELED);
	current = NULL;
	return NULL;
}

/* Spawns a worker on shard <config->index> as Seastar's executor does. */
int stack_worker_spawn(struct stack_worker **out, const struct stack_worker_config *config,
                       stack_worker_fn fn)
{
	struct stack_worker *w;
	int ret;

	*out = NULL;
	if (self >= 0 || current)
		violation("worker spawned from a worker");
	if (shards < 0)
		violation("HAProxy probed the executor's shards, HAPTEST_SHARDS is not set");
	if (config->cpu != -1)
		violation("worker spawned with cpu %d", config->cpu);
	if (config->index >= (unsigned)shards)
		ret = -EINVAL;
	else if (live_group && config->index < live_group->count)
		ret = -EBUSY;
	else if (!(w = calloc(1, sizeof(*w))))
		ret = -ENOMEM;
	else {
		w->config = *config;
		w->fn = fn;
		w->standalone = 1;
		ret = -pthread_create(&w->thread, NULL, spawned_entry, w);
		if (ret)
			free(w);
		else
			*out = w;
	}
	tracef("spawn shard=%u shards=%d ret=%d", config->index, shards, ret);
	return ret;
}

int stack_worker_join(struct stack_worker *w)
{
	int ready;

	if (self >= 0 || current)
		violation("worker joined from a worker");
	if (!w->standalone)
		return -EINVAL;
	pthread_join(w->thread, NULL);
	ready = atomic_load(&w->ready);
	tracef("join shard=%u ready=%d", w->config.index, ready);
	free(w);
	return ready < 0 ? ready : 0;
}

void stack_worker_yield(void)
{
	if (self >= 0 && !init_started)
		init_yields++;
	sched_yield();
}

/* Controller: canary and placeholders on every handle integer. */

static void record_guard(int fd)
{
	struct stat st;

	if (fstat(fd, &st) != 0)
		violation("cannot stat guard descriptor %d", fd);
	guard_id[fd - base].dev = st.st_dev;
	guard_id[fd - base].ino = st.st_ino;
}

static void verify_at_exit(void)
{
	char buf[DBL_CANARY_LEN + 1];
	struct stat st;
	int fd, i, pending;

	for (fd = base; fd < base + slots; fd++) {
		if (fstat(fd, &st) != 0)
			violation("native descriptor %d (canary or placeholder) was closed", fd);
		if (st.st_dev != guard_id[fd - base].dev || st.st_ino != guard_id[fd - base].ino)
			violation("native descriptor %d (canary or placeholder) was replaced", fd);
	}
	for (i = 0; i < 2; i++) {
		if (ioctl(canary[i], FIONREAD, &pending) != 0 || pending != DBL_CANARY_LEN)
			violation("canary %d has %d unread bytes instead of %d", canary[i], pending, DBL_CANARY_LEN);
		memset(buf, 0, sizeof(buf));
		if (__real_recv(canary[i], buf, DBL_CANARY_LEN, MSG_PEEK | MSG_DONTWAIT) != DBL_CANARY_LEN ||
		    memcmp(buf, i ? "CANARY-1" : "CANARY-0", DBL_CANARY_LEN) != 0)
			violation("canary %d content changed", canary[i]);
	}
	for (i = 0; i < DBL_MAX_OWNERS; i++) {
		int s;

		for (s = 0; s < slots; s++)
			if (owners[i].slot[s].kind != DBL_FREE)
				violation("owner %d left handle %d open", i, base + s);
	}
	fprintf(stderr, "socket-mux test double (simulation): canary socketpair %d/%d intact with %d unread bytes each, "
	        "placeholders %d-%d intact, every owner handle closed\n",
	        canary[0], canary[1], DBL_CANARY_LEN, base, base + slots - 1);
	tracef("verdict ok");
	if (trace)
		fflush(trace);
}

int stack_controller_run(int argc, char **argv, int (*entry)(int, char **))
{
	const char *path = getenv("HAPTEST_TRACE");
	struct rlimit lim;
	int sp[2], null, fd, ret;

	base = env_int("HAPTEST_HANDLE_BASE", 64);
	slots = env_int("HAPTEST_SLOTS", 256);
	over_handle = env_int("HAPTEST_OVER_HANDLE", -1);
	stale_events = env_int("HAPTEST_STALE_EVENTS", 0);
	start_delay = env_int("HAPTEST_START_DELAY_MS", 0);
	concurrent_start = env_int("HAPTEST_CONCURRENT_START", 0);
	owner0_init_delay = env_int("HAPTEST_OWNER0_INIT_DELAY_MS", 0);
	shards = env_int("HAPTEST_SHARDS", -1);
	if (base < 16 || slots < 8 || slots > DBL_MAX_SLOTS)
		violation("bad handle range %d+%d", base, slots);
	if (over_handle >= 0 && over_handle < base + slots)
		violation("HAPTEST_OVER_HANDLE must be above the handle range");

	if (path) {
		trace = fopen(path, "w");
		if (!trace)
			violation("cannot open trace %s", path);
		setvbuf(trace, NULL, _IOLBF, 0);
	}

	/* only as far as the placeholders need: HAProxy sets the limit that
	 * bounds the owners' tables itself
	 */
	if (getrlimit(RLIMIT_NOFILE, &lim) == 0 && lim.rlim_cur < (rlim_t)(base + slots + 64)) {
		lim.rlim_cur = base + slots + 64;
		if (lim.rlim_cur > lim.rlim_max)
			lim.rlim_cur = lim.rlim_max;
		setrlimit(RLIMIT_NOFILE, &lim);
	}

	/* the canary: both ends hold unread bytes */
	if (socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, sp) != 0 ||
	    __real_write(sp[1], "CANARY-0", DBL_CANARY_LEN) != DBL_CANARY_LEN ||
	    __real_write(sp[0], "CANARY-1", DBL_CANARY_LEN) != DBL_CANARY_LEN)
		violation("cannot create the canary socketpair");
	/* the first client and server connections of each owner get these */
	canary[0] = base + 2;
	canary[1] = base + 3;
	if (dup3(sp[0], canary[0], O_CLOEXEC) < 0 || dup3(sp[1], canary[1], O_CLOEXEC) < 0)
		violation("cannot place the canary at %d/%d", canary[0], canary[1]);
	__real_close(sp[0]);
	__real_close(sp[1]);

	null = open("/dev/null", O_RDWR | O_CLOEXEC);
	if (null < 0)
		violation("cannot open /dev/null");
	for (fd = base; fd < base + slots; fd++) {
		if (fd != canary[0] && fd != canary[1] && dup3(null, fd, O_CLOEXEC) < 0)
			violation("cannot reserve native descriptor %d", fd);
		record_guard(fd);
	}
	__real_close(null);

	fprintf(stderr, "socket-mux test double (SIMULATION, not a network engine): owner handles %d-%d per owner, "
	        "native canary socketpair held by the controller at %d/%d\n",
	        base, base + slots - 1, canary[0], canary[1]);
	tracef("controller base=%d slots=%d canary=%d,%d", base, slots, canary[0], canary[1]);
	atexit(verify_at_exit);
	ret = entry(argc, argv);
	/* where the executors clean up after the entry */
	fprintf(stderr, "socket-mux test double (simulation): the controller entry returned %d\n", ret);
	tracef("entry-returned status=%d", ret);
	return ret;
}

/* libc socket calls must never name a handle integer */

int __wrap_close(int fd) { native_check("close", fd); return __real_close(fd); }
int __wrap_shutdown(int fd, int how) { native_check("shutdown", fd); return __real_shutdown(fd, how); }
int __wrap_bind(int fd, const struct sockaddr *a, socklen_t l) { native_check("bind", fd); return __real_bind(fd, a, l); }
int __wrap_connect(int fd, const struct sockaddr *a, socklen_t l) { native_check("connect", fd); return __real_connect(fd, a, l); }
int __wrap_listen(int fd, int b) { native_check("listen", fd); return __real_listen(fd, b); }
int __wrap_accept(int fd, struct sockaddr *a, socklen_t *l) { native_check("accept", fd); return __real_accept(fd, a, l); }
int __wrap_accept4(int fd, struct sockaddr *a, socklen_t *l, int f) { native_check("accept4", fd); return __real_accept4(fd, a, l, f); }
ssize_t __wrap_recv(int fd, void *b, size_t n, int f) { native_check("recv", fd); return __real_recv(fd, b, n, f); }
ssize_t __wrap_recvfrom(int fd, void *b, size_t n, int f, struct sockaddr *a, socklen_t *l) { native_check("recvfrom", fd); return __real_recvfrom(fd, b, n, f, a, l); }
ssize_t __wrap_recvmsg(int fd, struct msghdr *m, int f) { native_check("recvmsg", fd); return __real_recvmsg(fd, m, f); }
ssize_t __wrap_send(int fd, const void *b, size_t n, int f) { native_check("send", fd); return __real_send(fd, b, n, f); }
ssize_t __wrap_sendto(int fd, const void *b, size_t n, int f, const struct sockaddr *a, socklen_t l) { native_check("sendto", fd); return __real_sendto(fd, b, n, f, a, l); }
ssize_t __wrap_sendmsg(int fd, const struct msghdr *m, int f) { native_check("sendmsg", fd); return __real_sendmsg(fd, m, f); }
int __wrap_setsockopt(int fd, int lv, int n, const void *v, socklen_t l) { native_check("setsockopt", fd); return __real_setsockopt(fd, lv, n, v, l); }
int __wrap_getsockopt(int fd, int lv, int n, void *v, socklen_t *l) { native_check("getsockopt", fd); return __real_getsockopt(fd, lv, n, v, l); }
int __wrap_getsockname(int fd, struct sockaddr *a, socklen_t *l) { native_check("getsockname", fd); return __real_getsockname(fd, a, l); }
int __wrap_getpeername(int fd, struct sockaddr *a, socklen_t *l) { native_check("getpeername", fd); return __real_getpeername(fd, a, l); }
ssize_t __wrap_read(int fd, void *b, size_t n) { native_check("read", fd); return __real_read(fd, b, n); }
ssize_t __wrap_write(int fd, const void *b, size_t n) { native_check("write", fd); return __real_write(fd, b, n); }
ssize_t __wrap_readv(int fd, const struct iovec *v, int c) { native_check("readv", fd); return __real_readv(fd, v, c); }
ssize_t __wrap_writev(int fd, const struct iovec *v, int c) { native_check("writev", fd); return __real_writev(fd, v, c); }
int __wrap_epoll_ctl(int ep, int op, int fd, struct epoll_event *e) { native_check("epoll_ctl", ep); native_check("epoll_ctl", fd); return __real_epoll_ctl(ep, op, fd, e); }
int __wrap_epoll_wait(int ep, struct epoll_event *e, int m, int t) { native_check("epoll_wait", ep); return __real_epoll_wait(ep, e, m, t); }

int __wrap_fcntl(int fd, int cmd, ...)
{
	va_list ap;
	long arg;

	va_start(ap, cmd);
	arg = va_arg(ap, long);
	va_end(ap);
	native_check("fcntl", fd);
	return __real_fcntl(fd, cmd, arg);
}

int __wrap_socket(int domain, int type, int protocol)
{
	int fd = __real_socket(domain, type, protocol);

	if (self >= 0)
		tracef("native-socket owner=%d domain=%d type=%d", self, domain, type & 0xff);
	native_check("socket", fd);
	return fd;
}
