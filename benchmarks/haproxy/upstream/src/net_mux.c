/*
 * Socket-mux glue: owner descriptor operations and the worker lifecycle.
 *
 * This is the only HAProxy object (with ev_mux.c) that includes the
 * socket-mux headers. It provides the semantic adapters HAProxy needs on top
 * of the engine calls and drives HAProxy's threads through the socket-mux
 * worker API: the native controller runs main(), and each HAProxy thread is a
 * socket-mux worker owning its descriptors for its whole life.
 *
 * This file is part of the StackBench HAProxy port, not of HAProxy itself.
 * Copyright (c) 2025-2026 Minhu Wang. SPDX-License-Identifier: MIT
 */

#include <limits.h>
#include <pthread.h>
#include <sched.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/resource.h>

#include <socket_mux.h>
#include <socket_mux_worker.h>

#include <haproxy/net_mux.h>

/* What differs between the backends HAProxy is offered on:
 *  - net_fd_range(): the descriptor values the engine may hand to an owner,
 *    NET_MUX_FD_LIMIT values from 0 unless stated otherwise. The owner's
 *    tables are reserved for exactly this range and indexed directly by these
 *    values; any value outside of it is rejected where the descriptor is
 *    created.
 *  - NET_MUX_ACCEPT_BLOCKS: accept() returns a blocking socket.
 */
#if defined(USE_LINUX)
/* kernel descriptors, see net_fd_range() */
#define NET_MUX_ACCEPT_BLOCKS 1
#elif defined(USE_GVISOR)
/* One process-wide counter numbers sockets and epolls, is never reused and
 * stops at INT32_MAX (bridge/core.go, bridge/poll.go).
 */
#define NET_MUX_FD_LIMIT      INT_MAX
#define NET_MUX_ACCEPT_BLOCKS 1
#elif defined(USE_TAS)
/* Kernel eventfd numbers reserved by TAS, below its MAXSOCK of 1024 * 1024
 * (lib/sockets/manage_fd.c).
 */
#define NET_MUX_FD_LIMIT      (1024 * 1024)
#define NET_MUX_ACCEPT_BLOCKS 1
#elif defined(USE_VPP)
/* VCL handles are worker << 24 | session index (vcl_private.h), and the
 * adapter only accepts the calling worker's own handles. An owner's range is
 * the first NET_MUX_VPP_SESSIONS session indexes of its own VCL worker, which
 * bounds its live sessions (listeners, connections, its epoll and the closed
 * sessions VCL has not freed yet). It is kept small on purpose: VCL maps
 * VPP's shared-memory segments with MAP_FIXED at addresses VPP chose, which
 * would replace any part of a reservation they overlap.
 */
#define NET_MUX_VPP_SESSIONS  (1 << 20)
#define NET_MUX_ACCEPT_BLOCKS 0
int vppcom_worker_index(void);
#elif defined(USE_FSTACK)
/* Indexes into the FreeBSD file table, lowest free first from its
 * fd_reserve, below ff_getmaxfd(): kern.maxfilesperproc, or the descriptor
 * limit if lower, as configured for the stack.
 */
#define NET_MUX_ACCEPT_BLOCKS 0
int ff_getmaxfd(void);
#elif defined(USE_SEASTAR)
/* Slots of the calling worker, dense from 0 and reused most recently freed
 * first, of which the adapter hands out at most 65536 (seastar.cc
 * allocate()). Every shard numbers its own from 0.
 */
#define NET_MUX_FD_LIMIT      65536
#define NET_MUX_ACCEPT_BLOCKS 0
#elif defined(USE_MTCP)
/* Socket ids of the calling owner's mTCP context, below the configuration's
 * max_concurrency, sockets, listeners and the epoll alike (api.c checks them
 * against it). Every context numbers its own from 0. An accepted socket
 * starts without options, i.e. blocking (socket.c).
 */
#define NET_MUX_ACCEPT_BLOCKS 1
#elif defined(USE_IX)
/* Each IX CPU hands out its own CORE_MAX_SOCKS descriptors from
 * cpu * CORE_MAX_SOCKS, for at most MAX_CORES CPUs (sockets/internal.h,
 * sockets/fd.c alloc_fd()). An accepted socket starts without flags, i.e.
 * blocking (sockets/sock.c).
 */
#define NET_MUX_IX_CORE_SOCKS 32768
#define NET_MUX_IX_MAX_CORES  64
#define NET_MUX_ACCEPT_BLOCKS 1
#elif defined(USE_DEMIKERNEL)
/* Catnip queue descriptors from its base of 500, which the adapter keeps
 * below 500 + 1024 (demikernel.c QBASE and QLIMIT: it closes and refuses
 * any other one). Sockets are always non-blocking.
 */
#define NET_MUX_DEMIKERNEL_QBASE 500
#define NET_MUX_FD_LIMIT         1024
#define NET_MUX_ACCEPT_BLOCKS    0
#elif defined(USE_CALADAN)
/* Slots of the calling worker, dense from 0 and reused most recently freed
 * first (caladan.c attach()); the adapter never hands out more than the
 * owner holds open at once. Every worker numbers its own from 0. Sockets
 * are always non-blocking.
 */
#define NET_MUX_FD_LIMIT      65536
#define NET_MUX_ACCEPT_BLOCKS 0
#elif defined(USE_NTCP)
/* Slots of the calling owner thread, lowest free first from 0, of which the
 * shim holds at most 1 << 20 at once (stacks/ntcp/src/owner.rs
 * MAX_DESCRIPTORS). Every owner numbers its own from 0. The adapter accepts
 * without flags (socket-mux ntcp.c mux_accept): an accepted socket starts
 * blocking.
 */
#define NET_MUX_FD_LIMIT      (1 << 20)
#define NET_MUX_ACCEPT_BLOCKS 1
#else
#error "this socket-mux backend is not supported by the HAProxy port"
#endif

int net_errno(void)
{
	return mux_errno();
}

#if defined(NET_MUX_TEST_OWNER_MISMATCH) && !defined(USE_LINUX)
#error "NET_MUX_TEST_OWNER_MISMATCH is only for Linux test builds"
#endif
#if defined(NET_MUX_TEST_REPORT_EXIT) && !defined(USE_LINUX)
#error "NET_MUX_TEST_REPORT_EXIT is only for Linux test builds"
#endif
#if defined(NET_MUX_TEST_OWNER_FAILURE) && !defined(USE_LINUX)
#error "NET_MUX_TEST_OWNER_FAILURE is only for Linux test builds"
#endif
#if defined(NET_MUX_TEST_SHARDS) && !defined(NET_MUX_TEST_FD_RANGE)
#error "NET_MUX_TEST_SHARDS is only for the socket-mux test double"
#endif
#if defined(NET_MUX_TEST_MTCP_CORES) && (!defined(USE_LINUX) || defined(NET_MUX_TEST_FD_RANGE))
#error "NET_MUX_TEST_MTCP_CORES is only for Linux test builds"
#endif

/* HAProxy keeps each thread's state in native thread-local storage, which an
 * owner may only use as its own if no other HAProxy code ever runs on the
 * native thread it runs on. Most backends run each worker on a native thread
 * of its own. Seastar promises no native TLS: a worker runs on the reactor
 * thread of its shard, the executor runs at most one live worker per shard
 * and the worker index names the shard, so owner <index> must be the worker
 * of shard <index>. Caladan runs workers as green threads migrating between
 * its kernel threads: each owner asks for a native thread-local storage block
 * of its own (net_mux_start_owners()), which must hold inside it. Returns 0,
 * or -1 with the shard found in <*where> (-1 if the caller is no worker).
 */
int net_mux_owner_check(unsigned int index, int *where)
{
#if defined(NET_MUX_TEST_OWNER_MISMATCH)
	/* TEST BUILDS ONLY: this owner claims to run on the next shard */
	if (index == NET_MUX_TEST_OWNER_MISMATCH) {
		*where = (int)index + 1;
		return -1;
	}
#endif
#if defined(USE_SEASTAR)
	*where = mux_worker_active() ? mux_getcpu_index() : -1;
	return *where >= 0 && (unsigned int)*where == index ? 0 : -1;
#elif defined(USE_CALADAN)
	*where = (int)index;
	return mux_worker_active() && (mux_worker_capabilities() & MUX_WORKER_NATIVE_TLS) ? 0 : -1;
#else
	*where = (int)index;
	return 0;
#endif
}

#if defined(NET_MUX_TEST_FD_RANGE)
/* TEST BUILDS ONLY: the range comes from the socket-mux test double. */
int NET_MUX_TEST_FD_RANGE(int *first, int *count);
#endif

int net_fd_range(int *first, int *count)
{
#if defined(NET_MUX_TEST_FD_RANGE)
	return NET_MUX_TEST_FD_RANGE(first, count);
#elif defined(USE_LINUX) && defined(NET_MUX_TEST_FD_LIMIT)
	/* TEST BUILDS ONLY: a forced range, e.g. as large as gVisor's */
	*first = 0;
	*count = NET_MUX_TEST_FD_LIMIT;
	return 0;
#elif defined(USE_LINUX)
	struct rlimit lim;

	/* Linux engine descriptors are kernel descriptors, which always stay
	 * below the soft limit in force when they are allocated. HAProxy has
	 * raised that limit to global.maxsock before any owner starts.
	 */
	if (getrlimit(RLIMIT_NOFILE, &lim) != 0)
		return -1;
	*first = 0;
	if (lim.rlim_cur == RLIM_INFINITY || lim.rlim_cur > INT_MAX)
		*count = INT_MAX;
	else
		*count = (int)lim.rlim_cur;
	return 0;
#elif defined(USE_VPP)
	int worker = vppcom_worker_index();

	/* the adapter refuses workers 128 and above */
	if (worker < 0 || worker >= 128)
		return -1;
	*first = worker << 24;
	*count = NET_MUX_VPP_SESSIONS;
	return 0;
#elif defined(USE_FSTACK)
	*first = 0;
	*count = ff_getmaxfd();
	return *count > 0 ? 0 : -1;
#elif defined(USE_MTCP)
	struct mtcp_conf conf;

	if (mtcp_getconf(&conf) != 0 || conf.max_concurrency <= 0)
		return -1;
	*first = 0;
	*count = conf.max_concurrency;
	return 0;
#elif defined(USE_IX)
	int cpu = mux_getcpu();

	/* the CPU of the owner's IX context */
	if (cpu < 0 || cpu >= NET_MUX_IX_MAX_CORES)
		return -1;
	*first = cpu * NET_MUX_IX_CORE_SOCKS;
	*count = NET_MUX_IX_CORE_SOCKS;
	return 0;
#elif defined(USE_DEMIKERNEL)
	*first = NET_MUX_DEMIKERNEL_QBASE;
	*count = NET_MUX_FD_LIMIT;
	return 0;
#else
	*first = 0;
	*count = NET_MUX_FD_LIMIT;
	return 0;
#endif
}

int net_set_nonblock(int fd)
{
	return NET_MUX_ERRNO(mux_fcntl(fd, F_SETFL, O_NONBLOCK));
}

int net_accept(int fd, struct sockaddr *addr, socklen_t *len)
{
	int cfd, err;

	cfd = mux_accept(fd, addr, len);
	if (cfd < 0) {
		errno = mux_errno();
		return -1;
	}
#if NET_MUX_ACCEPT_BLOCKS
	if (mux_fcntl(cfd, F_SETFL, O_NONBLOCK) < 0) {
		err = mux_errno();
		mux_close(cfd);
		errno = err;
		return -1;
	}
#else
	(void)err;
#endif
	return cfd;
}

int net_listen(int fd, int backlog)
{
	if (mux_listen(fd, backlog) < 0 || mux_listen_postprocess(fd) < 0) {
		errno = mux_errno();
		return -1;
	}
	return 0;
}

int net_connect_status(int fd)
{
	int err = 0;
	socklen_t len = sizeof(err);

	/* Repeating connect() is not portable across engines (TAS reopens a
	 * failed connection), so only SO_ERROR is read. EINPROGRESS means the
	 * connection is still pending; the error is not assumed to be cleared
	 * by this read. HAProxy only asks once the engine reported the socket
	 * writable or failed: Seastar reports 0 while a connection is pending,
	 * and EPOLLOUT only once it is established.
	 */
	if (mux_getsockopt(fd, SOL_SOCKET, SO_ERROR, &err, &len) < 0)
		return mux_errno();
	return err;
}

/* Worker lifecycle */

static struct mux_worker_group *net_mux_group;
static void (*net_mux_owner_fn)(unsigned int index);
static __thread struct mux_worker *net_mux_worker;

#if defined(NET_MUX_TEST_OWNER_FAILURE)
#include <dirent.h>
#include <unistd.h>

/* TEST BUILDS ONLY: owner NET_MUX_TEST_OWNER_FAILURE, once it reported ready
 * and served until its stop, fails as an engine's worker teardown may (that
 * of the Linux engine never does): the join reports it to the controller as
 * it reports a failed stack_exec_backend_thread_fini(). The owner itself
 * closes everything it opened, as usual.
 */
static __thread int net_mux_test_ready;
static int net_mux_test_failed;

/* TEST BUILDS ONLY: whether <inode> is a TCP socket of the namespace */
static int net_mux_test_tcp_inode(unsigned long inode)
{
	static const char *const tables[] = { "/proc/self/net/tcp", "/proc/self/net/tcp6" };
	char line[512];
	unsigned long found;
	unsigned int i;
	FILE *table;

	for (i = 0; i < sizeof(tables) / sizeof(*tables); i++) {
		table = fopen(tables[i], "r");
		if (!table)
			continue;
		/* the header, then one socket per line, the inode tenth */
		if (fgets(line, sizeof(line), table)) {
			while (fgets(line, sizeof(line), table)) {
				if (sscanf(line, "%*s %*s %*s %*s %*s %*s %*s %*s %*s %lu", &found) == 1 &&
				    found == inode) {
					fclose(table);
					return 1;
				}
			}
		}
		fclose(table);
	}
	return 0;
}

/* TEST BUILDS ONLY: the number of TCP sockets the process holds, -1 if unknown */
static int net_mux_test_tcp_sockets(void)
{
	char path[64], target[64];
	struct dirent *entry;
	unsigned long inode;
	int count = 0;
	ssize_t len;
	DIR *fds;

	fds = opendir("/proc/self/fd");
	if (!fds)
		return -1;
	while ((entry = readdir(fds)) != NULL) {
		if (entry->d_name[0] == '.')
			continue;
		snprintf(path, sizeof(path), "/proc/self/fd/%s", entry->d_name);
		len = readlink(path, target, sizeof(target) - 1);
		if (len <= 0)
			continue;
		target[len] = 0;
		if (sscanf(target, "socket:[%lu]", &inode) == 1 && net_mux_test_tcp_inode(inode))
			count++;
	}
	closedir(fds);
	return count;
}
#endif

static void net_mux_owner_entry(struct mux_worker *worker, void *arg)
{
	net_mux_worker = worker;
	net_mux_owner_fn((unsigned int)(uintptr_t)arg);
	net_mux_worker = NULL;
#if defined(NET_MUX_TEST_OWNER_FAILURE)
	if ((uintptr_t)arg == NET_MUX_TEST_OWNER_FAILURE && net_mux_test_ready)
		__atomic_store_n(&net_mux_test_failed, 1, __ATOMIC_RELEASE);
#endif
}

/* The controller entry. HAProxy's startup code leaves on fatal errors through
 * exit(), from many places. Exiting from the entry would skip what the
 * executor does once the entry returns (F-Stack's global fini runs there) and
 * run the process destructors while the executor still runs. Instead, until
 * the owners start, net_mux_exit() jumps back here and the entry returns the
 * exit status. Only the C frames of HAProxy's startup code are left this way;
 * what they hold is released by the process exit, as with exit().
 *
 * Only exit() calls compiled as net_mux_exit() return: those of haproxy.c and
 * limits.c, i.e. every startup failure of main() (each [socket-mux:...]
 * rejection, configuration and command line errors, limits) and the ends of
 * '-c' and '-v'. The out-of-memory exits of other objects, aborts and crashes
 * still end the process at once, and so does exit() once the owners started:
 * their failures reach the controller through the executor instead.
 */
static int (*net_mux_entry)(int argc, char **argv);
static pthread_t net_mux_controller;
static jmp_buf net_mux_entry_exit;
static int net_mux_entry_armed;  /* net_mux_exit() returns from the entry */
static int net_mux_entry_exited; /* the entry returned through net_mux_exit() */
static int net_mux_entry_status;

static int net_mux_controller_entry(int argc, char **argv)
{
	net_mux_controller = pthread_self();
	if (setjmp(net_mux_entry_exit))
		return net_mux_entry_status;
	net_mux_entry_armed = 1;
	net_mux_entry_status = net_mux_entry(argc, argv);
	net_mux_entry_armed = 0;
	return net_mux_entry_status;
}

int net_mux_controller_run(int argc, char **argv, int (*entry)(int, char **))
{
	int ret;

	net_mux_entry = entry;
	ret = mux_controller_run(argc, argv, net_mux_controller_entry);
#if defined(NET_MUX_TEST_REPORT_EXIT)
	/* TEST BUILDS ONLY: shows that the executor returned after the entry */
	if (net_mux_entry_exited)
		fprintf(stderr, "TEST BUILD: the controller entry returned %d from exit(%d), then the socket-mux executor returned %d\n",
		        net_mux_entry_status, net_mux_entry_status, ret);
	else
		fprintf(stderr, "TEST BUILD: the controller entry returned %d, then the socket-mux executor returned %d\n",
		        net_mux_entry_status, ret);
#endif
	return ret;
}

void net_mux_exit(int status)
{
	/* only the controller sets <net_mux_entry_armed> */
	if (pthread_equal(pthread_self(), net_mux_controller) && net_mux_entry_armed) {
		net_mux_entry_armed = 0;
		net_mux_entry_exited = 1;
		net_mux_entry_status = status;
		longjmp(net_mux_entry_exit, 1);
	}
	exit(status);
}

#if defined(USE_SEASTAR) || defined(NET_MUX_TEST_SHARDS)
/* Runs no HAProxy code: the shard's native thread-local storage stays unused
 * until its owner runs there.
 */
static void net_mux_shard_probe(struct mux_worker *worker, void *arg)
{
	mux_worker_ready(worker);
}

/* Returns 1 if the executor has a shard <index>, 0 if not, or a negative
 * errno. Worker indexes name shards: the executor refuses to spawn a worker on
 * an index which names no shard (-EINVAL) or on a busy shard (-EBUSY), and
 * otherwise briefly runs the probe there.
 */
static int net_mux_shard_exists(unsigned int index)
{
	struct mux_worker_config cfg = { .index = index, .cpu = -1 };
	struct mux_worker *probe;
	int ret;

	ret = mux_worker_spawn(&probe, &cfg, net_mux_shard_probe);
	if (ret == 0) {
		/* the shard exists, whatever its probe returns */
		mux_worker_join(probe);
		return 1;
	}
	if (ret == -EBUSY)
		return 1;
	return ret == -EINVAL ? 0 : ret;
}
#endif

int net_mux_check_owner_count(unsigned int count)
{
#if defined(USE_MTCP) || defined(NET_MUX_TEST_MTCP_CORES)
	int cores;

	/* mTCP runs an engine thread with its own receive queue on each core
	 * of its configuration ('num_cores'), each one serving the context of
	 * the owner of the same index: a core without an owner leaves the
	 * connections hashed to its queue unserved, and the executor refuses
	 * owners beyond the last core.
	 */
#if defined(NET_MUX_TEST_MTCP_CORES)
	/* TEST BUILDS ONLY: the core count of a simulated mTCP configuration */
	cores = NET_MUX_TEST_MTCP_CORES;
#else
	struct mtcp_conf conf;

	if (mtcp_getconf(&conf) != 0)
		return -EIO;
	cores = conf.num_cores;
#endif
	return cores > 0 && (unsigned int)cores == count ? 0 : 1;
#elif defined(USE_SEASTAR) || defined(NET_MUX_TEST_SHARDS)
	int ret;

	/* Seastar runs a reactor on every shard, as many as '--smp' asks for
	 * (every available CPU by default), whatever the owners. Its native
	 * stack has one namespace per shard and steers connections to every
	 * shard: one without an owner has no listener and resets them. The
	 * shards are numbered from 0, so there are <count> of them if shard
	 * <count> does not exist and shard <count - 1> does.
	 */
	ret = net_mux_shard_exists(count);
	if (ret != 0)
		return ret;
	ret = net_mux_shard_exists(count - 1);
	return ret < 0 ? ret : !ret;
#else
	/* the other executors run exactly the owners they start */
	return 0;
#endif
}

/* Starts <count> owners, owner <i> running owner(i) on socket-mux worker <i>.
 * Returns once every owner reported ready, or a negative errno. On failure
 * the started owners must be released and joined by the caller. From here,
 * the controller must join the owners before returning: exit() exits again.
 */
int net_mux_start_owners(unsigned int count, void (*owner)(unsigned int index))
{
	struct mux_worker_config *cfg;
	unsigned int i;
	int ret;

	net_mux_entry_armed = 0;
	cfg = calloc(count, sizeof(*cfg));
	if (!cfg)
		return -ENOMEM;
	for (i = 0; i < count; i++) {
		cfg[i].index = i;
		cfg[i].cpu = -1;
		cfg[i].arg = (void *)(uintptr_t)i;
#if defined(USE_CALADAN)
		/* HAProxy's thread-local state stays in a native block of
		 * the owner's own, see net_mux_owner_check()
		 */
		cfg[i].flags = STACK_WORKER_REQUIRE_NATIVE_TLS;
#endif
	}
	net_mux_owner_fn = owner;
	ret = mux_workers_start(&net_mux_group, count, cfg, net_mux_owner_entry);
	free(cfg);
	return ret;
}

int net_mux_join_owners(void)
{
	int ret;

	if (!net_mux_group)
		return 0;
	ret = mux_workers_join(net_mux_group);
	net_mux_group = NULL;
#if defined(NET_MUX_TEST_OWNER_FAILURE)
	if (__atomic_load_n(&net_mux_test_failed, __ATOMIC_ACQUIRE)) {
		fprintf(stderr, "TEST BUILD: every network owner was joined, owner %d failed after it served; "
		        "the process holds %d TCP sockets\n", NET_MUX_TEST_OWNER_FAILURE, net_mux_test_tcp_sockets());
		if (ret == 0)
			ret = -EIO;
	}
#endif
	return ret;
}

int net_mux_owner_listen(int listen_fd, int epoll_fd)
{
	return mux_worker_listen_epoll(net_mux_worker, listen_fd, epoll_fd);
}

void net_mux_owner_ready(void)
{
	mux_worker_ready(net_mux_worker);
#if defined(NET_MUX_TEST_OWNER_FAILURE)
	net_mux_test_ready = 1;
#endif
}

void net_mux_yield(void)
{
	mux_worker_yield();
}

void net_mux_relax(void)
{
#if defined(USE_CALADAN)
	/* Owners are green threads: yielding their kernel thread would not
	 * let the one they wait for run, yielding the owner does. The
	 * controller is a native thread.
	 */
	if (mux_worker_active()) {
		mux_worker_yield();
		return;
	}
#endif
	sched_yield();
}

/*
 * Local variables:
 *  c-indent-level: 8
 *  c-basic-offset: 8
 * End:
 */
