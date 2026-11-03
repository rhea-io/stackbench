/*
 * Socket-mux glue: owner descriptor operations and the worker lifecycle.
 *
 * This is the only HAProxy object (with ev_mux.c) that includes the
 * socket-mux headers. It provides the semantic adapters HAProxy needs on top
 * of the engine calls and drives HAProxy's threads through the socket-mux
 * worker API: the native controller runs main(), and each HAProxy thread is a
 * socket-mux worker owning its descriptors for its whole life.
 *
 * This file is part of the Stackbench HAProxy port and is distributed under
 * the same terms as HAProxy (GPL v2 or later).
 */

#include <limits.h>
#include <stdint.h>
#include <stdlib.h>
#include <sys/resource.h>

#include <socket_mux.h>
#include <socket_mux_worker.h>

#include <haproxy/net_mux.h>

#if !defined(USE_LINUX)
/* The descriptor range below and the listener/connect semantics have only
 * been validated for the Linux backend so far.
 */
#error "this socket-mux backend is not supported by the HAProxy port yet"
#endif

int net_errno(void)
{
	return mux_errno();
}

int net_fd_limit(void)
{
	struct rlimit lim;

	/* Linux engine descriptors are kernel descriptors, which always stay
	 * below the soft limit in force when they are allocated. HAProxy has
	 * raised that limit to global.maxsock before any owner starts.
	 */
	if (getrlimit(RLIMIT_NOFILE, &lim) != 0)
		return -1;
	if (lim.rlim_cur == RLIM_INFINITY || lim.rlim_cur > INT_MAX)
		return INT_MAX;
	return (int)lim.rlim_cur;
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
	if (mux_fcntl(cfd, F_SETFL, O_NONBLOCK) < 0) {
		err = mux_errno();
		mux_close(cfd);
		errno = err;
		return -1;
	}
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
	 * by this read.
	 */
	if (mux_getsockopt(fd, SOL_SOCKET, SO_ERROR, &err, &len) < 0)
		return mux_errno();
	return err;
}

/* Worker lifecycle */

static struct mux_worker_group *net_mux_group;
static void (*net_mux_owner_fn)(unsigned int index);
static __thread struct mux_worker *net_mux_worker;

static void net_mux_owner_entry(struct mux_worker *worker, void *arg)
{
	net_mux_worker = worker;
	net_mux_owner_fn((unsigned int)(uintptr_t)arg);
	net_mux_worker = NULL;
}

int net_mux_controller_run(int argc, char **argv, int (*entry)(int, char **))
{
	return mux_controller_run(argc, argv, entry);
}

/* Starts <count> owners, owner <i> running owner(i) on socket-mux worker <i>.
 * Returns once every owner reported ready, or a negative errno. On failure
 * the started owners must be released and joined by the caller.
 */
int net_mux_start_owners(unsigned int count, void (*owner)(unsigned int index))
{
	struct mux_worker_config *cfg;
	unsigned int i;
	int ret;

	cfg = calloc(count, sizeof(*cfg));
	if (!cfg)
		return -ENOMEM;
	for (i = 0; i < count; i++) {
		cfg[i].index = i;
		cfg[i].cpu = -1;
		cfg[i].arg = (void *)(uintptr_t)i;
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
	return ret;
}

int net_mux_owner_listen(int listen_fd, int epoll_fd)
{
	return mux_worker_listen_epoll(net_mux_worker, listen_fd, epoll_fd);
}

void net_mux_owner_ready(void)
{
	mux_worker_ready(net_mux_worker);
}

void net_mux_yield(void)
{
	mux_worker_yield();
}

/*
 * Local variables:
 *  c-indent-level: 8
 *  c-basic-offset: 8
 * End:
 */
