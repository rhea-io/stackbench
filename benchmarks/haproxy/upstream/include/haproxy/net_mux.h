/*
 * include/haproxy/net_mux.h
 * Socket operations on descriptors owned by a network engine.
 *
 * In socket-mux builds (USE_SOCKET_MUX) HAProxy thread N is network owner N:
 * it creates, polls and closes its own descriptors through the socket-mux
 * engine, and the descriptor values are the engine's own, used as they are.
 * Every call on such a descriptor goes through these helpers; libc socket
 * calls remain only for native probes and are never given an owner
 * descriptor. Other builds map the helpers to the unchanged libc calls.
 *
 * This file is part of the StackBench HAProxy port, not of HAProxy itself.
 * Copyright (c) 2025-2026 Minhu Wang. SPDX-License-Identifier: MIT
 */

#ifndef _HAPROXY_NET_MUX_H
#define _HAPROXY_NET_MUX_H

#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <sys/socket.h>
#include <sys/types.h>

#ifdef USE_SOCKET_MUX

/* socket-mux entry points. Only net_mux.c and ev_mux.c include socket_mux.h
 * itself, which keeps the backend headers out of HAProxy; net_mux.c includes
 * both so that the compiler checks these prototypes.
 */
int mux_socket(int domain, int type, int protocol);
int mux_close(int sockfd);
int mux_shutdown(int sockfd, int how);
int mux_bind(int sockfd, const struct sockaddr *addr, socklen_t addrlen);
int mux_connect(int sockfd, const struct sockaddr *addr, socklen_t addrlen);
int mux_getsockopt(int sockfd, int level, int optname, void *optval, socklen_t *optlen);
int mux_setsockopt(int sockfd, int level, int optname, const void *optval, socklen_t optlen);
int mux_getsockname(int sockfd, struct sockaddr *addr, socklen_t *addrlen);
int mux_getpeername(int sockfd, struct sockaddr *addr, socklen_t *addrlen);
ssize_t mux_recv(int sockfd, void *buf, size_t len, int flags);
ssize_t mux_send(int sockfd, const void *buf, size_t len, int flags);

/* engine error of the last failed call, see mux_errno() */
int net_errno(void);
/* Sets the range of descriptor values this backend may hand to the calling
 * owner: <count> values from <first>. It sizes the owner's descriptor tables,
 * which are indexed directly by these values. Returns 0, or -1 if unknown.
 */
int net_fd_range(int *first, int *count);
int net_set_nonblock(int fd);
/* accept() returning a non-blocking descriptor (there is no accept4) */
int net_accept(int fd, struct sockaddr *addr, socklen_t *len);
/* listen() followed by the backend's listener post-processing */
int net_listen(int fd, int backlog);
/* status of a pending connect() read from SO_ERROR: 0 when connected,
 * EINPROGRESS/EALREADY while pending, otherwise the error.
 */
int net_connect_status(int fd);

/* Failed engine calls report their error through errno, which is where the
 * existing callers look for it.
 */
#define NET_MUX_ERRNO(ret) ({ typeof(ret) __r = (ret); if (__r < 0) errno = net_errno(); __r; })

static inline int net_socket(int domain, int type, int protocol)
{
	return NET_MUX_ERRNO(mux_socket(domain, type, protocol));
}

static inline int net_close(int fd)
{
	return NET_MUX_ERRNO(mux_close(fd));
}

static inline int net_shutdown(int fd, int how)
{
	return NET_MUX_ERRNO(mux_shutdown(fd, how));
}

static inline int net_bind(int fd, const struct sockaddr *addr, socklen_t len)
{
	return NET_MUX_ERRNO(mux_bind(fd, addr, len));
}

static inline int net_connect(int fd, const struct sockaddr *addr, socklen_t len)
{
	return NET_MUX_ERRNO(mux_connect(fd, addr, len));
}

static inline int net_getsockopt(int fd, int level, int name, void *val, socklen_t *len)
{
	return NET_MUX_ERRNO(mux_getsockopt(fd, level, name, val, len));
}

static inline int net_setsockopt(int fd, int level, int name, const void *val, socklen_t len)
{
#if defined(TCP_QUICKACK) && !defined(USE_LINUX)
	/* A Linux delayed-ACK hint which the userspace engines do not
	 * implement (TAS also prints every attempt). Its callers ignore the
	 * result.
	 */
	if (level == IPPROTO_TCP && name == TCP_QUICKACK) {
		errno = ENOPROTOOPT;
		return -1;
	}
#endif
	return NET_MUX_ERRNO(mux_setsockopt(fd, level, name, val, len));
}

static inline int net_getsockname(int fd, struct sockaddr *addr, socklen_t *len)
{
	return NET_MUX_ERRNO(mux_getsockname(fd, addr, len));
}

static inline int net_getpeername(int fd, struct sockaddr *addr, socklen_t *len)
{
	return NET_MUX_ERRNO(mux_getpeername(fd, addr, len));
}

static inline ssize_t net_recv(int fd, void *buf, size_t len, int flags)
{
	/* Owner descriptors are never peeked at: some engines ignore receive
	 * flags (TAS would consume the data). The features peeking at their
	 * input (accept-proxy, NetScaler CIP, socks4) are rejected at
	 * configuration time; any other attempt fails here.
	 */
	if (flags & MSG_PEEK) {
		errno = EOPNOTSUPP;
		return -1;
	}
	return NET_MUX_ERRNO(mux_recv(fd, buf, len, flags));
}

static inline ssize_t net_send(int fd, const void *buf, size_t len, int flags)
{
	/* MSG_MORE is only a Linux hint and several engines reject it */
	return NET_MUX_ERRNO(mux_send(fd, buf, len, flags & ~MSG_MORE));
}

/* Applies the owner's pending polling updates, then hands its listener and
 * engine epoll to the backend (ev_mux.c).
 */
int mux_poller_attach_listener(int listen_fd);

/* Lifecycle glue around the socket-mux worker API (net_mux.c). */
int net_mux_controller_run(int argc, char **argv, int (*entry)(int, char **));
/* exit() of HAProxy's startup code. On the native controller, until the
 * owners start, it returns <status> from the controller entry instead, so
 * that the engine's executor runs its cleanup after the entry (e.g. F-Stack's
 * global fini). Anywhere else, the process exits.
 */
void net_mux_exit(int status) __attribute__((noreturn));
/* Returns 0 if the engine runs exactly <count> network executors, each of
 * which needs its own owner, 1 if it runs another number, or a negative errno
 * if it cannot tell. Called on the controller before any owner starts.
 */
int net_mux_check_owner_count(unsigned int count);
int net_mux_start_owners(unsigned int count, void (*owner)(unsigned int index));
int net_mux_join_owners(void);
int net_mux_owner_listen(int listen_fd, int epoll_fd);
/* Returns 0 if owner <index> may use the native thread-local storage of the
 * thread it runs on as its own, or -1 with the shard it runs on in <*where>.
 */
int net_mux_owner_check(unsigned int index, int *where);
void net_mux_owner_ready(void);
void net_mux_yield(void);
/* ha_thread_relax() of Caladan builds: yields the calling owner to the
 * engine's scheduler, or the native thread elsewhere.
 */
void net_mux_relax(void);

#else /* !USE_SOCKET_MUX */

#define net_socket       socket
#define net_close        close
#define net_shutdown     shutdown
#define net_bind         bind
#define net_connect      connect
#define net_listen       listen
#define net_getsockopt   getsockopt
#define net_setsockopt   setsockopt
#define net_getsockname  getsockname
#define net_getpeername  getpeername
#define net_recv         recv
#define net_send         send

#endif /* USE_SOCKET_MUX */

#endif /* _HAPROXY_NET_MUX_H */

/*
 * Local variables:
 *  c-indent-level: 8
 *  c-basic-offset: 8
 * End:
 */
