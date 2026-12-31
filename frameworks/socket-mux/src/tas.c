#if defined (USE_TAS)

#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif

#include<errno.h>
#include<sched.h>
#include<stdarg.h>
#include<stdio.h>
#include<tas_sockets.h>
#include<rte_eal.h>
#include<rte_lcore.h>

#include "socket_mux.h"
#include "socket_profile.h"
#include "internal.h"
#ifdef STACKBENCH_USEFUL_CPU
#include <useful_app.h>
#endif

void* mux_context = NULL;

/* EAL init pins the calling thread, its main lcore, to the lowest CPU of the
 * -c mask; orig_cpuset is the caller's affinity before that. */
static int tas_eal_init(struct mux_initializer *initializer, cpu_set_t *orig_cpuset) {
    printf("use TAS backend\n");
    mux_backend = MUX_BACKEND_TAS;
    construct_argv(initializer);

    int ret = tas_init();
    if (ret != 0) {
        return ret;
    }

    cpu_set_t cpuset;
    char hex_string[20];

    if (sched_getaffinity(0, sizeof(*orig_cpuset), orig_cpuset) < 0) {
        perror("sched_getaffinity");
        exit(-1);
    }

    cpuset = *orig_cpuset;
    if (CPU_COUNT(&cpuset) > 1) {
        CPU_CLR(0, &cpuset);
    }
    cpu_set_to_hex_string(&cpuset, hex_string, sizeof(hex_string));

    int dpdk_argc = 6;
    char* dpdk_argv[] = {
        "tas",
        "--no-pci",
        "--proc-type",
        "secondary",
        "-c",
        hex_string,
    };
    return rte_eal_init(dpdk_argc, dpdk_argv);
}

/* SPDK calls this directly and runs its main reactor on the calling thread:
 * keep it on the main lcore's CPU. */
int mux_init(struct mux_initializer *initializer) {
    cpu_set_t orig_cpuset;
    int ret = tas_eal_init(initializer, &orig_cpuset);
    if (ret < 0) {
        return ret;
    }

    rte_cpuset_t main_cpuset = rte_lcore_cpuset(rte_get_main_lcore());
    if (sched_setaffinity(0, sizeof(main_cpuset), &main_cpuset) < 0) {
        perror("sched_setaffinity");
        return -1;
    }

    return ret;
}

/* The executor's controller: workers it creates without a CPU inherit its
 * affinity, so it gets back the one it had before EAL init. */
int mux_tas_executor_init(struct mux_initializer *initializer) {
    cpu_set_t orig_cpuset;
    int ret = tas_eal_init(initializer, &orig_cpuset);
    if (ret < 0) {
        return ret;
    }

    if (sched_setaffinity(0, sizeof(orig_cpuset), &orig_cpuset) < 0) {
        perror("sched_setaffinity");
        return -1;
    }

    return ret;
}

int mux_fini() {
#ifdef STACKBENCH_USEFUL_CPU
    useful_app_print();
#endif
    return 0;
}

int mux_thread_init(BACKEND_THREAD_INITIALIZER* initializer) {
    if (initializer->context_opaque) {
        tas_import_context(initializer->context_opaque);
    }
    return 0;
}

int mux_listen_epoll_postprocess(int listenfd, int epollfd, BACKEND_THREAD_INITIALIZER* initializer) {
    return 0;
}

int mux_listen_postprocess(int sockfd) {
    return 0;
}

int mux_epoll_timeout(int timeout) {
    return timeout;
}

int mux_sync() {
    tas_sync();
    return 0;
}

int mux_socket_process_error(int fd) {
  return 1;
}

int mux_socket(int domain, int type, int protocol) {
    LIKWID_SWITCH_TO_STACK_REGION;
    int rc = tas_socket(domain, type, protocol);
    LIKWID_EXIT_FROM_STACK_REGION;
    return rc;
}

int mux_close(int sockfd) {
    LIKWID_SWITCH_TO_STACK_REGION;
    int rc = tas_close(sockfd);
    LIKWID_EXIT_FROM_STACK_REGION;
    return rc;
}

int mux_shutdown(int sockfd, int how) {
    LIKWID_SWITCH_TO_STACK_REGION;
    int rc = tas_shutdown(sockfd, how);
    LIKWID_EXIT_FROM_STACK_REGION;
    return rc;
}

int mux_bind(int sockfd, const struct sockaddr *addr, socklen_t addrlen) {
    LIKWID_SWITCH_TO_STACK_REGION;
    int rc = tas_bind(sockfd, addr, addrlen);
    LIKWID_EXIT_FROM_STACK_REGION;
    return rc;
}

int mux_connect(int sockfd, const struct sockaddr *addr, socklen_t addrlen) {
    LIKWID_SWITCH_TO_STACK_REGION;
    int rc = tas_connect(sockfd, addr, addrlen);
    LIKWID_EXIT_FROM_STACK_REGION;
    return rc;
}

int mux_listen(int sockfd, int backlog) {
    LIKWID_SWITCH_TO_STACK_REGION;
    int rc = tas_listen(sockfd, backlog);
    LIKWID_EXIT_FROM_STACK_REGION;
    return rc;
}

int mux_accept(int sockfd, struct sockaddr *addr, socklen_t *addrlen) {
    LIKWID_SWITCH_TO_STACK_REGION;
    int rc = tas_accept(sockfd, addr, addrlen);
    LIKWID_EXIT_FROM_STACK_REGION;
    return rc;
}

int mux_fcntl(int sockfd, int cmd, ...) {
    va_list args;
    int ret;
    LIKWID_SWITCH_TO_STACK_REGION;

    va_start(args, cmd);
    ret = tas_vfcntl(sockfd, cmd, args);
    va_end(args);

    LIKWID_EXIT_FROM_STACK_REGION;
    return ret;
}

int mux_getsockopt(int sockfd, int level, int optname, void *optval, socklen_t *optlen) {
    LIKWID_SWITCH_TO_STACK_REGION;
    int rc = tas_getsockopt(sockfd, level, optname, optval, optlen);
    LIKWID_EXIT_FROM_STACK_REGION;

    return rc;
}

int mux_setsockopt(int sockfd, int level, int optname, const void *optval, socklen_t optlen) {
    LIKWID_SWITCH_TO_STACK_REGION;
    int rc = tas_setsockopt(sockfd, level, optname, optval, optlen);
    LIKWID_EXIT_FROM_STACK_REGION;

    return rc;
}

int mux_getsockname(int sockfd, struct sockaddr *addr, socklen_t *addrlen) {
    LIKWID_SWITCH_TO_STACK_REGION;
    int rc = tas_getsockname(sockfd, addr, addrlen);
    LIKWID_EXIT_FROM_STACK_REGION;

    return rc;
}

int mux_remote_getsockname(int core, int sockfd, struct sockaddr *addr, socklen_t *addrlen) {
  return -1;
}

int mux_getpeername(int sockfd, struct sockaddr *addr, socklen_t *addrlen) {
    LIKWID_SWITCH_TO_STACK_REGION;
    int rc = tas_getpeername(sockfd, addr, addrlen);
    LIKWID_EXIT_FROM_STACK_REGION;

    return rc;
}

ssize_t mux_read(int fd, void *buf, size_t count) {
    LIKWID_SWITCH_TO_STACK_REGION;
    int rc = tas_read(fd, buf, count);
    LIKWID_EXIT_FROM_STACK_REGION;

    return rc;
}

ssize_t mux_readv(int fd, const struct iovec *iov, int iovcnt) {
    return tas_readv(fd, iov, iovcnt);
}

ssize_t mux_recv(int sockfd, void *buf, size_t len, int flags) {
    LIKWID_SWITCH_TO_STACK_REGION;
    int rc = tas_recv(sockfd, buf, len, flags);
    LIKWID_EXIT_FROM_STACK_REGION;

    return rc;
}

ssize_t mux_recvfrom(int sockfd, void *buf, size_t len, int flags, struct sockaddr *src_addr, socklen_t *addrlen) {
    LIKWID_SWITCH_TO_STACK_REGION;
    int rc = tas_recvfrom(sockfd, buf, len, flags, src_addr, addrlen);
    LIKWID_EXIT_FROM_STACK_REGION;

    return rc;
}

ssize_t mux_recvmsg(int sockfd, struct msghdr *msg, int flags) {
    LIKWID_SWITCH_TO_STACK_REGION;
    int rc = tas_recvmsg(sockfd, msg, flags);
    LIKWID_EXIT_FROM_STACK_REGION;

    return rc;
}

ssize_t mux_write(int fd, const void *buf, size_t count) {
    LIKWID_SWITCH_TO_STACK_REGION;
    int rc = tas_write(fd, buf, count);
    LIKWID_EXIT_FROM_STACK_REGION;

    return rc;
}

ssize_t mux_writev(int fd, const struct iovec *iov, int iovcnt) {
    LIKWID_SWITCH_TO_STACK_REGION;
    int rc = tas_writev(fd, iov, iovcnt);
    LIKWID_EXIT_FROM_STACK_REGION;

    return rc;
}

ssize_t mux_send(int sockfd, const void *buf, size_t len, int flags) {
    LIKWID_SWITCH_TO_STACK_REGION;
    int rc = tas_send(sockfd, buf, len, flags);
    LIKWID_EXIT_FROM_STACK_REGION;

    return rc;
}

ssize_t mux_sendto(int sockfd, const void *buf, size_t len, int flags, const struct sockaddr *dest_addr, socklen_t addrlen) {
    LIKWID_SWITCH_TO_STACK_REGION;
    int rc = tas_sendto(sockfd, buf, len, flags, dest_addr, addrlen);
    LIKWID_EXIT_FROM_STACK_REGION;

    return rc;
}

ssize_t mux_sendmsg(int sockfd, const struct msghdr *msg, int flags) {
    LIKWID_SWITCH_TO_STACK_REGION;
    int rc = tas_sendmsg(sockfd, msg, flags);
    LIKWID_EXIT_FROM_STACK_REGION;

    return rc;
}

int mux_epoll_create(int size) {
    LIKWID_SWITCH_TO_STACK_REGION;
    int rc = tas_epoll_create(size);
    LIKWID_EXIT_FROM_STACK_REGION;

    return rc;
}

int mux_epoll_create1(int flags) {
    LIKWID_SWITCH_TO_STACK_REGION;
    int rc = tas_epoll_create1(flags);
    LIKWID_EXIT_FROM_STACK_REGION;

    return rc;
}

int mux_epoll_ctl(int epfd, int op, int fd, struct epoll_event *event) {
    LIKWID_SWITCH_TO_STACK_REGION;
    int rc = tas_epoll_ctl(epfd, op, fd, event);
    LIKWID_EXIT_FROM_STACK_REGION;

    return rc;
}

int mux_epoll_wait(int epfd, struct epoll_event *events, int maxevents, int timeout) {
    LIKWID_SWITCH_TO_STACK_REGION;
    int rc = tas_epoll_wait(epfd, events, maxevents, timeout);
    LIKWID_EXIT_FROM_STACK_REGION;

    return rc;
}

int mux_import_context(void *opaque) {
    LIKWID_SWITCH_TO_STACK_REGION;
    int rc = tas_import_context(opaque);
    LIKWID_EXIT_FROM_STACK_REGION;

    return rc;
}

void* mux_export_context(void) {
    return tas_export_context();
}
#endif
