/* Preloaded into mtd by epoll_uring_loopback.py: every accepted socket gets SO_SNDBUF
 * $MTD_TEST_SNDBUF, so a response larger than it completes as a short send. */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/socket.h>

int accept(int fd, struct sockaddr *addr, socklen_t *addrlen) {
    static int (*real)(int, struct sockaddr *, socklen_t *);
    if (!real)
        real = (int (*)(int, struct sockaddr *, socklen_t *))dlsym(RTLD_NEXT, "accept");
    int s = real(fd, addr, addrlen);
    if (s >= 0) {
        const char *value = getenv("MTD_TEST_SNDBUF");
        int sndbuf = value ? atoi(value) : 0;
        if (sndbuf <= 0 || setsockopt(s, SOL_SOCKET, SO_SNDBUF, &sndbuf, sizeof(sndbuf))) {
            perror("sndbuf_preload: SO_SNDBUF");
            abort();
        }
    }
    return s;
}
