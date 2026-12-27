/* Copyright (c) 2025-2026 Minhu Wang. SPDX-License-Identifier: MIT */
#include "ff_syscall_wrapper.c"
#include <valgrind/valgrind.h>

#define FAULT "recvmsg: one uninitialized branch while preparing a source address"

/* Stop at the kernel boundary. The receive path fills in the caller's name. */
static struct thread td;
__thread struct thread *pcurthread = &td;
static struct linux_sockaddr name = { .sa_family = AF_INET };
static int received_name;

int kern_recvit(struct thread *thread, int fd, struct msghdr *msg,
    enum uio_seg seg, struct mbuf **control)
{
    if (msg->msg_name != &name || msg->msg_namelen != sizeof(name))
        return EINVAL;
    received_name = 1;
    return EAGAIN;
}

int sendit(struct thread *thread, int fd, struct msghdr *msg, int flags)
{
    struct sockaddr *dest = msg->msg_name;
    return dest && dest->sa_family == AF_INET && dest->sa_len == sizeof(name) ? 0 : EINVAL;
}

int main(void)
{
    struct iovec iov = {0};
    struct linux_msghdr msg = { .msg_name = &name, .msg_namelen = sizeof(name),
        .msg_iov = &iov, .msg_iovlen = 1 };
    if (!RUNNING_ON_VALGRIND || VALGRIND_COUNT_ERRORS != 0)
        return 2;
    if (ff_sendmsg(42, (struct msghdr *)&msg, 0) || VALGRIND_COUNT_ERRORS)
        return 2;
    if (ff_recvmsg(42, (struct msghdr *)&msg, MSG_DONTWAIT) != -1 || !received_name)
        return 2;
    if (VALGRIND_COUNT_ERRORS == 1) {
        printf(FAULT "\n");
        return 1;
    }
    if (VALGRIND_COUNT_ERRORS != 0)
        return 2;
    printf("recvmsg: no uninitialized branch while preparing a source address\n");
    return 0;
}
