/* Copyright (c) 2025-2026 Minhu Wang. SPDX-License-Identifier: MIT */
#include "ff_syscall_wrapper.c"

#define FAULT "fcntl: successful F_SETFL returned the previous flags (2)"

static struct thread td;
__thread struct thread *pcurthread = &td;

/* Like kern_descrip.c, only getters write the return slot. */
int kern_fcntl(struct thread *thread, int fd, int cmd, intptr_t arg)
{
    if (fd != 42)
        return EBADF;
    switch (cmd) {
    case F_GETFL: thread->td_retval[0] = O_RDWR; break;
    case F_SETFL: return (arg & O_NONBLOCK) ? 0 : EINVAL;
    case F_GETFD: thread->td_retval[0] = FD_CLOEXEC; break;
    case F_SETFD: return 0;
    default: return EINVAL;
    }
    return 0;
}

int main(void)
{
    int flags = ff_fcntl(42, LINUX_F_GETFL, (uintptr_t)0);
    if (flags != 2)
        return 2;
    int result = ff_fcntl(42, LINUX_F_SETFL, (uintptr_t)(flags | LINUX_O_NONBLOCK));
    if (result == flags) {
        printf(FAULT "\n");
        return 1;
    }
    if (result || ff_fcntl(42, LINUX_F_GETFD, (uintptr_t)0) != FD_CLOEXEC ||
        ff_fcntl(42, LINUX_F_SETFD, (uintptr_t)0) != 0)
        return 2;
    printf("fcntl: successful F_SETFL returned 0\n");
    return 0;
}
