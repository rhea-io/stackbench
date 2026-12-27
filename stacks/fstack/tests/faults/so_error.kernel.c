/* Copyright (c) 2025-2026 Minhu Wang. SPDX-License-Identifier: MIT */
#include "ff_syscall_wrapper.c"

#define FAULT "SO_ERROR: reset and refusal returned FreeBSD errors 54 and 61"

static struct thread td;
__thread struct thread *pcurthread = &td;
static int pending = ECONNRESET;
static int reads;
extern int *__errno_location(void);

/* As in sogetopt, read and clear one pending FreeBSD socket error. */
int kern_getsockopt(struct thread *thread, int fd, int level, int name,
    void *value, enum uio_seg seg, socklen_t *len)
{
    ++reads;
    if (fd != 42 || level != SOL_SOCKET || name != SO_ERROR)
        return EINVAL;
    *len = MIN(*len, sizeof(pending));
    memcpy(value, &pending, *len);
    pending = 0;
    return 0;
}

int main(void)
{
    int value = -1;
    socklen_t len = sizeof(value);
    if (ff_getsockopt(43, LINUX_SOL_SOCKET, LINUX_SO_ERROR, &value, &len) != -1 ||
        reads != 1 || *__errno_location() != EINVAL || value != -1 || len != sizeof(value))
        return 2;
    *__errno_location() = 33;
    if (ff_getsockopt(42, LINUX_SOL_SOCKET, LINUX_SO_ERROR, &value, &len) ||
        reads != 2 || len != sizeof(value) || *__errno_location() != 33 || pending)
        return 2;
    int reset = value;
    if (ff_getsockopt(42, LINUX_SOL_SOCKET, LINUX_SO_ERROR, &value, &len) || value || reads != 3)
        return 2;
    unsigned char short_value[2] = {0, 0xa5};
    pending = ECONNREFUSED;
    len = 1;
    if (ff_getsockopt(42, LINUX_SOL_SOCKET, LINUX_SO_ERROR, short_value, &len) ||
        reads != 4 || len != 1 || short_value[1] != 0xa5 || *__errno_location() != 33 || pending)
        return 2;
    if (reset == 54 && short_value[0] == 61) {
        printf(FAULT "\n");
        return 1;
    }
    if (reset != 104 || short_value[0] != 111)
        return 2;
    printf("SO_ERROR: reset and refusal returned Linux errors 104 and 111\n");
    return 0;
}
