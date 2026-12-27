/* Copyright (c) 2025-2026 Minhu Wang. SPDX-License-Identifier: MIT */
#include "ff_epoll.c"

#define FAULT "epoll: zero event tag became descriptor 42"

int main(void)
{
    const uintptr_t tags[] = {1, UINT64_C(0x12345678abcdef01), 0};
    for (unsigned i = 0; i < sizeof(tags) / sizeof(tags[0]); ++i) {
        struct epoll_event event = {.data.u64 = UINT64_MAX};
        struct kevent native;
        void *next = &event;
        EV_SET(&native, 42, EVFILT_READ, 0, 0, 1, (void *)tags[i]);
        ff_event_to_epoll(&next, &native);
        if (event.events != EPOLLIN || next != &event + 1)
            return 2;
        if (tags[i] == 0 && event.data.u64 == UINT64_C(0xffffffff0000002a)) {
            puts(FAULT);
            return 1;
        }
        if (event.data.u64 != tags[i])
            return 2;
    }
    puts("epoll: all 3 event tags preserved, including zero");
    return 0;
}
