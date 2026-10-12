#include <assert.h>
#include <errno.h>
#include <stdint.h>
#include <string.h>
#include "../lib/ff_host_interface.h"

/* Exercise the real conversion; rename exported wrappers to avoid duplicate
 * symbols when linking the complete native archive. No fake network engine. */
#define ff_epoll_create test_ff_epoll_create
#define ff_epoll_ctl test_ff_epoll_ctl
#define ff_epoll_wait test_ff_epoll_wait
#include "../lib/ff_epoll.c"

int main(void)
{
    const uintptr_t values[] = {0, 1, UINT64_C(0x12345678abcdef01)};
    for (unsigned i = 0; i < sizeof(values) / sizeof(values[0]); ++i) {
        struct epoll_event event;
        memset(&event, 0xa5, sizeof(event));
        struct kevent native;
        EV_SET(&native, 42, EVFILT_READ, 0, 0, 1, (void *)values[i]);
        void *next = &event;
        ff_event_to_epoll(&next, &native);
        assert(event.events == EPOLLIN);
        assert(event.data.u64 == values[i]);
        assert(next == &event + 1);
    }
    errno = EDOM;
    assert(ff_os_errno_value(0) == 0);
    assert(ff_os_errno_value(ff_ECONNRESET) == ECONNRESET);
    assert(ff_os_errno_value(ff_EINPROGRESS) == EINPROGRESS);
    assert(ff_os_errno_value(ff_ECONNREFUSED) == ECONNREFUSED);
    assert(ff_os_errno_value(ff_EAGAIN) == EAGAIN);
    assert(errno == EDOM);
    return 0;
}
