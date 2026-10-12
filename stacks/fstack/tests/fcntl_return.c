#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <ff_api.h>

int main(void)
{
    /* ff_fcntl always consumes a uintptr_t third argument, even for getters. */
    int flags = ff_fcntl(42, F_GETFL, (uintptr_t)0);
    assert(flags == O_RDWR);
    errno = EAFNOSUPPORT; /* A successful setter must not report stale flags. */
    assert(ff_fcntl(42, F_SETFL, (uintptr_t)(flags | O_NONBLOCK)) == 0);
    assert(errno == EAFNOSUPPORT);
    assert(ff_fcntl(42, F_GETFL, (uintptr_t)0) == (O_RDWR | O_NONBLOCK));
    assert(ff_fcntl(42, F_SETFD, (uintptr_t)FD_CLOEXEC) == 0);
    assert(ff_fcntl(42, F_GETFD, (uintptr_t)0) == FD_CLOEXEC);
    assert(ff_fcntl(42, F_SETFD, (uintptr_t)0) == 0);
    assert(ff_fcntl(42, F_GETFD, (uintptr_t)0) == 0);
    assert(ff_fcntl(42, F_DUPFD, (uintptr_t)73) == 73);
    assert(ff_fcntl(42, F_SETFL, (uintptr_t)O_RDWR) == 0);
    assert(ff_fcntl(42, F_GETFL, (uintptr_t)0) == O_RDWR);

    const int commands[] = {F_GETFL, F_SETFL, F_GETFD, F_SETFD, F_DUPFD};
    for (unsigned i = 0; i < sizeof(commands) / sizeof(commands[0]); ++i) {
        errno = EAFNOSUPPORT;
        assert(ff_fcntl(-1, commands[i], (uintptr_t)0) == -1);
        assert(errno == EBADF);
    }
    puts("fcntl return-slot fixture: PASS (not a live engine test)");
    return 0;
}
