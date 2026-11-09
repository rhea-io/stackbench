/* Links libntcp_mux.a through ntcp-mux.pc alone; without ntcp_mux_init, no
 * thread is an owner and every call fails with an errno. */
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/epoll.h>

#include <ntcp_mux.h>

#define EXPECT(call, want)                                                   \
    do {                                                                     \
        long got = (long)(call);                                             \
        if (got != (long)(want)) {                                           \
            fprintf(stderr, "%s = %ld, not %ld\n", #call, got, (long)(want)); \
            return EXIT_FAILURE;                                             \
        }                                                                    \
    } while (0)

int main(void) {
    struct epoll_event event = {0};
    char buffer[8];
    EXPECT(ntcp_mux_owner_count(), 0);
    EXPECT(ntcp_mux_thread_init(0), -ENOTSUP);
    EXPECT(ntcp_mux_thread_fini(), -ENOTSUP);
    EXPECT(ntcp_mux_socket(AF_INET, SOCK_STREAM, 0), -ENOTSUP);
    EXPECT(ntcp_mux_read(0, buffer, sizeof buffer), -ENOTSUP);
    EXPECT(ntcp_mux_write(0, buffer, sizeof buffer), -ENOTSUP);
    EXPECT(ntcp_mux_epoll_create(), -ENOTSUP);
    EXPECT(ntcp_mux_epoll_wait(0, &event, 1, 0), -ENOTSUP);
    EXPECT(ntcp_mux_sync(), -ENOTSUP);
    EXPECT(ntcp_mux_fini(), -ENOTSUP);
    EXPECT(ntcp_mux_init("/nonexistent/ntcp-mux.json"), -ENOENT);
    EXPECT(ntcp_mux_owner_count(), 0);
    return EXIT_SUCCESS;
}
