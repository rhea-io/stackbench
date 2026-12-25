/* Copyright (c) 2025-2026 Minhu Wang. SPDX-License-Identifier: MIT */
/* Links librdma_mux.a through rdma-mux.pc alone; without rdma_mux_init, no
 * thread is the worker and every call fails with an errno. */
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>

#include <rdma_mux.h>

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
    EXPECT(rdma_mux_thread_init(), -ENOTSUP);
    EXPECT(rdma_mux_thread_fini(), -ENOTSUP);
    EXPECT(rdma_mux_socket(AF_INET, SOCK_STREAM, 0), -ENOTSUP);
    EXPECT(rdma_mux_read(0, buffer, sizeof buffer), -ENOTSUP);
    EXPECT(rdma_mux_write(0, buffer, sizeof buffer), -ENOTSUP);
    EXPECT(rdma_mux_epoll_create(), -ENOTSUP);
    EXPECT(rdma_mux_epoll_wait(0, &event, 1, 0), -ENOTSUP);
    EXPECT(rdma_mux_sync(), -ENOTSUP);
    EXPECT(rdma_mux_fini(), -ENOTSUP);
    EXPECT(rdma_mux_init("/nonexistent/rdma-mux.json"), -ENOENT);
    return EXIT_SUCCESS;
}
