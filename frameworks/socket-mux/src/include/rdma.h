/* Copyright (c) 2025-2026 Minhu Wang. SPDX-License-Identifier: MIT */
#ifndef SOCKET_MUX_RDMA_H
#define SOCKET_MUX_RDMA_H
#include <sys/epoll.h>
/* Servers over RDMA SEND and RECV (stacks/rdma/include/rdma_mux.h says what is
 * supported). One worker, index 0, on the address of the configuration
 * RDMA_MUX_CONFIG names. Descriptors are the worker's own; the engine runs
 * only inside its mux_* calls (no stack thread). One epoll per worker. */
struct rdma_thread_initializer { int index; };
#define BACKEND_THREAD_INITIALIZER struct rdma_thread_initializer
#define EPOLL_EVENT_TYPE struct epoll_event
/* 0, or -1 with errno ENOTSUP unless count is 1. */
int mux_rdma_owners(unsigned count);
/* After the worker's last call: completes its closes, for the configured
 * close_timeout, and ends its engine; 0 or -1 with errno. */
int mux_rdma_worker_fini(void);
#endif
