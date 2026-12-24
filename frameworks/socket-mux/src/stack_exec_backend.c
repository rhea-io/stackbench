#include "socket_mux.h"
#include "stack_exec_backend.h"
#include "backend_context.h"
#if defined(USE_GVISOR)
#include <stdio.h>
#include <string.h>
#endif

static BACKEND_THREAD_INITIALIZER initializer(const struct stack_worker_config *config)
{
    BACKEND_THREAD_INITIALIZER init = {0};
#if defined(USE_TAS)
    (void)config;
    init.context_opaque = NULL;
#else
    init.index = config->index;
#endif
#if defined(USE_IX)
    init.batch_depth = config->batch_depth ? config->batch_depth : 1024;
#endif
    return init;
}

#if defined(USE_TAS)
extern int mux_tas_executor_init(struct mux_initializer *initializer);
#endif
int stack_exec_backend_init(const char *program, int argc, char **argv)
{
    struct mux_initializer init = {.program = (char *)program, .argc = argc, .argv = argv};
#if defined(USE_FSTACK) || defined(USE_DEMIKERNEL) || defined(USE_GVISOR) || defined(USE_NTCP) \
    || defined(USE_RDMA)
    return mux_init(&init) ? -mux_errno() : 0;
#elif defined(USE_TAS)
    return mux_tas_executor_init(&init);
#else
    return mux_init(&init);
#endif
}
int stack_exec_backend_thread_init(const struct stack_worker_config *config)
{
#if defined(USE_FSTACK) || defined(USE_DEMIKERNEL)
    if (!config || config->index != 0 || config->cpu != -1) return -EINVAL;
#endif
    BACKEND_THREAD_INITIALIZER init = initializer(config);
#if defined(USE_IIP) || defined(USE_FSTACK) || defined(USE_DEMIKERNEL) || defined(USE_GVISOR) || defined(USE_NTCP) \
    || defined(USE_RDMA)
    return mux_thread_init(&init) ? -mux_errno() : 0;
#else
    return mux_thread_init(&init);
#endif
}
int stack_exec_backend_listen(int listenfd, int eventfd,
                              const struct stack_worker_config *config)
{
#if defined(USE_FSTACK) || defined(USE_DEMIKERNEL)
    if (!config || config->index != 0 || config->cpu != -1) return -EINVAL;
#endif
    BACKEND_THREAD_INITIALIZER init = initializer(config);
#if defined(USE_FSTACK) || defined(USE_DEMIKERNEL) || defined(USE_GVISOR) || defined(USE_NTCP) \
    || defined(USE_RDMA)
    return mux_listen_epoll_postprocess(listenfd, eventfd, &init) ? -mux_errno() : 0;
#else
    return mux_listen_epoll_postprocess(listenfd, eventfd, &init);
#endif
}
int stack_exec_backend_errno(void) { return mux_errno(); }
int stack_exec_backend_thread_fini(void)
{
#if defined(USE_TAS)
    /* Publish FIN updates queued after the final event-loop batch.
     * ponytail: one poll; backpressured shutdown needs a native drain. */
    mux_sync();
#elif defined(USE_DEMIKERNEL)
    if (mux_demikernel_worker_fini()) return -mux_errno();
#elif defined(USE_FSTACK)
    if (mux_fstack_worker_fini()) return -mux_errno();
#elif defined(USE_IIP)
    if (mux_iip_worker_fini()) return -mux_errno();
#elif defined(USE_GVISOR)
    if (mux_gvisor_worker_fini()) return -errno;
#elif defined(USE_VPP)
    if (mux_vpp_worker_fini()) return -errno;
#elif defined(USE_NTCP)
    if (mux_ntcp_worker_fini()) return -mux_errno();
#elif defined(USE_RDMA)
    if (mux_rdma_worker_fini()) return -mux_errno();
#elif defined(USE_IX) || defined(USE_MTCP)
    if (mux_context_fini()) return errno ? -errno : -EIO;
#elif defined(USE_SEASTAR)
    if (mux_seastar_worker_fini()) return -mux_errno();
#elif defined(USE_CALADAN)
    stack_exec_backend_set_worker(NULL);
    if (mux_caladan_worker_fini()) return -mux_errno();
#endif
    return 0;
}
#if defined(USE_NTCP)
int stack_exec_backend_owners(unsigned count) { return mux_ntcp_owners(count) ? -mux_errno() : 0; }
#elif defined(USE_RDMA)
int stack_exec_backend_owners(unsigned count) { return mux_rdma_owners(count) ? -mux_errno() : 0; }
#endif
#if defined(USE_GVISOR)
int stack_exec_backend_global_fini(void)
{
    if (!mux_fini()) return 0;
    int error = mux_errno();
    /* The entry's own status may hide it. */
    fprintf(stderr, "socket-mux gvisor: ending the netstack: %s\n", strerror(error));
    return -error;
}
#endif
#if defined(USE_CALADAN)
extern void *mux_caladan_execution_worker(void);
extern void mux_caladan_set_execution_worker(void *);
extern int mux_caladan_error(int);
int stack_exec_backend_in_runtime(void) { return mux_caladan_in_runtime(); }
void *stack_exec_backend_current_worker(void) { return mux_caladan_execution_worker(); }
void stack_exec_backend_set_worker(void *worker) { mux_caladan_set_execution_worker(worker); }
int stack_exec_backend_error(int error) { return mux_caladan_error(error); }
int stack_exec_backend_run(void (*fn)(void *), void *arg) { return mux_caladan_run(fn, arg); }
#endif
