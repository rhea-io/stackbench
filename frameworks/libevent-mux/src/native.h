#ifndef LEM_NATIVE_H
#define LEM_NATIVE_H
#include "libevent_mux.h"
#include "stack_exec_backend.h"
#include <errno.h>
#include <stdint.h>
#include <sys/types.h>
#include <sys/epoll.h>
#if defined(USE_IX)
#define NO_DUNE
#include <ix_socket.h>
#elif defined(USE_MTCP)
#include <mtcp_api.h>
#include <mtcp_epoll.h>
extern _Thread_local mctx_t lem_mctx;
extern _Thread_local int lem_network_epoll;
/* mTCP reports a level-triggered condition once. It queues it again when
 * mtcp_recv(), mtcp_write() or mtcp_accept() leaves some of it, but not when the
 * application makes no such call: the socket then stays silent for ever.
 * The dispatch asks again for those sockets alone; EPOLL_CTL_MOD looks at
 * their buffers. */
struct lem_interest {
    uint32_t events;
    uint32_t unused; /* reported and not acted on since */
};
extern _Thread_local struct lem_interest *lem_interests; /* by descriptor */
extern _Thread_local int lem_interest_count;
/* An empty or full buffer (EAGAIN) is reported by the engine when it changes. */
static inline ssize_t lem_event_used(int fd, uint32_t event, ssize_t rc)
{
    if (fd >= 0 && fd < lem_interest_count && (rc > 0 || (rc < 0 && errno == EAGAIN)))
        lem_interests[fd].unused &= ~event;
    return rc;
}
#elif defined(USE_GVISOR)
#include <gvisor_netstack.h>
int lem_gvisor_owner(void);
static inline int lem_gvisor_result(int rc)
{ if (rc < 0) { errno = -rc; return -1; } return rc; }
#elif defined(USE_VPP)
#include <stdint.h>
#include <vcl/vppcom.h>
static inline int lem_vpp_result(int rc)
{ if (rc < 0) { errno = -rc; return -1; } return rc; }
int lem_vpp_owner(int fd);
#elif defined(USE_FSTACK)
#include <ff_api.h>
#include <ff_epoll.h>
int lem_fstack_owner(void);
int stack_exec_fstack_global_fini(void);
#elif defined(USE_TAS)
#include <tas_sockets.h>
#elif defined(USE_NTCP)
#include <ntcp_mux.h>
/* 0 on an initialized owner thread, else -1 with errno EPERM. */
int lem_ntcp_owner(void);
static inline int lem_ntcp_result(int rc)
{ if (rc < 0) { errno = -rc; return -1; } return rc; }
#endif
/* Context indices are permanently claimed: neither IX nor mTCP supports reuse. */
int lem_context_index(void);
#endif
