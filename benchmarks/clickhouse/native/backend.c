#define _GNU_SOURCE
#include "owner.h"
#include <socket_mux.h>
#include <socket_mux_worker.h>
#include <errno.h>
#include <sched.h>

static cpu_set_t application_cpus;
static int (*application_entry)(int, char **);

static int enter_application(int argc, char **argv)
{
    /* Backend bootstrap may pin its controller; CH pools must inherit the full
     * caller-supplied CPU budget, not that temporary single-core affinity. */
    if (sched_setaffinity(0, sizeof(application_cpus), &application_cpus))
        return -errno;
    return application_entry(argc, argv);
}

int ch_backend_run(int argc, char **argv, int (*entry)(int, char **))
{
    if (!entry)
        return -EINVAL;
    if (sched_getaffinity(0, sizeof(application_cpus), &application_cpus))
        return -errno;
    application_entry = entry;
    return stack_controller_run(argc, argv, enter_application);
}

int ch_backend_errno(void) { return mux_errno(); }

const char *ch_backend_name(void)
{
#if defined(USE_LINUX)
    return "linux";
#elif defined(USE_IX)
    return "ix";
#elif defined(USE_MTCP)
    return "mtcp";
#elif defined(USE_TAS)
    return "tas";
#elif defined(USE_CALADAN)
    return "caladan";
#elif defined(USE_SEASTAR)
    return "seastar";
#elif defined(USE_VPP)
    return "vpp";
#elif defined(USE_IIP)
    return "iip";
#elif defined(USE_FSTACK)
    return "fstack";
#elif defined(USE_DEMIKERNEL)
    return "demikernel";
#elif defined(USE_GVISOR)
    return "gvisor";
#elif defined(USE_NTCP)
    return "ntcp";
#else
#error Unsupported ClickHouse network backend
#endif
}
