#ifdef TRACEPOINT_ENABLED

#undef LTTNG_UST_TRACEPOINT_PROVIDER
#define LTTNG_UST_TRACEPOINT_PROVIDER ix_flow

#undef LTTNG_UST_TRACEPOINT_INCLUDE
#define LTTNG_UST_TRACEPOINT_INCLUDE "./flow_tp.h"

#if !defined(_FLOW_TP_H) || defined(LTTNG_UST_TRACEPOINT_HEADER_MULTI_READ)
#define _FLOW_TP_H

#include <lttng/tracepoint.h>

#endif /* _FLOW_TP_H */

#include <lttng/tracepoint-event.h>

#endif
