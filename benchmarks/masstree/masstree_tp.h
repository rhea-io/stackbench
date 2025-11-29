#ifdef TRACEPOINT_ENABLED

#undef LTTNG_UST_TRACEPOINT_PROVIDER
#define LTTNG_UST_TRACEPOINT_PROVIDER masstree

#undef LTTNG_UST_TRACEPOINT_INCLUDE
#define LTTNG_UST_TRACEPOINT_INCLUDE "./masstree_tp.h"

#if !defined(_MASSTREE_TP_H) || defined(LTTNG_UST_TRACEPOINT_HEADER_MULTI_READ)
#define _MASSTREE_TP_H

#include <lttng/tracepoint.h>

LTTNG_UST_TRACEPOINT_EVENT(
    LTTNG_UST_TRACEPOINT_PROVIDER,
    operation,
    LTTNG_UST_TP_ARGS(
        int, thread,
        uint64_t, duration
    ),
    LTTNG_UST_TP_FIELDS(
        lttng_ust_field_integer(int, thread, thread)
        lttng_ust_field_integer(uint64_t, duration, duration)
    )
)

LTTNG_UST_TRACEPOINT_EVENT(
    LTTNG_UST_TRACEPOINT_PROVIDER,
    replace,
    LTTNG_UST_TP_ARGS(
        uint64_t, duration1,
        uint64_t, duration2
    ),
    LTTNG_UST_TP_FIELDS(
        lttng_ust_field_integer(uint64_t, duration1, duration1)
        lttng_ust_field_integer(uint64_t, duration2, duration2)
    )
)

LTTNG_UST_TRACEPOINT_EVENT(
    LTTNG_UST_TRACEPOINT_PROVIDER,
    alloc,
    LTTNG_UST_TP_ARGS(
        uint64_t, alloc
    ),
    LTTNG_UST_TP_FIELDS(
        lttng_ust_field_integer(uint64_t, alloc, alloc)
    )
)

LTTNG_UST_TRACEPOINT_EVENT(
    LTTNG_UST_TRACEPOINT_PROVIDER,
    epoll_wait,
    LTTNG_UST_TP_ARGS(
        int, thread,
        uint64_t, entries
    ),
    LTTNG_UST_TP_FIELDS(
        lttng_ust_field_integer(int, thread, thread)
        lttng_ust_field_integer(uint64_t, entries, entries)
    )
)

LTTNG_UST_TRACEPOINT_EVENT(
    LTTNG_UST_TRACEPOINT_PROVIDER,
    io_uring,
    LTTNG_UST_TP_ARGS(
        int, thread,
        int, submit,
        int, complete
    ),
    LTTNG_UST_TP_FIELDS(
        lttng_ust_field_integer(int, thread, thread)
        lttng_ust_field_integer(int, submit, submit)
        lttng_ust_field_integer(int, complete, complete)
    )
)
#endif /* _MASSTREE_TP_H */

#include <lttng/tracepoint-event.h>

#endif
