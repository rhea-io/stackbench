#ifdef TRACEPOINT_ENABLED

#undef LTTNG_UST_TRACEPOINT_PROVIDER
#define LTTNG_UST_TRACEPOINT_PROVIDER mTCP

#undef LTTNG_UST_TRACEPOINT_INCLUDE
#define LTTNG_UST_TRACEPOINT_INCLUDE "./equal_flow_tp.h"

#if !defined(_EQUAL_FLOW_TP_H) || defined(LTTNG_UST_TRACEPOINT_HEADER_MULTI_READ)
#define _EQUAL_FLOW_TP_H

#include <lttng/tracepoint.h>

LTTNG_UST_TRACEPOINT_EVENT(
    LTTNG_UST_TRACEPOINT_PROVIDER,
    equal_flow,
    LTTNG_UST_TP_ARGS(
        int, duration
    ),
    LTTNG_UST_TP_FIELDS(
        lttng_ust_field_integer(int, duration, duration)
    )
)

LTTNG_UST_TRACEPOINT_EVENT(
    LTTNG_UST_TRACEPOINT_PROVIDER,
    ht_search,
    LTTNG_UST_TP_ARGS(
        int, try_times,
        int, duration
    ),
    LTTNG_UST_TP_FIELDS(
        lttng_ust_field_integer(int, try_times, try_times)
        lttng_ust_field_integer(int, duration, duration)
    )
)

LTTNG_UST_TRACEPOINT_EVENT(
    LTTNG_UST_TRACEPOINT_PROVIDER,
    raise_epollin,
    LTTNG_UST_TP_ARGS(
        int, stream_id,
        int, socket_id
    ),
    LTTNG_UST_TP_FIELDS(
        lttng_ust_field_integer(int, stream_id, stream_id)
        lttng_ust_field_integer(int, socket_id, socket_id)
    )
)

LTTNG_UST_TRACEPOINT_EVENT(
    LTTNG_UST_TRACEPOINT_PROVIDER,
    consume_epollin,
    LTTNG_UST_TP_ARGS(
        int, event,
        int, stream_id,
        int, socket_id
    ),
    LTTNG_UST_TP_FIELDS(
        lttng_ust_field_integer(int, event, event)
        lttng_ust_field_integer(int, stream_id, stream_id)
        lttng_ust_field_integer(int, socket_id, socket_id)
    )
)

LTTNG_UST_TRACEPOINT_EVENT(
    LTTNG_UST_TRACEPOINT_PROVIDER,
    new_conn,
    LTTNG_UST_TP_ARGS(
        int, stream_id,
        int, ret
    ),
    LTTNG_UST_TP_FIELDS(
        lttng_ust_field_integer(int, stream_id, stream_id)
        lttng_ust_field_integer(int, ret, ret)
    )
)

LTTNG_UST_TRACEPOINT_EVENT(
    LTTNG_UST_TRACEPOINT_PROVIDER,
    recv,
    LTTNG_UST_TP_ARGS(
        int, stream_id,
        int, socket_id,
        int, len
    ),
    LTTNG_UST_TP_FIELDS(
        lttng_ust_field_integer(int, stream_id, stream_id)
        lttng_ust_field_integer(int, socket_id, socket_id)
        lttng_ust_field_integer(int, len, len)
    )
)

LTTNG_UST_TRACEPOINT_EVENT(
    LTTNG_UST_TRACEPOINT_PROVIDER,
    accept,
    LTTNG_UST_TP_ARGS(
        int, listener_id,
        int, socket_id
    ),
    LTTNG_UST_TP_FIELDS(
        lttng_ust_field_integer(int, listener_id, listener_id)
        lttng_ust_field_integer(int, socket_id, socket_id)
    )
)


#endif /* _EQUAL_FLOW_TP_H */

#include <lttng/tracepoint-event.h>

#endif
