#ifdef TRACEPOINT_ENABLED

#undef LTTNG_UST_TRACEPOINT_PROVIDER
#define LTTNG_UST_TRACEPOINT_PROVIDER socket_mux

#undef LTTNG_UST_TRACEPOINT_INCLUDE
#define LTTNG_UST_TRACEPOINT_INCLUDE "./socket_mux_tp.h"

#if !defined(_NEPER_TP_H) || defined(LTTNG_UST_TRACEPOINT_HEADER_MULTI_READ)
#define _LANCET_TP_H

#include <lttng/tracepoint.h>

LTTNG_UST_TRACEPOINT_EVENT(
    LTTNG_UST_TRACEPOINT_PROVIDER,
    tx_timestamp,
    LTTNG_UST_TP_ARGS(
        int, fd,
        long, byte,
        uint64_t, seconds,
        uint64_t, nanoseconds
    ),
    LTTNG_UST_TP_FIELDS(
        lttng_ust_field_integer(int, fd, fd)
        lttng_ust_field_integer(int, byte, byte)
        lttng_ust_field_integer(long, seconds, seconds)
        lttng_ust_field_integer(long, nanoseconds, nanoseconds)
    )
)


LTTNG_UST_TRACEPOINT_EVENT(
    LTTNG_UST_TRACEPOINT_PROVIDER,
    rx_timestamp,
    LTTNG_UST_TP_ARGS(
        int, fd,
        long, byte,
        uint64_t, seconds,
        uint64_t, nanoseconds
    ),
    LTTNG_UST_TP_FIELDS(
        lttng_ust_field_integer(int, fd, fd)
        lttng_ust_field_integer(int, byte, byte)
        lttng_ust_field_integer(long, seconds, seconds)
        lttng_ust_field_integer(long, nanoseconds, nanoseconds)
    )
)

LTTNG_UST_TRACEPOINT_EVENT(
    LTTNG_UST_TRACEPOINT_PROVIDER,
    rx_message_boundary,
    LTTNG_UST_TP_ARGS(
        int, fd,
        long, byte,
        uint64_t, idx
    ),
    LTTNG_UST_TP_FIELDS(
        lttng_ust_field_integer(int, fd, fd)
        lttng_ust_field_integer(int, byte, byte)
        lttng_ust_field_integer(long, idx, idx)
    )
)

LTTNG_UST_TRACEPOINT_EVENT(
    LTTNG_UST_TRACEPOINT_PROVIDER,
    tx_message_boundary,
    LTTNG_UST_TP_ARGS(
        int, fd,
        long, byte,
        uint64_t, idx
    ),
    LTTNG_UST_TP_FIELDS(
        lttng_ust_field_integer(int, fd, fd)
        lttng_ust_field_integer(int, byte, byte)
        lttng_ust_field_integer(long, idx, idx)
    )
)

LTTNG_UST_TRACEPOINT_EVENT(
    LTTNG_UST_TRACEPOINT_PROVIDER,
    tx_message,
    LTTNG_UST_TP_ARGS(
        int, tid,
        int, fd,
        long, byte
    ),
    LTTNG_UST_TP_FIELDS(
        lttng_ust_field_integer(int, tid, tid)
        lttng_ust_field_integer(int, fd, fd)
        lttng_ust_field_integer(long, byte, byte)
    )
)

LTTNG_UST_TRACEPOINT_EVENT(
    LTTNG_UST_TRACEPOINT_PROVIDER,
    rx_message,
    LTTNG_UST_TP_ARGS(
        int, tid,
        int, fd,
        long, byte
    ),
    LTTNG_UST_TP_FIELDS(
        lttng_ust_field_integer(int, tid, tid)
        lttng_ust_field_integer(int, fd, fd)
        lttng_ust_field_integer(long, byte, byte)
    )
)

#endif /* _LANCET_TP_H */

#include <lttng/tracepoint-event.h>

#endif
