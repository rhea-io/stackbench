#ifdef TRACEPOINT_ENABLED

#undef LTTNG_UST_TRACEPOINT_PROVIDER
#define LTTNG_UST_TRACEPOINT_PROVIDER ix

#undef LTTNG_UST_TRACEPOINT_INCLUDE
#define LTTNG_UST_TRACEPOINT_INCLUDE "ix/ix_tp.h"

#if !defined(_IX_TP_H) || defined(LTTNG_UST_TRACEPOINT_HEADER_MULTI_READ)
#define _IX_TP_H

#include <lttng/tracepoint.h>

LTTNG_UST_TRACEPOINT_EVENT(
    LTTNG_UST_TRACEPOINT_PROVIDER,
    send,
    LTTNG_UST_TP_ARGS(
        int, len
    ),
    LTTNG_UST_TP_FIELDS(
        lttng_ust_field_integer(int, len, len)
    )
)

LTTNG_UST_TRACEPOINT_EVENT(
    LTTNG_UST_TRACEPOINT_PROVIDER,
    tcp_sendv,
    LTTNG_UST_TP_ARGS(
        int, len
    ),
    LTTNG_UST_TP_FIELDS(
        lttng_ust_field_integer(int, len, len)
    )
)

LTTNG_UST_TRACEPOINT_EVENT(
    LTTNG_UST_TRACEPOINT_PROVIDER,
    issue_writes,
    LTTNG_UST_TP_ARGS(
        int, len
    ),
    LTTNG_UST_TP_FIELDS(
        lttng_ust_field_integer(int, len, len)
    )
)

LTTNG_UST_TRACEPOINT_EVENT(
    LTTNG_UST_TRACEPOINT_PROVIDER,
    issue_write,
    LTTNG_UST_TP_ARGS(
        int, len
    ),
    LTTNG_UST_TP_FIELDS(
        lttng_ust_field_integer(int, len, len)
    )
)

LTTNG_UST_TRACEPOINT_EVENT(
    LTTNG_UST_TRACEPOINT_PROVIDER,
    segment,
    LTTNG_UST_TP_ARGS(
        int, len
    ),
    LTTNG_UST_TP_FIELDS(
        lttng_ust_field_integer(int, len, len)
    )
)

LTTNG_UST_TRACEPOINT_EVENT(
    LTTNG_UST_TRACEPOINT_PROVIDER,
    send_simple,
    LTTNG_UST_TP_ARGS(
        uint64_t, s,
        int, tracking_idx,
        int, len,
        int, buffer_off,
        int, buffer_len,
        int, buffer_start
    ),
    LTTNG_UST_TP_FIELDS(
        lttng_ust_field_integer(uint64_t, s, s)
        lttng_ust_field_integer(int, tracking_idx, tracking_idx)
        lttng_ust_field_integer(int, len, len)
        lttng_ust_field_integer(int, buffer_off, buffer_off)
        lttng_ust_field_integer(int, buffer_len, buffer_len)
        lttng_ust_field_integer(int, buffer_start, buffer_start)
    )
)

LTTNG_UST_TRACEPOINT_EVENT(
    LTTNG_UST_TRACEPOINT_PROVIDER,
    recv_simple,
    LTTNG_UST_TP_ARGS(
        uint64_t, s,
        int, tracking_idx,
        int, len,
        int, buffer_off,
        int, buffer_len,
        int, buffer_start
    ),
    LTTNG_UST_TP_FIELDS(
        lttng_ust_field_integer(uint64_t, s, s)
        lttng_ust_field_integer(int, tracking_idx, tracking_idx)
        lttng_ust_field_integer(int, len, len)
        lttng_ust_field_integer(int, buffer_off, buffer_off)
        lttng_ust_field_integer(int, buffer_len, buffer_len)
        lttng_ust_field_integer(int, buffer_start, buffer_start)
    )
)


LTTNG_UST_TRACEPOINT_EVENT(
    LTTNG_UST_TRACEPOINT_PROVIDER,
    activate,
    LTTNG_UST_TP_ARGS(
        uint64_t, s,
        int, tracking_idx,
        int, len,
        int, buffer_off,
        int, buffer_len,
        int, buffer_start
    ),
    LTTNG_UST_TP_FIELDS(
        lttng_ust_field_integer(uint64_t, s, s)
        lttng_ust_field_integer(int, tracking_idx, tracking_idx)
        lttng_ust_field_integer(int, len, len)
        lttng_ust_field_integer(int, buffer_off, buffer_off)
        lttng_ust_field_integer(int, buffer_len, buffer_len)
        lttng_ust_field_integer(int, buffer_start, buffer_start)
    )
)

LTTNG_UST_TRACEPOINT_EVENT(
    LTTNG_UST_TRACEPOINT_PROVIDER,
    deactivate,
    LTTNG_UST_TP_ARGS(
        uint64_t, s,
        int, tracking_idx,
        int, len,
        int, buffer_off,
        int, buffer_len,
        int, buffer_start
    ),
    LTTNG_UST_TP_FIELDS(
        lttng_ust_field_integer(uint64_t, s, s)
        lttng_ust_field_integer(int, tracking_idx, tracking_idx)
        lttng_ust_field_integer(int, len, len)
        lttng_ust_field_integer(int, buffer_off, buffer_off)
        lttng_ust_field_integer(int, buffer_len, buffer_len)
        lttng_ust_field_integer(int, buffer_start, buffer_start)
    )
)

LTTNG_UST_TRACEPOINT_EVENT(
    LTTNG_UST_TRACEPOINT_PROVIDER,
    eth_send,
    LTTNG_UST_TP_ARGS(
        int, len
    ),
    LTTNG_UST_TP_FIELDS(
        lttng_ust_field_integer(int, len, len)
    )
)

LTTNG_UST_TRACEPOINT_EVENT(
    LTTNG_UST_TRACEPOINT_PROVIDER,
    empty_ack,
    LTTNG_UST_TP_ARGS(
        int, len
    ),
    LTTNG_UST_TP_FIELDS(
        lttng_ust_field_integer(int, len, len)
    )
)

LTTNG_UST_TRACEPOINT_EVENT(
    LTTNG_UST_TRACEPOINT_PROVIDER,
    eth_recv,
    LTTNG_UST_TP_ARGS(
        int, idx,
        int, batch,
        int, rxq_length
    ),
    LTTNG_UST_TP_FIELDS(
        lttng_ust_field_integer(int, idx, idx)
        lttng_ust_field_integer(int, batch, batch)
        lttng_ust_field_integer(int, rxq_length, rxq_length)
    )
)

LTTNG_UST_TRACEPOINT_EVENT(
    LTTNG_UST_TRACEPOINT_PROVIDER,
    rtt,
    LTTNG_UST_TP_ARGS(
        uint64_t, flow,
        uint64_t, begin,
        uint64_t, end,
        int, rtt,
        int, smooth_rtt,
        int, rtt_var,
        int, rto,
        int, ato
    ),
    LTTNG_UST_TP_FIELDS(
        lttng_ust_field_integer(uint64_t, flow, flow)
        lttng_ust_field_integer(uint64_t, begin, begin)
        lttng_ust_field_integer(uint64_t, end, end)
        lttng_ust_field_integer(int, rtt, rtt)
        lttng_ust_field_integer(int, smooth_rtt, smooth_rtt)
        lttng_ust_field_integer(int, rtt_var, rtt_var)
        lttng_ust_field_integer(int, rto, rto)
        lttng_ust_field_integer(int, ato, ato)
    )
)

LTTNG_UST_TRACEPOINT_EVENT(
    LTTNG_UST_TRACEPOINT_PROVIDER,
    tcp_timer,
    LTTNG_UST_TP_ARGS(
        uint64_t, flow,
        uint64_t, next
    ),
    LTTNG_UST_TP_FIELDS(
        lttng_ust_field_integer(uint64_t, flow, flow)
        lttng_ust_field_integer(uint64_t, next, next)
    )
)

LTTNG_UST_TRACEPOINT_EVENT(
    LTTNG_UST_TRACEPOINT_PROVIDER,
    retransmit,
    LTTNG_UST_TP_ARGS(
        uint64_t, flow,
        int, event,
        uint64_t, expire,
        uint64_t, now,
        uint32_t, last_ack,
        uint32_t, snd_next,
        uint32_t, packet_seq,
        uint32_t, packet_ack
    ),
    LTTNG_UST_TP_FIELDS(
        lttng_ust_field_integer(uint64_t, flow, flow)
        lttng_ust_field_integer(int, event, event)
        lttng_ust_field_integer(uint64_t, expire, expire)
        lttng_ust_field_integer(uint64_t, now, now)
        lttng_ust_field_integer(uint32_t, last_ack, last_ack)
        lttng_ust_field_integer(uint32_t, snd_next, snd_next)
        lttng_ust_field_integer(uint32_t, packet_seq, packet_seq)
        lttng_ust_field_integer(uint32_t, packet_ack, packet_ack)
    )
)

LTTNG_UST_TRACEPOINT_EVENT(
    LTTNG_UST_TRACEPOINT_PROVIDER,
    timer,
    LTTNG_UST_TP_ARGS(
        int, index,
        uint64_t, flow,
        int, operation,
        int, wheel,
        int, offset,
        uint64_t, now,
        uint64_t, expire
    ),
    LTTNG_UST_TP_FIELDS(
        lttng_ust_field_integer(int, index, index)
        lttng_ust_field_integer(uint64_t, flow, flow)
        lttng_ust_field_integer(int, operation, operation)
        lttng_ust_field_integer(int, wheel, wheel)
        lttng_ust_field_integer(int, offset, offset)
        lttng_ust_field_integer(uint64_t, now, now)
        lttng_ust_field_integer(uint64_t, expire, expire)
    )
)

LTTNG_UST_TRACEPOINT_EVENT(
    LTTNG_UST_TRACEPOINT_PROVIDER,
    list_insert,
    LTTNG_UST_TP_ARGS(
        uint64_t, header,
        uint64_t, node
    ),
    LTTNG_UST_TP_FIELDS(
        lttng_ust_field_integer(uint64_t, header, header)
        lttng_ust_field_integer(uint64_t, node, node)
    )
)

LTTNG_UST_TRACEPOINT_EVENT(
    LTTNG_UST_TRACEPOINT_PROVIDER,
    list_remove,
    LTTNG_UST_TP_ARGS(
        uint64_t, node
    ),
    LTTNG_UST_TP_FIELDS(
        lttng_ust_field_integer(uint64_t, node, node)
    )
)

LTTNG_UST_TRACEPOINT_EVENT(
    LTTNG_UST_TRACEPOINT_PROVIDER,
    tcp_control,
    LTTNG_UST_TP_ARGS(
        uint16_t, source_port,
        uint16_t, target_port,
        uint32_t, seq,
        uint32_t, ack,
        uint32_t, wnd,
        uint32_t, tcplen,
        int, direction
    ),
    LTTNG_UST_TP_FIELDS(
        lttng_ust_field_integer(uint32_t, source_port, source_port)
        lttng_ust_field_integer(uint32_t, target_port, target_port)
        lttng_ust_field_integer(uint32_t, seq, seq)
        lttng_ust_field_integer(uint32_t, ack, ack)
        lttng_ust_field_integer(uint32_t, wnd, wnd)
        lttng_ust_field_integer(uint32_t, tcplen, tcplen)
        lttng_ust_field_integer(int, direction, direction)
    )
)

LTTNG_UST_TRACEPOINT_EVENT(
    LTTNG_UST_TRACEPOINT_PROVIDER,
    tcp_cc,
    LTTNG_UST_TP_ARGS(
        uint64_t, cookie,
        uint32_t, cwnd,
        uint32_t, ssthresh,
        uint32_t, dupacks
    ),
    LTTNG_UST_TP_FIELDS(
        lttng_ust_field_integer(uint64_t, cookie, cookie)
        lttng_ust_field_integer(uint32_t, cwnd, cwnd)
        lttng_ust_field_integer(uint32_t, ssthresh, ssthresh)
        lttng_ust_field_integer(uint32_t, dupacks, dupacks)
    )
)

#endif /* _IX_TP_H */

#include <lttng/tracepoint-event.h>

#endif
