#ifdef TRACEPOINT_ENABLED

#undef LTTNG_UST_TRACEPOINT_PROVIDER
#define LTTNG_UST_TRACEPOINT_PROVIDER tas

#undef LTTNG_UST_TRACEPOINT_INCLUDE
#define LTTNG_UST_TRACEPOINT_INCLUDE "./cc_tp.h"

#if !defined(_CC_TP_H) || defined(LTTNG_UST_TRACEPOINT_HEADER_MULTI_READ)
#define _CC_TP_H

#include <lttng/tracepoint.h>

LTTNG_UST_TRACEPOINT_EVENT(
    LTTNG_UST_TRACEPOINT_PROVIDER,
    cc,
    LTTNG_UST_TP_ARGS(
        int, drops,
        int, acks,
        uint32_t, ack_bytes,
        int, rtt,
        int, rate,
        uint32_t, cwnd,
        int, remote_port,
        int, flow_id,
        int, dp_id,
        int, app_id
    ),
    LTTNG_UST_TP_FIELDS(
        lttng_ust_field_integer(int, drops, drops)
        lttng_ust_field_integer(int, acks, acks)
        lttng_ust_field_integer(uint32_t, ack_bytes, ack_bytes)
        lttng_ust_field_integer(int, rtt, rtt)
        lttng_ust_field_integer(int, rate, rate)
        lttng_ust_field_integer(uint32_t, cwnd, cwnd)
        lttng_ust_field_integer(int, remote_port, remote_port)
        lttng_ust_field_integer(int, flow_id, flow_id)
        lttng_ust_field_integer(int, dp_id, dp_id)
        lttng_ust_field_integer(int, app_id, app_id)
    )
)

LTTNG_UST_TRACEPOINT_EVENT(
    LTTNG_UST_TRACEPOINT_PROVIDER,
    ack,
    LTTNG_UST_TP_ARGS(
        int, src_port,
        int, ack,
        int, tx_next_seq,
        int, tx_sent,
        int, tx_avail
    ),
    LTTNG_UST_TP_FIELDS(
        lttng_ust_field_integer(int, src_port, src_port)
        lttng_ust_field_integer(int, ack, ack)
        lttng_ust_field_integer(int, tx_next_seq, tx_next_seq)
        lttng_ust_field_integer(int, tx_sent, tx_sent)
        lttng_ust_field_integer(int, tx_avail, tx_avail)
    )
)

LTTNG_UST_TRACEPOINT_EVENT(
    LTTNG_UST_TRACEPOINT_PROVIDER,
    send,
    LTTNG_UST_TP_ARGS(
        int, dst_port,
        int, seq,
        int, payload_pos,
        int, tx_next_seq,
        int, tx_sent,
        int, tx_avail
    ),
    LTTNG_UST_TP_FIELDS(
        lttng_ust_field_integer(int, dst_port, dst_port)
        lttng_ust_field_integer(int, seq, seq)
        lttng_ust_field_integer(int, payload_pos, payload_pos)
        lttng_ust_field_integer(int, tx_next_seq, tx_next_seq)
        lttng_ust_field_integer(int, tx_sent, tx_sent)
        lttng_ust_field_integer(int, tx_avail, tx_avail)
    )
)

LTTNG_UST_TRACEPOINT_EVENT(
    LTTNG_UST_TRACEPOINT_PROVIDER,
    tcp_control,
    LTTNG_UST_TP_ARGS(
        uint16_t, target_port,
        uint32_t, seq,
        uint32_t, ack,
        uint32_t, wnd,
        uint32_t, tcplen,
        int, direction
    ),
    LTTNG_UST_TP_FIELDS(
        lttng_ust_field_integer(uint32_t, target_port, target_port)
        lttng_ust_field_integer(uint32_t, seq, seq)
        lttng_ust_field_integer(uint32_t, ack, ack)
        lttng_ust_field_integer(uint32_t, wnd, wnd)
        lttng_ust_field_integer(uint32_t, tcplen, tcplen)
        lttng_ust_field_integer(int, direction, direction)
    )
)

#endif /* _CC_TP_H */

#include <lttng/tracepoint-event.h>

#endif
