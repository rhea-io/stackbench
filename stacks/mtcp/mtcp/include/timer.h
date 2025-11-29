#ifndef TIMER_H
#define TIMER_H

#include "mtcp.h"
#include "tcp_stream.h"

#define RTO_HASH 3000

struct rto_hashstore
{
	uint32_t rto_now_idx; // pointing the hs_table_s index
	uint32_t rto_now_ts; //

	TAILQ_HEAD(rto_head , tcp_stream) rto_list[RTO_HASH+1];
};

struct rto_hashstore*
InitRTOHashstore();

void
AddtoRTOList(mtcp_manager_t mtcp, tcp_stream *cur_stream);

void
RemoveFromRTOList(mtcp_manager_t mtcp, tcp_stream *cur_stream);

void
AddtoTimewaitList(mtcp_manager_t mtcp, tcp_stream *cur_stream, uint32_t cur_ts);

void
RemoveFromTimewaitList(mtcp_manager_t mtcp, tcp_stream *cur_stream);

void
AddtoTimeoutList(mtcp_manager_t mtcp, tcp_stream *cur_stream);

void
RemoveFromTimeoutList(mtcp_manager_t mtcp, tcp_stream *cur_stream);

void
UpdateTimeoutList(mtcp_manager_t mtcp, tcp_stream *cur_stream);

void
UpdateRetransmissionTimer(mtcp_manager_t mtcp,
		tcp_stream *cur_stream, uint32_t cur_ts);

void
CheckRtmTimeout(mtcp_manager_t mtcp, uint32_t cur_ts, int thresh);

void
CheckTimewaitExpire(mtcp_manager_t mtcp, uint32_t cur_ts, int thresh);

void
CheckConnectionTimeout(mtcp_manager_t mtcp, uint32_t cur_ts, int thresh);

#endif /* TIMER_H */
