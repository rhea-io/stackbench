#ifndef TCP_OUT_H
#define TCP_OUT_H

#include "mtcp.h"
#include "tcp_stream.h"

enum ack_opt
{
	ACK_OPT_NOW,
	ACK_OPT_AGGREGATE,
	ACK_OPT_WACK
};

int
SendTCPPacketStandalone(struct mtcp_manager *mtcp,
		uint32_t saddr, uint16_t sport, uint32_t daddr, uint16_t dport,
		uint32_t seq, uint32_t ack_seq, uint16_t window, uint8_t flags,
		uint8_t *payload, uint16_t payloadlen,
		uint32_t cur_ts, uint32_t echo_ts);

int
SendTCPPacket(struct mtcp_manager *mtcp, tcp_stream *cur_stream,
		uint32_t cur_ts, uint8_t flags, uint8_t *payload, uint16_t payloadlen);

int
WriteTCPControlList(mtcp_manager_t mtcp,
		struct mtcp_sender *sender, uint32_t cur_ts, int thresh);

int
WriteTCPDataList(mtcp_manager_t mtcp,
		struct mtcp_sender *sender, uint32_t cur_ts, int thresh);

int
WriteTCPACKList(mtcp_manager_t mtcp,
		struct mtcp_sender *sender, uint32_t cur_ts, int thresh);

void
AddtoControlList(mtcp_manager_t mtcp, tcp_stream *cur_stream, uint32_t cur_ts);

void
AddtoSendList(mtcp_manager_t mtcp, tcp_stream *cur_stream);

void
RemoveFromControlList(mtcp_manager_t mtcp, tcp_stream *cur_stream);

void
RemoveFromSendList(mtcp_manager_t mtcp, tcp_stream *cur_stream);

void
RemoveFromACKList(mtcp_manager_t mtcp, tcp_stream *cur_stream);

void
EnqueueACK(mtcp_manager_t mtcp,
		tcp_stream *cur_stream, uint32_t cur_ts, uint8_t opt);

void
DumpControlList(mtcp_manager_t mtcp, struct mtcp_sender *sender);

#endif /* TCP_OUT_H */
