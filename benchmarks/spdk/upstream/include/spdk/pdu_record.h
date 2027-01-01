/* Copyright (c) 2025-2026 Minhu Wang. SPDX-License-Identifier: MIT */
#ifndef SPDK_PDU_RECORD_H
#define SPDK_PDU_RECORD_H

#include "spdk/stdinc.h"
#include "spdk/config.h"

/* One record per NVMe/TCP PDU of the target, once all its bytes are read from the socket or taken by it. So the records
 * of a connection are in the order of its bytes in each direction, and the lengths before one add up to its offset.
 * A record of its own precedes them: type SPDK_PDU_RECORD_CONNECTION, with the client's IPv4 address in network order
 * in bytes and its port in cid. Only for a target with one reactor. launch/sniffer/spdk.hh reads them. */
struct spdk_pdu_record {
	uint64_t tsc;		/* received: after its last byte is read. Sent: before the write that took its last byte */
	uint32_t bytes;		/* the whole PDU */
	uint16_t cid;		/* of its command, 0 if it has none */
	uint16_t connection;	/* by accept order, from 0 */
	uint8_t type;		/* enum spdk_nvme_tcp_pdu_type */
	uint8_t io;		/* on an I/O queue */
	uint8_t detail;		/* command: opcode. H2CData: 1 if it ends the command's data. C2HData: 1 if it stands for
				 * the response too. Response: 1 if it is an error */
	uint8_t unused[5];
};

#define SPDK_PDU_RECORD_CONNECTION 0xff

#ifdef SPDK_CONFIG_PDU_RECORD
/* Where the next record goes, NULL while recording is off. The application sets it. */
extern struct spdk_pdu_record *g_spdk_pdu_record;
/* The sock module sets it before each write to a socket, before it completes the requests the write took. */
extern uint64_t g_spdk_pdu_write_tsc;
#endif

#endif
