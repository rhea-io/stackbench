/* SPDX-License-Identifier: MIT */
/*
 * window_edge.h - checks the receive window a TCP stack offers
 *
 * Call window_edge_sent() for every segment with an ACK that the stack sends
 * on a connection, in the order sent (no RST). It fails when the right edge
 * offered, ack + (window << shift), moves back by more than w->slack bytes.
 * Start each connection with a zeroed struct window_edge. slack 0: the edge
 * never moves back; (1 << shift) - 1: a stack that rounds the window down.
 * Every byte before w->edge must be accepted (RFC 7323, section 2.4).
 */
#pragma once

#include <stdint.h>
#include <stdio.h>

struct window_edge {
	uint32_t	slack;	/* bytes the edge may move back */
	uint32_t	edge;	/* highest right edge offered so far */
	int		valid;	/* a segment has been seen */
	unsigned long	back;	/* times the edge moved back too far */
};

/* returns 0, or -1 (the first time with a message) if the edge moved back */
static inline int window_edge_sent(struct window_edge *w, uint32_t ack,
				   uint16_t window, unsigned int shift, int syn)
{
	/* the window of a SYN is never scaled (RFC 7323, section 2.2) */
	uint32_t edge = ack + ((uint32_t)window << (syn ? 0 : shift));
	int32_t moved = w->valid ? (int32_t)(edge - w->edge) : 0;

	if (!w->valid || moved > 0)
		w->edge = edge;
	w->valid = 1;
	if (moved >= 0 || 0u - (uint32_t)moved <= w->slack)
		return 0;
	if (!w->back++)
		fprintf(stderr, "window edge moved back by %u bytes: ack %u window %u shift %u ends at %u, offered before: %u\n",
			0u - (uint32_t)moved, ack, window, shift, edge, w->edge);
	return -1;
}
