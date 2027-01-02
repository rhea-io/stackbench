/* Copyright (c) 2025-2026 Minhu Wang. SPDX-License-Identifier: MIT */
/*
 * What linux_record.bpf.c writes: stream F, arrivals of TCP data frames, in
 * 64-bit words, and stream T, who had the server's CPU, in 24-byte entries. The
 * long F's bits from 49 up and T's source are proposals: the format's owner
 * decides. T uses CLOCK_MONOTONIC in ns. F uses the card's clock in ns, or
 * CLOCK_MONOTONIC in ns with LR_FLAG_SOFTWARE_POLL.
 *
 * F, short, one word: bits 0-31 the low half of the stamp (skb_hwtstamps or
 * CLOCK_MONOTONIC, ns), 32-47 connection slot, 48-63 the low half of the TCP sequence number
 * after the last octet, as on the wire. It says the frame starts at the highest
 * number its connection's entries have reached.
 * F, long, three words, for every other frame: a gap in front, octets that came
 * before, the connection's first frame in the window or since its SYN, the first
 * after a lost entry, merged by GRO, and all from slot 65535.
 * Zero octets: slot assignment. Word 1 starts with both ports, word 2 holds both IPv4 addresses, in wire order.
 *   word 0: 0-31 the stamp, 32-47 LR_LONG, 48-63 octets
 *   word 1: 0-31 the first octet's number, 32-47 connection slot, 48 it starts
 *           at the highest number reached, 50 merged
 *   word 2: 0-31 the highest number reached with it; merged: 32-47 gso_size
 *           (the octets of each frame but the last), 48-63 gso_segs (frames)
 */
#ifndef LINUX_RECORD_H
#define LINUX_RECORD_H

#define LR_MAX_CPUS 256U
#define LR_MAX_SKBS 64U		/* of one list; more are counted in cut_lists */

#define LR_LAST 2	/* active until the next outermost IRQ, softirq or reschedule IPI begins */
#define LR_LONG 0xffffU
#define LR_IN_ORDER (1ULL << 48)
#define LR_MERGED (1ULL << 50)

struct lr_connection {
	unsigned long long addresses;
	unsigned int ports, syn, highest;
	unsigned char has_highest;	/* zero is a valid next sequence number */
} __attribute__((aligned(32)));

static inline int lr_in_order(const struct lr_connection *c, unsigned int seq)
{
	return c->has_highest && seq == c->highest;
}

static inline void lr_advance(struct lr_connection *c, unsigned int end)
{
	if (!c->has_highest || (int)(end - c->highest) > 0) {
		c->highest = end;
		c->has_highest = 1;
	}
}

/* After a lost frame the next entry must give the full sequence number. */
static inline int lr_frame_fits(struct lr_connection *c, unsigned long long words, unsigned int mask)
{
	if (words <= (unsigned long long)mask + 1)
		return 1;
	c->has_highest = 0;
	return 0;
}

/* One CPU's ring of F. head and tail count words and never wrap (64 bits). */
struct lr_ring {
	/* written by the program only */
	unsigned long long head;	/* words written */
	unsigned long long lost;	/* words not written, the ring was full */
	unsigned long long lists;	/* program runs with recording on */
	unsigned long long skbs;	/* seen in those lists */
	unsigned long long ipv4;	/* of them IPv4 */
	unsigned long long data_skbs;	/* of them TCP data to the port: one entry each */
	unsigned long long data_frames;	/* the same with merged frames counted singly */
	unsigned long long merged;	/* data_skbs of more than one frame */
	unsigned long long long_entries;	/* written + lost */
	unsigned long long unstamped;	/* data_skbs without the card's stamp */
	unsigned long long cut_lists;	/* longer than LR_MAX_SKBS */
	unsigned long long not_linear;	/* TCP/IP headers outside the skb's head */
	unsigned long long pad[4];
	/* written by the reader only */
	unsigned long long tail;	/* words read */
	unsigned long long pad2[15];
};

/* T: a piece of time in which the server's thread did not have its CPU. Pieces
 * lie inside each other: an interrupt in a softirq, both in another thread. */
struct lr_taken {
	unsigned long long begin, end;
	unsigned int source;	/* 0-7 LR_*, 8-17 softirqs present (8 + vector). Repeats beyond the first round:
				 * 18-24 TIMER + 10 * NET_RX (at most 9 each), 25-31 total across all vectors. */
	unsigned int last;	/* LR_IRQ, LR_SOFTIRQ: F's place (words, low 32 bits); LR_THREAD: its thread id */
};
#define LR_IRQ 1	/* interrupt with the softirqs that follow it */
#define LR_THREAD 2	/* another thread, ksoftirqd too */
#define LR_SOFTIRQ 3	/* softirqs outside an IRQ, including in ksoftirqd */
#define LR_RESCHED 4	/* x86 reschedule IPI, no softirq bits, last = 0 */
#define LR_IDLE 5

#define LR_SOFTIRQS 10

struct lr_piece {
	unsigned long long begin;
	unsigned int softirqs[LR_SOFTIRQS];	/* the CPU's counts at the begin */
};

/* The server's CPU. */
struct lr_cpu {
	unsigned long long head;	/* T entries written */
	unsigned long long lost;	/* T entries lost to a full ring or failed lookup */
	unsigned int depth;		/* interrupts under way, 0 to 2 */
	unsigned int in_softirq;
	struct lr_piece irq[2], softirq;
	/* What runs since when. The loader sets since to the window's start, and
	 * writes the last piece itself if running isn't the server at the end. */
	unsigned long long since;
	unsigned int running;
	unsigned int unmatched;		/* interrupts begun before the window: 0 or 1 */
	unsigned int too_deep;		/* begun inside two others, not recorded: must be 0 */
	unsigned int reschedule_traced;	/* 1: both reschedule probes attached */
	unsigned long long pad[7];
	unsigned long long tail;	/* written by the reader only: entries read */
	unsigned long long repeats[LR_SOFTIRQS], pad2[5];	/* repeats per vector for diagnostics */
};

/* File: each lr_block is followed by bytes of payload, all little-endian.
 * 'T' lr_taken entries, 'F' frame words, 'K' one lr_clock (CLOCK_MONOTONIC in ns on the reader CPU).
 * The first and last K bracket recording. Only a complete file ends with
 * 'C', one lr_counters. cpu.head excludes the loader's final T piece.
 * With SB_CARD (without MARKS_FD): 'N' one lr_clock with the card's raw clock in ns (first and last
 * bracket recording), and 'W' two u64 TSC values for each gap of at least 100 us across the reader loop. */
struct lr_block {
	unsigned int tag, bytes;
};

struct lr_clock {
	unsigned long long tsc_before, ns, tsc_after;
};

/* MARKS_FD only. Words are u64. Concatenate each of S, R, X in file order, no padding.
 * S (one word): 0-31 start TSC, 32-45 fd, 46 kept, 47 flushed (0), 48-63 request end in octets.
 * R (one word): 0-31 TSC at epoll_wait start (48-61 events returned, rest zero) or positive mux_send return
 * (62 SEND, 63 ADMISSION, SBL_R_* in latency_record.h).
 * X (eight words): kind | arg << 32, full TSC, place (0), preceding S count, preceding R count, a, b, c.
 * Kinds as in deps/latency-record/latency_record.rs: 1 time for next S or R, 3 freeing (a=end TSC),
 * 4 turn (fd|wrote_kept<<16), 5 open (fd|peer_port<<16, a=IPv4 pair, b=local port, wire order, c=7), 6 close (fd, c=served).
 * P (one lr_clock): the card's clock in ns between two TSC reads; omitted with LR_FLAG_SOFTWARE_POLL.
 * W (two words per block): begin TSC, end TSC of a gap of at least 100 us in the reader spin (also with SB_CARD).
 * A before ready, B after end: one block per file, absolute path, NUL, then raw text to the block end.
 * M (one lr_marks before C, with an optional 18th u64 flags word): begin, end (CLOCK_MONOTONIC ns, score from
 * begin + 1 s), requests since startup excluding handshakes, made S/R/X, emptied S/R/X, K count, P count, total
 * recursion misses, W count, W threshold in TSC cycles, then begin, begin + 1 s and end in Unix ns. */
#define LR_FLAG_SOFTWARE_POLL 8ULL

struct lr_marks {
	unsigned long long begin, end, requests, made[3], emptied[3];
	unsigned long long clocks, pairs, recursion_misses, stops, stop_threshold;
	unsigned long long active_start_unix_ns, counted_start_unix_ns, counted_end_unix_ns;
};

struct lr_counters {
	unsigned int tid, server_cpu, port, cpus;
	unsigned long long begin, end;	/* CLOCK_MONOTONIC, ns */
	struct lr_cpu cpu;
	struct lr_ring rings[LR_MAX_CPUS];
};

#endif
