/* Copyright (c) 2025-2026 Minhu Wang. SPDX-License-Identifier: MIT */
/*
 * What linux_record.bpf.c writes: stream F, arrivals of TCP data frames, in
 * 64-bit words, and stream T, who had the server's CPU, in 24-byte entries. The
 * long F's bits from 49 up and T's source are proposals: the format's owner
 * decides. T uses CLOCK_MONOTONIC in ns. F uses the card's clock in ns.
 *
 * F, short, one word: bits 0-31 the low half of the card's stamp (skb_hwtstamps,
 * ns), 32-47 the client's port, 48-63 the low half of the TCP sequence number
 * after the last octet, as on the wire. It says the frame starts at the highest
 * number its connection's entries have reached.
 * F, long, three words, for every other frame: a gap in front, octets that came
 * before, the connection's first frame in the window or since its SYN, the first
 * after a lost entry, merged by GRO, and all from port 65535.
 *   word 0: 0-31 the stamp, 32-47 LR_LONG, 48-63 octets
 *   word 1: 0-31 the first octet's number, 32-47 the client's port, 48 it starts
 *           at the highest number reached, 50 merged
 *   word 2: 0-31 the highest number reached with it; merged: 0-15 gso_size (the
 *           octets of each frame but the last), 16-31 gso_segs (frames)
 */
#ifndef LINUX_RECORD_H
#define LINUX_RECORD_H

#define LR_MAX_CPUS 256U
#define LR_MAX_SKBS 64U		/* of one list; more are counted in cut_lists */

#define LR_LONG 0xffffU
#define LR_IN_ORDER (1ULL << 48)
#define LR_MERGED (1ULL << 50)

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
	unsigned int source;	/* bits 0-7 LR_*, 8-17 softirqs that ran in it (8 + vector) */
	unsigned int last;	/* LR_IRQ, LR_SOFTIRQ: F's place (words, low 32 bits); LR_THREAD: its thread id */
};
#define LR_IRQ 1	/* interrupt with the softirqs that follow it */
#define LR_THREAD 2	/* another thread, ksoftirqd too */
#define LR_SOFTIRQ 3	/* softirqs as bottom halves were switched on again */
#define LR_IDLE 5

#define LR_SOFTIRQS 10

struct lr_piece {
	unsigned long long begin;
	unsigned int softirqs[LR_SOFTIRQS];	/* the CPU's counts at the begin */
};

/* The server's CPU. */
struct lr_cpu {
	unsigned long long head;	/* T entries written */
	unsigned long long lost;	/* not written, the ring was full */
	unsigned int depth;		/* interrupts under way, 0 to 2 */
	unsigned int in_softirq;
	struct lr_piece irq[2], softirq;
	/* What runs since when. The loader sets since to the window's start, and
	 * writes the last piece itself if running isn't the server at the end. */
	unsigned long long since;
	unsigned int running;
	unsigned int unmatched;		/* interrupts begun before the window: 0 or 1 */
	unsigned int too_deep;		/* begun inside two others, not recorded: must be 0 */
	unsigned int zero;
	unsigned long long pad[7];
	unsigned long long tail;	/* written by the reader only: entries read */
	unsigned long long pad2[15];
};

/* File: each lr_block is followed by bytes of payload, all little-endian.
 * 'T' lr_taken entries, 'F' frame words, 'K' one lr_clock (reader CPU).
 * The first and last K bracket recording. Only a complete file ends with
 * 'C', one lr_counters. cpu.head excludes the loader's final T piece. */
struct lr_block {
	unsigned int tag, bytes;
};

struct lr_clock {
	unsigned long long tsc_before, monotonic_ns, tsc_after;
};

struct lr_counters {
	unsigned int tid, server_cpu, port, cpus;
	unsigned long long begin, end;	/* CLOCK_MONOTONIC, ns */
	struct lr_cpu cpu;
	struct lr_ring rings[LR_MAX_CPUS];
};

#endif
