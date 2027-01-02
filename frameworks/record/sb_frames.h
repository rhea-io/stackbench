/* Copyright (c) 2025-2026 Minhu Wang. SPDX-License-Identifier: MIT */
#ifndef SB_FRAMES_H
#define SB_FRAMES_H

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>
#include <rte_byteorder.h>
#include <rte_cycles.h>
#include <rte_ethdev.h>
#include <rte_mbuf.h>
#include <rte_mbuf_dyn.h>

#ifndef SB_FRAMES_ENTRIES
#define SB_FRAMES_ENTRIES (1ULL << 27)
#endif
#define SB_MAX_Q 128

struct sb_stream { void *queue; uint64_t *entries; uint64_t used; } __attribute__((aligned(64)));
static FILE *sb_out;
static int sb_ts_off, sb_port = -1;
static uint16_t sb_nq[2];
static eth_rx_burst_t sb_orig_rx;
static eth_tx_burst_t sb_orig_tx;
static struct sb_stream sb_s[2][SB_MAX_Q];

static _Noreturn void sb_die(const char *msg, int err)
{
	fprintf(stderr, "sb_frames: %s%s%s\n", msg, err ? ": " : "", err ? strerror(err) : "");
	_exit(1);
}

static void sb_frames_dump(void)
{
	struct { char m[8]; uint32_t v, s; } fh = { "SBFRAME", 1, (uint32_t)sb_nq[0] + sb_nq[1] };
	static struct sb_shdr { uint16_t s, q; uint32_t z; uint64_t n; } sh[2 * SB_MAX_Q];
	uint32_t k = 0;
	for (int d = 0; d < 2; d++)
		for (uint16_t i = 0; i < sb_nq[d]; i++)
			sh[k++] = (struct sb_shdr){ (uint16_t)d, i, 0,
				__atomic_load_n(&sb_s[d][i].used, __ATOMIC_ACQUIRE) };
	int err = fwrite(&fh, 16, 1, sb_out) != 1 || fwrite(sh, 16, k, sb_out) != k;
	for (uint32_t i = 0; i < k && !err; i++)
		err = fwrite(sb_s[sh[i].s][sh[i].q].entries, 16, sh[i].n, sb_out) != sh[i].n;
	if (err || fclose(sb_out) != 0) sb_die("write", errno);
}

static __attribute__((always_inline)) inline void sb_entry(uint64_t *dst, struct rte_mbuf *m, uint64_t hi, int tx)
{
	const uint8_t *p = (const uint8_t *)m->buf_addr + m->data_off;
	uint16_t len, port;
	uint32_t seq;
	memcpy(&len, p + 16, 2);
	if (tx && __builtin_expect((m->ol_flags & RTE_MBUF_F_TX_TCP_SEG) != 0, 0))
		len = rte_cpu_to_be_16((uint16_t)(m->pkt_len - 14));
	memcpy(&port, p + (tx ? 36 : 34), 2);
	memcpy(&seq, p + 38, 4);
	if (!tx) hi = *RTE_MBUF_DYNFIELD(m, sb_ts_off, rte_mbuf_timestamp_t *) << 16;
	dst[0] = (uint64_t)len | hi;
	dst[1] = (uint64_t)port | ((uint64_t)p[tx ? 33 : 29] << 16) |
		((uint64_t)((p[46] & 0xf0) | (p[47] & 7)) << 24) | ((uint64_t)seq << 32);
}

static uint16_t sb_frames_rx(void *rxq, struct rte_mbuf **pkts, uint16_t nb)
{
	uint16_t n = sb_orig_rx(rxq, pkts, nb);
	if (!n) return 0;
	for (uint16_t i = 0; i < n; i++)
		__builtin_prefetch((const uint8_t *)pkts[i]->buf_addr + pkts[i]->data_off);
	struct sb_stream *s = sb_s[0];
	while (s->queue != rxq) s++;
	uint64_t used = s->used, *out = s->entries + used * 2;
	__builtin_prefetch(out + n * 2 + 16, 1);
	for (uint16_t i = 0; i < n; i++)
		sb_entry(out + i * 2, pkts[i], 0, 0);
	out[1] |= UINT64_C(1) << 27;
	__atomic_store_n(&s->used, used + n, __ATOMIC_RELEASE);
	return n;
}

static uint16_t sb_frames_tx(void *txq, struct rte_mbuf **pkts, uint16_t nb)
{
	if (!nb) return sb_orig_tx(txq, pkts, 0);
	struct sb_stream *s = sb_s[1];
	while (s->queue != txq) s++;
	uint64_t used = s->used, *out = s->entries + used * 2, tsc = rte_rdtsc() << 16;
	for (uint16_t i = 0; i < nb; i++)
		sb_entry(out + i * 2, pkts[i], tsc, 1);
	out[1] |= UINT64_C(1) << 27;
	__builtin_prefetch(out + nb * 2 + 16, 1);
	uint16_t sent = sb_orig_tx(txq, pkts, nb);
	__atomic_store_n(&s->used, used + sent, __ATOMIC_RELEASE);
	return sent;
}

static inline const struct rte_eth_conf *sb_frames_configure(const struct rte_eth_conf *c, struct rte_eth_conf *copy)
{
	const char *p = getenv("SB_FRAMES");
	if (!p || !*p) return c;
	*copy = *c;
	copy->rxmode.offloads |= RTE_ETH_RX_OFFLOAD_TIMESTAMP;
	return copy;
}

static void sb_frames_start(struct rte_eth_fp_ops *ops, uint16_t port,
	void **rx_queues, uint16_t rx_count, void **tx_queues, uint16_t tx_count)
{
	const char *path = getenv("SB_FRAMES");
	if (!path || !*path) return;
	if (sb_port < 0) {
		int off, fd = open(path, O_CREAT | O_TRUNC | O_WRONLY, 0666);
		if (fd < 0 || (sb_out = fdopen(fd, "wb")) == NULL) sb_die(path, errno);
		if (rte_mbuf_dyn_rx_timestamp_register(&off, NULL) < 0 || atexit(sb_frames_dump) != 0)
			sb_die("init", 0);
		sb_ts_off = off;
		sb_port = port;
	} else if (sb_port != port)
		sb_die("second port", 0);
	size_t data = ((size_t)SB_FRAMES_ENTRIES * 16 + 4095) & ~(size_t)4095;
	void **in[2] = { rx_queues, tx_queues };
	uint16_t qn[2] = { rx_count, tx_count };
	for (int d = 0; d < 2; d++) {
		if (qn[d] > SB_MAX_Q) sb_die("too many queues", 0);
		for (uint16_t i = 0; i < qn[d]; i++) {
			struct sb_stream *s = &sb_s[d][i];
			if (!s->entries) {
				void *p = mmap(NULL, data + 4096, PROT_READ | PROT_WRITE,
					MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
				if (p == MAP_FAILED || mprotect((char *)p + data, 4096, PROT_NONE) != 0)
					sb_die("mmap", errno);
				(void)madvise(p, data, MADV_HUGEPAGE);
				memset(p, 0, data);
				s->entries = p;
			}
			s->queue = in[d][i];
		}
		if (qn[d] > sb_nq[d]) sb_nq[d] = qn[d];
	}
	sb_orig_rx = ops->rx_pkt_burst;
	sb_orig_tx = ops->tx_pkt_burst;
	ops->rx_pkt_burst = sb_frames_rx;
	ops->tx_pkt_burst = sb_frames_tx;
}
#endif
