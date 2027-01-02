/* Copyright (c) 2025-2026 Minhu Wang. SPDX-License-Identifier: MIT */
#define _GNU_SOURCE
#define SB_FRAMES_ENTRIES 1024

#include <stddef.h>
#include <sys/wait.h>
#include "sb_frames.h"

#define CHECK(c) do { \
	if (!(c)) { \
		fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #c); \
		_exit(1); \
	} \
} while (0)
#define FAKE_TS_OFF ((int)((offsetof(struct rte_mbuf, dynfield1) + 7) & ~(size_t)7))
_Static_assert(FAKE_TS_OFF + sizeof(rte_mbuf_timestamp_t) <= sizeof(struct rte_mbuf), "dynfield1");

int rte_mbuf_dyn_rx_timestamp_register(int *off, uint64_t *flag)
{
	if (off) *off = FAKE_TS_OFF;
	if (flag) *flag = UINT64_C(1) << 20;
	return 0;
}

struct test_pkt { struct rte_mbuf m; uint8_t buf[512]; };
static void *exp_rxq, *exp_txq;
static struct rte_mbuf **rx_src;
static uint16_t rx_n, tx_take;
static uint64_t orig_tsc;
static int rx1_c, rx2_c, tx1_c, tx2_c;

static void put_be(uint8_t *p, uint64_t v, int n)
{
	for (int i = 0; i < n; i++) p[i] = (uint8_t)(v >> (8 * (n - 1 - i)));
}

static void put_le(uint8_t *p, uint64_t v, int n)
{
	for (int i = 0; i < n; i++) p[i] = (uint8_t)(v >> (8 * i));
}

static uint64_t get_le64(const uint8_t *p)
{
	uint64_t v = 0;
	for (int i = 0; i < 8; i++) v |= (uint64_t)p[i] << (8 * i);
	return v;
}

static void build_tcp(struct test_pkt *tp, uint8_t sip, uint8_t dip, uint16_t sp, uint16_t dp,
	uint32_t seq, uint8_t thl, uint8_t fl, uint32_t pay, int tot_ovr, uint16_t dlen_ovr, uint64_t ts)
{
	memset(tp, 0, sizeof(*tp));
	uint8_t *p = tp->buf + 64;
	uint32_t frame = 34U + thl + pay;
	put_be(p + 12, 0x0800, 2);
	p[14] = 0x45;
	put_be(p + 16, tot_ovr >= 0 ? (uint32_t)tot_ovr : 20U + thl + pay, 2);
	p[23] = 6;
	put_be(p + 26, 0x0a000000U | sip, 4);
	put_be(p + 30, 0x0a000000U | dip, 4);
	put_be(p + 34, sp, 2);
	put_be(p + 36, dp, 2);
	put_be(p + 38, seq, 4);
	p[46] = (uint8_t)((thl / 4) << 4);
	p[47] = fl;
	tp->m.buf_addr = tp->buf;
	tp->m.data_off = 64;
	tp->m.pkt_len = frame;
	tp->m.data_len = dlen_ovr ? dlen_ovr : (uint16_t)frame;
	*RTE_MBUF_DYNFIELD(&tp->m, FAKE_TS_OFF, rte_mbuf_timestamp_t *) = ts;
}

static uint16_t fake_rx(void *q, struct rte_mbuf **pkts, uint16_t nb, int *cnt)
{
	(*cnt)++;
	CHECK(q == exp_rxq);
	uint16_t n = rx_n < nb ? rx_n : nb;
	for (uint16_t i = 0; i < n; i++) pkts[i] = rx_src[i];
	rx_n = 0;
	return n;
}

static uint16_t fake_rx1(void *q, struct rte_mbuf **p, uint16_t n) { return fake_rx(q, p, n, &rx1_c); }
static uint16_t fake_rx2(void *q, struct rte_mbuf **p, uint16_t n) { return fake_rx(q, p, n, &rx2_c); }

static uint16_t fake_tx(void *q, struct rte_mbuf **pkts, uint16_t nb, int *cnt)
{
	(*cnt)++;
	CHECK(q == exp_txq);
	orig_tsc = rte_rdtsc();
	uint16_t sent = tx_take < nb ? tx_take : nb;
	for (uint16_t i = 0; i < sent; i++)
		memset((uint8_t *)pkts[i]->buf_addr + pkts[i]->data_off, 0xaa, pkts[i]->data_len);
	return sent;
}

static uint16_t fake_tx1(void *q, struct rte_mbuf **p, uint16_t n) { return fake_tx(q, p, n, &tx1_c); }
static uint16_t fake_tx2(void *q, struct rte_mbuf **p, uint16_t n) { return fake_tx(q, p, n, &tx2_c); }

static uint16_t do_rx(struct rte_eth_fp_ops *ops, void *q, struct rte_mbuf **src, uint16_t n)
{
	struct rte_mbuf *out[16];
	exp_rxq = q;
	rx_src = src;
	rx_n = n;
	uint16_t got = ops->rx_pkt_burst(q, out, 16);
	for (uint16_t i = 0; i < got; i++) CHECK(out[i] == src[i]);
	return got;
}

static uint16_t do_tx(struct rte_eth_fp_ops *ops, void *q, struct rte_mbuf **pkts,
	uint16_t nb, uint16_t take, uint64_t *tb, uint64_t *ti)
{
	exp_txq = q;
	tx_take = take;
	if (tb) *tb = rte_rdtsc();
	uint16_t got = ops->tx_pkt_burst(q, pkts, nb);
	if (ti) *ti = orig_tsc;
	for (uint16_t i = 0; i < nb; i++)
		CHECK(((uint8_t *)pkts[i]->buf_addr)[pkts[i]->data_off + 12] == (i < got ? 0xaa : 0x08));
	return got;
}

static void exp_entry(uint8_t **w, uint16_t ip_tot, uint64_t stamp48,
	uint16_t cport, uint8_t client, uint8_t flags, uint32_t seq)
{
	put_be(*w + 0, ip_tot, 2);
	put_le(*w + 2, stamp48, 6);
	put_be(*w + 8, cport, 2);
	(*w)[10] = client;
	(*w)[11] = flags;
	put_be(*w + 12, seq, 4);
	*w += 16;
}

static void expect_die_start(struct rte_eth_fp_ops *ops, uint16_t port,
	void **rxq, uint16_t rxn, void **txq, uint16_t txn)
{
	int pfd[2], st = 0;
	CHECK(pipe(pfd) == 0);
	fflush(NULL);
	pid_t pid = fork();
	CHECK(pid >= 0);
	if (pid == 0) {
		close(pfd[0]);
		CHECK(dup2(pfd[1], STDERR_FILENO) >= 0);
		close(pfd[1]);
		sb_frames_start(ops, port, rxq, rxn, txq, txn);
		_exit(0);
	}
	close(pfd[1]);
	char msg[256];
	ssize_t r = read(pfd[0], msg, sizeof(msg));
	close(pfd[0]);
	CHECK(waitpid(pid, &st, 0) == pid && WIFEXITED(st) && WEXITSTATUS(st) != 0 && r > 0);
}

int main(void)
{
	int qid[8], st = 0;
	void *rxq_a[2] = { &qid[0], &qid[1] }, *txq_a[2] = { &qid[2], &qid[3] };
	void *rxq_b[2] = { &qid[4], &qid[5] }, *txq_b[2] = { &qid[6], &qid[7] };
	struct rte_eth_fp_ops ops = { .rx_pkt_burst = fake_rx1, .tx_pkt_burst = fake_tx1 };
	struct rte_eth_fp_ops ops2 = { .rx_pkt_burst = fake_rx2, .tx_pkt_burst = fake_tx2 };

	/* Off mode, /dev/null mode, and bad output path */
	unsetenv("SB_FRAMES");
	struct rte_eth_conf cfg, copy;
	memset(&cfg, 0, sizeof(cfg));
	cfg.rxmode.offloads = RTE_ETH_RX_OFFLOAD_IPV4_CKSUM;
	CHECK(sb_frames_configure(&cfg, &copy) == &cfg);
	sb_frames_start(&ops, 0, rxq_a, 2, txq_a, 2);
	CHECK(ops.rx_pkt_burst == fake_rx1 && ops.tx_pkt_burst == fake_tx1);

	fflush(NULL);
	pid_t pid = fork();
	CHECK(pid >= 0);
	if (pid == 0) {
		CHECK(setenv("SB_FRAMES", "/dev/null", 1) == 0);
		sb_frames_start(&ops, 0, rxq_a, 1, txq_a, 1);
		exit(0);
	}
	CHECK(waitpid(pid, &st, 0) == pid && WIFEXITED(st) && WEXITSTATUS(st) == 0);

	CHECK(setenv("SB_FRAMES", "/nonexistent_sb_frames_dir/out", 1) == 0);
	expect_die_start(&ops, 0, rxq_a, 1, txq_a, 1);

	/* Start recording on port 0 with 2 queues per direction; check second port and too many queues */
	char tmp_path[] = "/tmp/sb_frames_test_XXXXXX";
	int tfd = mkstemp(tmp_path);
	CHECK(tfd >= 0);
	close(tfd);
	CHECK(setenv("SB_FRAMES", tmp_path, 1) == 0);
	CHECK(sb_frames_configure(&cfg, &copy) == &copy);
	CHECK(copy.rxmode.offloads == (RTE_ETH_RX_OFFLOAD_IPV4_CKSUM | RTE_ETH_RX_OFFLOAD_TIMESTAMP));
	CHECK(cfg.rxmode.offloads == RTE_ETH_RX_OFFLOAD_IPV4_CKSUM);
	sb_frames_start(&ops, 0, rxq_a, 2, txq_a, 2);
	CHECK(ops.rx_pkt_burst == sb_frames_rx && ops.tx_pkt_burst == sb_frames_tx);
	expect_die_start(&ops2, 1, rxq_b, 1, txq_b, 1);
	expect_die_start(&ops2, 0, rxq_a, SB_MAX_Q + 1, txq_a, 1);

	/* Build all RX (7) and TX (9 + 2nd segment) packets */
	struct test_pkt rxp[7], txp[9], seg2;
	struct rte_mbuf *rp[7], *tp[9];
	for (int i = 0; i < 7; i++) rp[i] = &rxp[i].m;
	for (int i = 0; i < 9; i++) tp[i] = &txp[i].m;
	build_tcp(&rxp[0], 42, 1, 50001, 8080, 0x11223344U, 32, 0x18, 120, -1, 0, 0xabcd123456789abcULL);
	build_tcp(&rxp[1], 43, 1, 50002, 8080, 0x55667788U, 20, 0x10, 0, 40, 60, 0xffff000000000111ULL);
	build_tcp(&rxp[2], 44, 1, 50003, 8080, 0x99aabbccU, 20, 0x02, 0, -1, 0, 0x222ULL);
	memset(&rxp[3], 0, sizeof(rxp[3]));
	uint8_t *ap = rxp[3].buf + 64;
	put_be(ap + 12, 0x0806, 2);
	put_be(ap + 16, 0x0800, 2);
	ap[29] = 0x77;
	put_be(ap + 34, 0xaabb, 2);
	put_be(ap + 38, 0x0a000001U, 4);
	ap[46] = 0x62;
	ap[47] = 0x15;
	rxp[3].m.buf_addr = rxp[3].buf;
	rxp[3].m.data_off = 64;
	rxp[3].m.data_len = 60;
	rxp[3].m.pkt_len = 60;
	*RTE_MBUF_DYNFIELD(&rxp[3].m, FAKE_TS_OFF, rte_mbuf_timestamp_t *) = 0xbeef000000000333ULL;
	build_tcp(&rxp[4], 51, 1, 51000, 8080, 0x10203040U, 20, 0x14, 0, -1, 0, 0x444ULL);
	build_tcp(&rxp[5], 99, 1, 55555, 8080, 777, 20, 0x11, 12, -1, 0, 0x555ULL);
	build_tcp(&rxp[6], 52, 1, 51001, 8080, 0x20304050U, 20, 0x18, 64, -1, 0, 0x666ULL);

	build_tcp(&txp[0], 1, 71, 8080, 60001, 1000, 20, 0x18, 200, -1, 0, 0);
	build_tcp(&txp[1], 1, 72, 8080, 60002, 2000, 20, 0x12, 0, -1, 0, 0);
	build_tcp(&txp[2], 1, 73, 8080, 60003, 3000, 20, 0x11, 50, -1, 0, 0);
	build_tcp(&txp[3], 1, 74, 8080, 60004, 4000, 20, 0x18, 3000, 0, 54, 0);
	txp[3].m.ol_flags = RTE_MBUF_F_TX_TCP_SEG;
	build_tcp(&txp[4], 1, 75, 8080, 60005, 5000, 20, 0x18, 500, -1, 54, 0);
	memset(&seg2, 0, sizeof(seg2));
	seg2.m.buf_addr = seg2.buf;
	seg2.m.data_len = 500;
	txp[4].m.nb_segs = 2;
	txp[4].m.next = &seg2.m;
	build_tcp(&txp[5], 1, 76, 8080, 60006, 6000, 20, 0x18, 40, -1, 0, 0);
	build_tcp(&txp[6], 1, 81, 8080, 61000, 7000, 20, 0x04, 0, -1, 0, 0);
	build_tcp(&txp[7], 1, 99, 8080, 55555, 888, 20, 0x10, 24, -1, 0, 0);
	build_tcp(&txp[8], 1, 82, 8080, 61001, 7001, 32, 0x18, 100, -1, 0, 0);

	/* Record RX and TX bursts across 2 queues, then restart with new queue pointers */
	uint64_t tb[5], ti[5];
	CHECK(do_rx(&ops, rxq_a[0], NULL, 0) == 0 && do_rx(&ops, rxq_a[1], NULL, 0) == 0);
	CHECK(do_rx(&ops, rxq_a[0], rp, 3) == 3 && do_rx(&ops, rxq_a[0], NULL, 0) == 0);
	CHECK(do_rx(&ops, rxq_a[0], rp + 3, 1) == 1 && do_rx(&ops, rxq_a[1], rp + 4, 1) == 1);
	CHECK(do_tx(&ops, txq_a[0], tp, 4, 2, &tb[0], &ti[0]) == 2);
	CHECK(do_tx(&ops, txq_a[0], tp + 2, 3, 3, &tb[1], &ti[1]) == 3);
	CHECK(do_tx(&ops, txq_a[0], tp + 5, 1, 0, NULL, NULL) == 0);
	CHECK(do_tx(&ops, txq_a[0], NULL, 0, 0, NULL, NULL) == 0);
	CHECK(do_tx(&ops, txq_a[1], tp + 6, 1, 1, &tb[2], &ti[2]) == 1);

	ops.rx_pkt_burst = fake_rx2;
	ops.tx_pkt_burst = fake_tx2;
	sb_frames_start(&ops, 0, rxq_b, 2, txq_b, 2);
	CHECK(do_rx(&ops, rxq_b[0], rp + 5, 1) == 1 && do_rx(&ops, rxq_b[1], rp + 6, 1) == 1);
	CHECK(do_tx(&ops, txq_b[0], tp + 7, 1, 1, &tb[3], &ti[3]) == 1);
	CHECK(do_tx(&ops, txq_b[1], tp + 8, 1, 1, &tb[4], &ti[4]) == 1);
	CHECK(rx1_c == 6 && rx2_c == 2 && tx1_c == 5 && tx2_c == 2);

	/* Flush via atexit in child, read back, verify TSCs and every byte */
	fflush(NULL);
	pid = fork();
	CHECK(pid >= 0);
	if (pid == 0) exit(0);
	CHECK(waitpid(pid, &st, 0) == pid && WIFEXITED(st) && WEXITSTATUS(st) == 0);

	FILE *f = fopen(tmp_path, "rb");
	CHECK(f != NULL);
	uint8_t actual[512], expected[320], *w = expected;
	size_t got = fread(actual, 1, sizeof(actual), f);
	CHECK(feof(f) && !ferror(f) && got == sizeof(expected));
	fclose(f);
	unlink(tmp_path);

	const size_t tx_off[5] = { 192, 224, 288, 272, 304 };
	const uint64_t mask48 = (UINT64_C(1) << 48) - 1;
	uint64_t tsc[5];
	for (int k = 0; k < 5; k++) {
		tsc[k] = get_le64(actual + tx_off[k]) >> 16;
		CHECK(((tsc[k] - tb[k]) & mask48) <= ((ti[k] - tb[k]) & mask48));
	}

	memcpy(w, "SBFRAME", 8);
	put_le(w + 8, 1, 4);
	put_le(w + 12, 4, 4);
	w += 16;
	const uint16_t sh_meta[4][3] = { { 0, 0, 5 }, { 0, 1, 2 }, { 1, 0, 6 }, { 1, 1, 2 } };
	for (int i = 0; i < 4; i++, w += 16) {
		put_le(w + 0, sh_meta[i][0], 2);
		put_le(w + 2, sh_meta[i][1], 2);
		put_le(w + 4, 0, 4);
		put_le(w + 8, sh_meta[i][2], 8);
	}
	exp_entry(&w, 172, 0x123456789abcULL, 50001, 42, 0x88, 0x11223344U);
	exp_entry(&w, 40, 0x111ULL, 50002, 43, 0x50, 0x55667788U);
	exp_entry(&w, 40, 0x222ULL, 50003, 44, 0x52, 0x99aabbccU);
	exp_entry(&w, 0x0800, 0x333ULL, 0xaabb, 0x77, 0x6d, 0x0a000001U);
	exp_entry(&w, 52, 0x555ULL, 55555, 99, 0x59, 777);
	exp_entry(&w, 40, 0x444ULL, 51000, 51, 0x5c, 0x10203040U);
	exp_entry(&w, 104, 0x666ULL, 51001, 52, 0x58, 0x20304050U);
	exp_entry(&w, 240, tsc[0], 60001, 71, 0x58, 1000);
	exp_entry(&w, 40, tsc[0], 60002, 72, 0x52, 2000);
	exp_entry(&w, 90, tsc[1], 60003, 73, 0x59, 3000);
	exp_entry(&w, 3040, tsc[1], 60004, 74, 0x50, 4000);
	exp_entry(&w, 540, tsc[1], 60005, 75, 0x50, 5000);
	exp_entry(&w, 64, tsc[3], 55555, 99, 0x58, 888);
	exp_entry(&w, 40, tsc[2], 61000, 81, 0x5c, 7000);
	exp_entry(&w, 152, tsc[4], 61001, 82, 0x88, 7001);

	CHECK((size_t)(w - expected) == sizeof(expected));
	for (size_t i = 0; i < sizeof(expected); i++)
		if (actual[i] != expected[i]) {
			fprintf(stderr, "mismatch at byte %zu: got 0x%02x, expected 0x%02x\n",
				i, actual[i], expected[i]);
			_exit(1);
		}
	printf("test_frames: all %zu bytes matched\n", sizeof(expected));
	fflush(stdout);
	_exit(0);
}
