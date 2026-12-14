/* Build/run with: sh stacks/iip/tests/native-rx.sh
 * The receive window a new connection advertises: at least 32 MiB once scaled,
 * in a 16-bit field that does not wrap, at the MSS an embedder sets at runtime
 * (socket-mux: MTU - 40). No NIC or hugepages. */
static unsigned test_mss;
#define IIP_CONF_TCP_OPT_MSS test_mss
#define IIP_MAIN_C "rx-engine.h"
#define main(...) original_benchmark_main(__VA_ARGS__)
#include "main.c"
#undef main

#define WINDOW (32ULL << 20)

static unsigned frames;
static uint16_t window;
static int ws;

static uint8_t test_accept(void *s, void *m, void *opaque)
{
	(void)s; (void)m; (void)opaque;
	return 0;
}

static void *test_accepted(void *s, void *handle, void *m, void *opaque)
{
	(void)s; (void)handle; (void)m; (void)opaque;
	assert(0);
	return NULL;
}

static void test_payload(void *s, void *handle, void *m, void *app,
                         uint16_t head, uint16_t tail, void *opaque)
{
	(void)s; (void)handle; (void)m; (void)app; (void)head; (void)tail; (void)opaque;
	assert(0);
}

static void test_tx(void *m, void *opaque)
{
	uint8_t *buf = iip_ops_pkt_get_data(m, opaque);
	assert(PB_TCP_HDR_HAS_SYN(buf));
	frames++;
	window = ntohs(PB_TCP(buf)->win_be);
	ws = -1;
	for (unsigned l = 0; l < PB_TCP_OPTLEN(buf);) {
		uint8_t *o = PB_TCP_OPT(buf) + l;
		if (o[0] == 0) break;
		if (o[0] == 1) { l++; continue; }
		assert(o[1] >= 2 && l + o[1] <= PB_TCP_OPTLEN(buf));
		if (o[0] == 3) { assert(o[1] == 3); ws = o[2]; }
		l += o[1];
	}
	rte_pktmbuf_free(m);
}

static void test_flush(void *opaque) { (void)opaque; }
static void test_now(uint32_t t[3], void *opaque)
{
	(void)opaque;
	t[0] = t[1] = t[2] = 0; /* deterministic, no retransmission timers */
}

static uint8_t local_mac[6] = {2, 0, 0, 0, 0, 1};
static uint8_t peer_mac[6] = {2, 0, 0, 0, 0, 2};

static void window_case(unsigned mss, void *opaque)
{
	struct workspace s = {0};
	struct pb packets[64] = {0};
	struct iip_tcp_conn conn = {0};
	unsigned available = rte_mempool_avail_count(pktmbuf_pool[0]);
	test_mss = mss;
	frames = 0;
	for (unsigned i = 0; i < 64; i++) iip_add_pb(&s, &packets[i]);
	__iip_tcp_conn_init(&s, &conn, local_mac, htonl(0x0a000001), htons(8080),
	                    peer_mac, htonl(0x0a000002), htons(12345),
	                    __IIP_TCP_STATE_SYN_RECVD, opaque);
	conn.seq_next_expected = 101;
	conn.ack_seq_be = htonl(101);
	assert(!__iip_tcp_push(&s, &conn, NULL, 1, 1, 0, 0, 0, NULL, opaque));
	uint32_t next_us;
	iip_run(&s, local_mac, conn.local_ip4_be, NULL, 0, &next_us, opaque);
	assert(frames == 1 && !conn.rx_buf_cnt.used);
	/* Bytes the engine admits against what the SYN-ACK says. */
	uint64_t bytes = (uint64_t)conn.rx_buf_cnt.limit * mss;
	printf("mss %u: %u segments, %llu bytes, window %u << ws %d = %llu\n", mss,
	       conn.rx_buf_cnt.limit, (unsigned long long)bytes, window, ws,
	       (unsigned long long)window << ws);
	assert(ws == IIP_CONF_TCP_OPT_WS);
	assert(window == bytes >> ws); /* the 16-bit field did not wrap */
	assert(bytes >= WINDOW && ((uint64_t)window << ws) >= WINDOW);
	for (unsigned q = 0; q < 5; q++) {
		struct pb *p, *next;
		__iip_q_for_each_safe(conn.head[q], p, next, 0) {
			__iip_dequeue_obj(conn.head[q], p, 0);
			__iip_free_pb(&s, p, opaque);
		}
	}
	assert(rte_mempool_avail_count(pktmbuf_pool[0]) == available);
}

int main(int argc, char **argv)
{
	setbuf(stdout, NULL);
	assert(rte_eal_init(argc, argv) >= 0);
	pktmbuf_pool[0] = rte_pktmbuf_pool_create("window-test", 255, 0, 0, RTE_MBUF_DEFAULT_BUF_SIZE, SOCKET_ID_ANY);
	assert(pktmbuf_pool[0]);
	struct io_opaque io = {0};
	void *opaque[] = {&io, NULL, NULL};
	window_case(1460, opaque); /* MTU 1500 */
	window_case(8960, opaque); /* MTU 9000 */
	rte_mempool_free(pktmbuf_pool[0]);
	assert(!rte_eal_cleanup());
	puts("native receive window checks passed");
	return 0;
}
