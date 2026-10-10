/* Compile beside pinned bench-iip main.c to reuse the real native callbacks.
 * Run without EAL/NICs: only mutation-free destruction preflights are tested. */
#define main(...) original_benchmark_main(__VA_ARGS__)
#include "main.c"
#undef main

/* Compile/link every seam entry point; not executed by the preflight test. */
int seam_consume(int argc, char *const *argv)
{
	iip_dpdk_init(&argc, &argv);
	void *app = __app_init(argc, argv);
	struct iip_dpdk_engine engine = { 0 };
	iip_dpdk_engine_init(&engine, app);
	uint32_t next_us;
	(void) iip_dpdk_poll(&engine, &next_us);
	int ret = iip_dpdk_engine_destroy(&engine);
	return ret ? ret : iip_dpdk_cleanup();
}

static void expect_busy(struct iip_dpdk_engine *engine)
{
	struct workspace before = *(struct workspace *) engine->workspace;
	struct iip_dpdk_engine engine_before = *engine;
	assert(iip_dpdk_engine_destroy(engine) == -EBUSY);
	assert(!memcmp(&before, engine->workspace, sizeof(before)));
	assert(!memcmp(&engine_before, engine, sizeof(engine_before)));
}

int main(void)
{
	struct workspace s = { 0 };
	struct iip_dpdk_engine engine = {
		.workspace = &s,
		.lcore_id = rte_lcore_id(),
	};
	struct pb *packets = calloc(NUM_NETSTACK_PB, sizeof(*packets));
	struct iip_tcp_conn *conns = calloc(NUM_NETSTACK_TCP_CONN, sizeof(*conns));
	assert(packets && conns);
	assert(iip_dpdk_engine_destroy(NULL) == -EINVAL);
	struct iip_dpdk_engine empty = { 0 };
	assert(!iip_dpdk_engine_destroy(&empty));

	expect_busy(&engine); /* missing PBs */
	for (unsigned i = 0; i < NUM_NETSTACK_PB; i++)
		iip_add_pb(&s, &packets[i]);
	expect_busy(&engine); /* missing connections */
	for (unsigned i = 0; i < NUM_NETSTACK_TCP_CONN; i++)
		iip_add_tcp_conn(&s, &conns[i]);
	s.tcp.conns[0] = conns;
	expect_busy(&engine);
	s.tcp.conns[0] = NULL;
	s.tcp.closed_conns[0] = conns;
	expect_busy(&engine);
	s.tcp.closed_conns[0] = NULL;
	s.queue.ip4_rx_fragment[0] = packets;
	expect_busy(&engine);
	s.queue.ip4_rx_fragment[0] = NULL;
	s.tcp.conns_ht[0][0] = conns;
	expect_busy(&engine);
	s.tcp.conns_ht[0][0] = NULL;
	s.pool.p[0] = s.pool.p[0]->next[0];
	expect_busy(&engine); /* accurate count alone is insufficient */

	free(conns);
	free(packets);
	puts("native seam mutation-free busy checks passed");
	return 0;
}
