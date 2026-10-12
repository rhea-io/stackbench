/* Offline fixture: actual native enqueue, send_burst, guards and fini.
 * Only the NIC/EAL boundaries are replaced; no live TCP, EAL or NIC.
 * Include first so macros replace calls, not DPDK inline definitions.
 * Section GC discards unrelated engine code. Run with/without PAGE_ARRAY. */
#include <rte_ethdev.h>
#include <rte_lcore.h>
static uint16_t fixture_tx(uint16_t, uint16_t, struct rte_mbuf **, uint16_t);
static void fixture_free(struct rte_mbuf *);
static unsigned fixture_lcore(void);
#define rte_eth_tx_burst fixture_tx
#define rte_pktmbuf_free fixture_free
#define rte_lcore_id fixture_lcore
#include "../lib/ff_dpdk_if.c"

struct ff_config ff_global_cfg;
__thread struct thread *pcurthread;
static unsigned lcore_id = 3, lcore_count = 1;
static enum rte_proc_type_t process_type = RTE_PROC_PRIMARY;
static int cleanup_calls, log_calls, cleanup_result, tx_calls, freed;
static int expected_tx, expected_freed;
static uint16_t accepted;
static struct rte_mbuf packets[3];
#ifdef FF_USE_PAGE_ARRAY
static int bsd_enqueued, bsd_freed;
#endif

unsigned rte_get_main_lcore(void) { return 3; }
unsigned rte_lcore_count(void) { return lcore_count; }
static unsigned fixture_lcore(void) { return lcore_id; }
enum rte_proc_type_t rte_eal_process_type(void) { return process_type; }

static uint16_t
fixture_tx(uint16_t port, uint16_t queue, struct rte_mbuf **mbufs, uint16_t n)
{
    assert(!cleanup_calls && !log_calls);
    assert(stop_loop);
    assert(port == 2 || port == 5);
    assert(queue == port + 1);
    assert(n == (port == 2 ? 2 : 1));
    assert(mbufs[0] == &packets[port == 2 ? 0 : 2]);
    if (port == 2) assert(mbufs[1] == &packets[1]);
    tx_calls++;
    return accepted < n ? accepted : n;
}

static void
fixture_free(struct rte_mbuf *m)
{
    assert(!cleanup_calls && m >= packets && m < packets + 3);
    freed++;
}

#ifdef FF_USE_PAGE_ARRAY
int ff_enq_tx_bsdmbuf(uint8_t port, void *m, int segments)
{
    assert(!cleanup_calls && (port == 2 || port == 5));
    assert(m == &packets[port == 2 ? bsd_enqueued : 2]);
    assert(segments == 1);
    bsd_enqueued++;
    return 0;
}
void ff_mbuf_free(void *m)
{
    assert(!cleanup_calls && m >= (void *)packets && m < (void *)(packets + 3));
    bsd_freed++;
}
#endif

int ff_dump_packets(const char *path, struct rte_mbuf *m, uint16_t snap, uint32_t max)
{
    (void)path; (void)m; (void)snap; (void)max;
    abort(); /* pcap disabled in this fixture */
}

int rte_eal_cleanup(void)
{
    assert(!cleanup_calls && !log_calls);
    assert(atomic_load(&run_state) == RUN_FINALIZED);
    assert(tx_calls == expected_tx && freed == expected_freed);
    assert(!lcore_conf.tx_mbufs[2].len && !lcore_conf.tx_mbufs[5].len);
    assert(lcore_conf.tx_mbufs[7].len == 1); /* not an owned TX port */
#ifdef FF_USE_PAGE_ARRAY
    assert(bsd_freed == expected_freed);
    assert(bsd_enqueued == (expected_tx ? 3 - expected_freed : 0));
#endif
    cleanup_calls++;
    return cleanup_result;
}
void ff_log_close(void) { assert(cleanup_calls == 1); log_calls++; }

static void rejected(int error)
{
    assert(ff_run_fini() == -error);
    assert(!tx_calls && !freed && !cleanup_calls && !log_calls);
    assert(lcore_conf.tx_mbufs[2].len == 2);
    assert(lcore_conf.tx_mbufs[5].len == 1);
}
static void *wrong_owner(void *unused)
{
    (void)unused;
    rejected(EPERM);
    return NULL;
}

int main(int argc, char **argv)
{
    assert(argc == 2);
    int mode = atoi(argv[1]); /* 0=empty, 1=all, 2=partial, 3=none, 4=EAL failure */
    assert(mode >= 0 && mode <= 4);
    struct lcore_conf *qconf = &lcore_conf;
    qconf->nb_tx_port = 3;
    qconf->tx_port_id[0] = 2;
    qconf->tx_port_id[1] = 4; /* empty owned port */
    qconf->tx_port_id[2] = 5;
    qconf->tx_queue_id[2] = 3;
    qconf->tx_queue_id[5] = 6;
    for (int i = 0; i < 3; i++) {
        packets[i].nb_segs = 1;
        packets[i].pkt_len = 64;
        assert(send_single_packet(&packets[i], i < 2 ? 2 : 5) == 0);
#ifdef FF_USE_PAGE_ARRAY
        qconf->tx_mbufs[i < 2 ? 2 : 5].bsd_m_table[i < 2 ? i : 0] = &packets[i];
#endif
    }
    qconf->tx_mbufs[7].len = 1;
    rejected(ENODEV);
    assert(ff_dpdk_init_begin() == 0);
    rejected(ENODEV);
    pcurthread = (struct thread *)&packets; /* opaque identity; never dereferenced */
    ff_dpdk_init_complete();
    ff_global_cfg.dpdk.nb_procs = 1;
    rejected(EBUSY); /* must stop first */
    ff_dpdk_stop();
    pthread_t thread;
    assert(pthread_create(&thread, NULL, wrong_owner, NULL) == 0);
    assert(pthread_join(thread, NULL) == 0);
    pcurthread = NULL; rejected(EPERM); pcurthread = run_thread;
    lcore_id = 0; rejected(EPERM); lcore_id = 3;
    atomic_store(&run_state, RUN_CALLBACK); rejected(EBUSY);
    atomic_store(&run_state, RUN_MANUAL);
    iteration_active = 1; rejected(EBUSY); iteration_active = 0;
    lcore_count = 2; rejected(ENOTSUP); lcore_count = 1;
    process_type = RTE_PROC_SECONDARY; rejected(ENOTSUP); process_type = RTE_PROC_PRIMARY;
    ff_global_cfg.dpdk.nb_procs = 2; rejected(ENOTSUP); ff_global_cfg.dpdk.nb_procs = 1;
    idle_sleep = 1; rejected(EINVAL); idle_sleep = 0;
    if (mode == 0) {
        qconf->tx_mbufs[2].len = qconf->tx_mbufs[5].len = 0;
        atomic_store(&run_state, RUN_READY); /* stopped without manual progress */
    } else {
        expected_tx = 2;
    }
    accepted = mode == 3 ? 0 : mode == 2 ? 1 : MAX_PKT_BURST;
    expected_freed = mode == 3 ? 3 : mode == 2 ? 1 : 0;
    cleanup_result = mode == 4 ? -1 : 0;
    assert(ff_run_fini() == (cleanup_result ? -EIO : 0));
    assert(cleanup_calls == 1 && log_calls == 1);
    assert(ff_traffic.tx_packets == (uint64_t)(mode ? 3 - expected_freed : 0));
    assert(ff_traffic.tx_bytes == ff_traffic.tx_packets * 64);
    assert(ff_traffic.tx_dropped == (uint64_t)expected_freed);
    assert(ff_run_fini() == -ESHUTDOWN);
    assert(cleanup_calls == 1 && log_calls == 1 && tx_calls == expected_tx);
    printf("PASS: offline native final TX mode %d\n", mode);
    return 0;
}
