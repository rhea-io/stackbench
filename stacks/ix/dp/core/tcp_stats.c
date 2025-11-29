#include <ix/log.h>
#include <ix/tcp_stats.h>
#include <ix/timer.h>
#include <pthread.h>

#if defined (ENABLE_TCP_STATS)

#define NET_STATS_INTERVAL (1 * ONE_SECOND)

DEFINE_PERCPU(net_stats, _net_stats);
static DEFINE_PERCPU(struct timer, _net_stats_timer);

static pthread_mutex_t net_stat_lock;

static void kstats_print(__attribute__((unused)) struct timer *t,
                         __attribute__((unused)) struct eth_fg *none) {
  net_stats *stats = &percpu_get(_net_stats);

  pthread_mutex_lock(&net_stat_lock);
  log_info("--BEGIN NET STATS-- (%d) \n", percpu_get(cpu_nr));
  log_info(
      "input segments: %ld, out-of-order segments: %ld, spurious "
      "retransmission segments: %ld, output segments: %ld, fast retransmitted "
      "segments: %ld, slow retransmitted segments: %ld, empty acks: %ld, "
      "delayed acks: %ld, timeout acks: %ld, zero probe: %ld\n",
      stats->in_segs, stats->ooo_segs, stats->spurious_retrans_segs,
      stats->out_segs, stats->fast_retrans_segs, stats->timeout_retrans_segs,
      stats->empty_ack, stats->delayed_ack, stats->timeout_ack, stats->zero_probe);
  log_info("--END NET STATS--\n");
  pthread_mutex_unlock(&net_stat_lock);

  NET_STATS_CLEAR();
  timer_add(&percpu_get(_net_stats_timer), NULL, NET_STATS_INTERVAL);
}

int tcp_stats_init_cpu(void) {
  NET_STATS_CLEAR();
  timer_init_entry(&percpu_get(_net_stats_timer), kstats_print);
  timer_add(&percpu_get(_net_stats_timer), NULL, NET_STATS_INTERVAL);
  return 0;
}

#endif
