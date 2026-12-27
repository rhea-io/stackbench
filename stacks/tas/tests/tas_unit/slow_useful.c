/* The useful cycles of the slow path (STACKBENCH_USEFUL_CPU): the real main
 * loop and congestion control over simulated queues, timers and clock. Only
 * the stubs below advance the clock, so the cycles expected are exact. */
#define _GNU_SOURCE
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "../testutils.h"

#include <utils.h>
static uint64_t clock_now, clock_reads;
static inline uint64_t test_rdtsc(void)
{
  clock_reads++;
  return clock_now;
}
#define util_rdtsc test_rdtsc
#include "../../tas/slow/kernel.c"
#include "../../tas/slow/cc.c"

#define LOOK 5000      /* a round's empty queues */
#define UPDATE 100     /* the update of one connection */
#define MESSAGE 700    /* a packet, request, completion or timer */
#define PRINT 90000    /* the load report */
#define RTT 1000       /* a connection is due every 2 RTT, in us */
#define ROUNDS 20

/** What happens in each round. */
struct script {
  unsigned conns;      /* open connections */
  unsigned due;        /* of these, due in every round */
  unsigned packets, requests, completions, timers;
  int report;          /* the load report is due */
};
static const struct script *script;
static struct connection *conns;
static struct timeout timer;
static unsigned rounds, had_data;

struct configuration config;
volatile int fast_done = 1;

static void check(uint64_t is, uint64_t expected, const char *what)
{
  if (is == expected)
    return;
  fprintf(stderr, "slow path, %u connections, %u due: %s: %lu, expected %lu\n",
      script->conns, script->due, what, is, expected);
  exit(1);
}

/* setup */
int kni_init(void) { return 0; }
int routing_init(void) { return 0; }
int nicif_init(void) { return 0; }
int appif_init(void) { return 0; }
int arp_init(void) { return 0; }
int tcp_init(void)
{
  unsigned i;

  for (i = 0; i < script->conns; i++) {
    conns[i].status = CONN_OPEN;
    conns[i].flow_id = i;
    cc_conn_init(&conns[i]);
    conns[i].cc_rtt = RTT;
  }
  return 0;
}

/* the round's time stamp comes first */
uint32_t util_timeout_time_us(void)
{
  unsigned i;
  uint32_t ts = 20000 + rounds;

  for (i = 0; i < script->conns; i++)
    conns[i].cc_last_ts = (i < script->due ? ts - 2 * RTT : ts);
  return ts;
}

/* the queues */
unsigned nicif_poll(void)
{
  clock_now += LOOK + script->packets * MESSAGE;
  return script->packets;
}

unsigned appif_poll(void)
{
  clock_now += script->requests * MESSAGE;
  return script->requests;
}

unsigned kni_poll(void) { return 0; }

void tcp_poll(void)
{
  clock_now += script->completions * MESSAGE;
  slow_handled += script->completions;
}

int util_timeout_init(struct timeout_manager *mgr,
    void (*handler)(struct timeout *, uint8_t, void *), void *opaque)
{
  mgr->handler = handler;
  return 0;
}

void util_timeout_poll_ts(struct timeout_manager *mgr, uint32_t ts)
{
  unsigned i;

  for (i = 0; i < script->timers; i++)
    mgr->handler(&timer, TO_ARP_REQ, NULL);
}

void arp_timeout(struct timeout *to, enum timeout_type type)
{
  clock_now += MESSAGE;
}

/* a due connection's update begins and ends with these */
int nicif_connection_stats(uint32_t f_id, struct nicif_connection_stats *stats)
{
  clock_now += UPDATE / 2;
  memset(stats, 0, sizeof(*stats));
  stats->rtt = RTT;
  return 0;
}

int nicif_connection_setrate(uint32_t f_id, uint32_t rate)
{
  clock_now += UPDATE / 2;
  return 0;
}

void flexnic_loadmon(uint32_t ts) { clock_now += PRINT; }

/* the end of a round */
void notify_canblock_reset(struct notify_blockstate *nbs) { }

int notify_canblock(struct notify_blockstate *nbs, int had, uint64_t tsc)
{
  had_data += had;
  if (++rounds == ROUNDS)
    exited = 1;
  return 0;
}

/* not reached */
void tcp_timeout(struct timeout *to, enum timeout_type type) { abort(); }
uint32_t util_timeout_next(struct timeout_manager *mgr, uint32_t ts) { abort(); }
int nicif_connection_retransmit(uint32_t f_id, uint16_t group) { abort(); }

static void run(const struct script *s)
{
  script = s;
  conns = test_zalloc((s->conns + 1) * sizeof(*conns));
  config.quiet = 1;
  config.ready_fd = -1;
  config.tcp_rtt_init = RTT;
  config.tcp_link_bw = 25;
  config.cc_algorithm = CONFIG_CC_DCTCP_RATE;
  config.cc_control_interval = 2;
  config.cc_dctcp_init = 10000;
  config.cc_dctcp_minpkts = 50;
  config.fp_autoscale = s->report;
  if (slowpath_main() != EXIT_SUCCESS)
    test_error("slowpath_main failed");
}

/** Looking at connections isn't work, but keeps the slow path awake. */
static void test_look(void *arg)
{
  static const struct script s = { .conns = 128 };

  run(&s);
  check(useful_slow, 0, "useful cycles of rounds that only looked");
  check(had_data, ROUNDS, "rounds that keep the slow path from sleeping");
  /* one before the loop, one a round */
  check(clock_reads, 1 + ROUNDS, "clock reads");
}

/** Without a connection it may sleep. */
static void test_empty(void *arg)
{
  static const struct script s = { .conns = 0 };

  run(&s);
  check(useful_slow, 0, "useful cycles without connections");
  check(had_data, 0, "rounds that keep the slow path from sleeping");
}

/** One connection is due among those looked at: its update is the work. */
static void test_due(void *arg)
{
  const struct script s = { .conns = 128, .due = *(const unsigned *) arg };

  run(&s);
  check(useful_slow, ROUNDS * s.due * UPDATE,
      "useful cycles aren't those of the due updates");
  check(clock_reads, 1 + ROUNDS * (1 + 2 * s.due), "clock reads");
}

/** A round that handled something counts whole, with its updates, once. */
static void test_handled(void *arg)
{
  const struct script *s = arg;
  unsigned n = s->packets + s->requests + s->completions + s->timers;

  run(s);
  check(useful_slow, ROUNDS * (LOOK + n * MESSAGE + s->due * UPDATE),
      "useful cycles of rounds that handled something");
}

/** The time to print the load isn't work. */
static void test_report(void *arg)
{
  static const struct script s = { .conns = 128, .due = 1, .report = 1 };

  run(&s);
  check(clock_now, ROUNDS * (LOOK + UPDATE) + PRINT, "cycles in all");
  check(useful_slow, ROUNDS * UPDATE, "useful cycles with a load report");
}

int main(int argc, char *argv[])
{
  unsigned one = 1, all = 128;
  struct script packet = { .conns = 128, .packets = 1 },
      request = { .conns = 128, .requests = 1 },
      completion = { .conns = 128, .completions = 1 },
      timeout = { .conns = 128, .timers = 1 },
      both = { .conns = 128, .due = 3, .requests = 1 };
  int ret = 0;

  setvbuf(stdout, NULL, _IOLBF, 0); /* each subcase forks */
  if (test_subcase("connections only looked at", test_look, NULL))
    ret = 1;
  if (test_subcase("no connection", test_empty, NULL))
    ret = 1;
  if (test_subcase("one connection due", test_due, &one))
    ret = 1;
  if (test_subcase("all connections due", test_due, &all))
    ret = 1;
  if (test_subcase("a packet", test_handled, &packet))
    ret = 1;
  if (test_subcase("a request", test_handled, &request))
    ret = 1;
  if (test_subcase("a completion", test_handled, &completion))
    ret = 1;
  if (test_subcase("a timer", test_handled, &timeout))
    ret = 1;
  if (test_subcase("a request and connections due", test_handled, &both))
    ret = 1;
  if (test_subcase("a load report", test_report, NULL))
    ret = 1;

  return ret;
}
