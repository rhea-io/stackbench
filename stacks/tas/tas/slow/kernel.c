/*
 * Copyright 2019 University of Washington, Max Planck Institute for
 * Software Systems, and The University of Texas at Austin
 *
 * Permission is hereby granted, free of charge, to any person obtaining
 * a copy of this software and associated documentation files (the
 * "Software"), to deal in the Software without restriction, including
 * without limitation the rights to use, copy, modify, merge, publish,
 * distribute, sublicense, and/or sell copies of the Software, and to
 * permit persons to whom the Software is furnished to do so, subject to
 * the following conditions:
 *
 * The above copyright notice and this permission notice shall be
 * included in all copies or substantial portions of the Software.
 *
 * THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND,
 * EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF
 * MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT.
 * IN NO EVENT SHALL THE AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY
 * CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN ACTION OF CONTRACT,
 * TORT OR OTHERWISE, ARISING FROM, OUT OF OR IN CONNECTION WITH THE
 * SOFTWARE OR THE USE OR OTHER DEALINGS IN THE SOFTWARE.
 */
#define _GNU_SOURCE
#include <inttypes.h>
#include <stdint.h>
#include <stdlib.h>
#include <stdio.h>
#include <sys/epoll.h>
#include <sys/eventfd.h>
#include <unistd.h>
#include <errno.h>

#include <utils.h>
#include <tas.h>
#include "internal.h"

static void slowpath_block(uint32_t cur_ts);
static void timeout_trigger(struct timeout *to, uint8_t type, void *opaque);
static void signal_tas_ready(void);
void flexnic_loadmon(uint32_t cur_ts);

struct timeout_manager timeout_mgr;
static int exited = 0;
struct kernel_statistics kstats;
uint32_t cur_ts;
int kernel_notifyfd = 0;
static int epfd;

#ifdef STACKBENCH_USEFUL_CPU
unsigned slow_handled = 0;
uint64_t useful_slow = 0;
static uint64_t round_tsc;

/** A round of the main loop ends at tsc, and the next one begins. */
static inline void useful_round(uint64_t tsc)
{
  if (slow_handled != 0)
    useful_slow += tsc - round_tsc;
  slow_handled = 0;
  round_tsc = tsc;
}
#endif

int slowpath_main(void)
{
  struct notify_blockstate nbs;
#if defined (UTILIZATION_TRACKING)
  uint64_t tsc = 0, prev_tsc = 0;
  uint64_t busy_cycles = 0, cycles = 0;
  uint64_t empty_poll = 0, total_poll = 0, total_events = 0;
#endif
  uint32_t last_print = 0;
  uint32_t loadmon_ts = 0;

  while (!fast_done) {}

  printf("slow_thread=%d\n", gettid());
  fflush(stdout);

  kernel_notifyfd = eventfd(0, EFD_NONBLOCK);
  assert(kernel_notifyfd != -1);

  struct epoll_event ev = {
    .events = EPOLLIN,
    .data.fd = kernel_notifyfd,
  };

  epfd = epoll_create1(0);
  assert(epfd != -1);

  int r = epoll_ctl(epfd, EPOLL_CTL_ADD, kernel_notifyfd, &ev);
  assert(r == 0);

  /* initialize timers for timeouts */
  if (util_timeout_init(&timeout_mgr, timeout_trigger, NULL)) {
    fprintf(stderr, "timeout_init failed\n");
    return EXIT_FAILURE;
  }

  /* initialize kni */
  if (kni_init()) {
    fprintf(stderr, "kni_init failed\n");
    return EXIT_FAILURE;
  }

  /* initialize routing subsystem */
  if (routing_init()) {
    fprintf(stderr, "routing_init failed\n");
    return EXIT_FAILURE;
  }

  /* connect to NIC */
  if (nicif_init()) {
    fprintf(stderr, "nicif_init failed\n");
    return EXIT_FAILURE;
  }

  /* initialize CC */
  if (cc_init()) {
    fprintf(stderr, "cc_init failed\n");
    return EXIT_FAILURE;
  }

  /* prepare application interface */
  if (appif_init()) {
    fprintf(stderr, "appif_init failed\n");
    return EXIT_FAILURE;
  }

  if (arp_init()) {
    fprintf(stderr, "arp_init failed\n");
    return EXIT_FAILURE;
  }


  if (tcp_init()) {
    fprintf(stderr, "tcp_init failed\n");
    return EXIT_FAILURE;
  }

  signal_tas_ready();

  notify_canblock_reset(&nbs);
#if defined (UTILIZATION_TRACKING)
  prev_tsc = util_rdtsc();
#endif
#ifdef STACKBENCH_USEFUL_CPU
  round_tsc = util_rdtsc();
#endif
  while (exited == 0) {
    unsigned n = 0;

    cur_ts = util_timeout_time_us();
    n += nicif_poll();
    n += cc_poll(cur_ts);
    n += appif_poll();
    n += kni_poll();
    tcp_poll();
    util_timeout_poll_ts(&timeout_mgr, cur_ts);
#ifdef STACKBENCH_USEFUL_CPU
    slow_handled += n;
#endif

    if (cur_ts - loadmon_ts >= 10000) {
#ifdef STACKBENCH_USEFUL_CPU
      /* It prints useful_slow; the time to print isn't work. */
      useful_round(util_rdtsc());
#endif
      flexnic_loadmon(cur_ts);
      loadmon_ts = cur_ts;
    }

#ifdef STACKBENCH_USEFUL_CPU
    uint64_t now = util_rdtsc();
    useful_round(now);
    if (notify_canblock(&nbs, n != 0, now)) {
#else
    if (notify_canblock(&nbs, n != 0, util_rdtsc())) {
#endif
      slowpath_block(cur_ts);
      notify_canblock_reset(&nbs);
    }
#if defined (UTILIZATION_TRACKING)
    tsc = util_rdtsc();
    if (n != 0) {
      busy_cycles += tsc - prev_tsc;
    } else {
      empty_poll += 1;
    }
    cycles += tsc - prev_tsc;
    total_poll += 1;
    total_events += n;

    prev_tsc = tsc;
#endif
    if (cur_ts - last_print >= 1000000) {
      if (!config.quiet) {
        static uint64_t last_drops;
        static uint64_t last_kernel_rexmit;
        static uint64_t last_ecn_marked;
        static uint64_t last_acks;

        printf("stats: drops=%"PRIu64"(%"PRIu64") k_rexmit=%"PRIu64"(%"PRIu64") ecn=%"PRIu64"(%"PRIu64") acks=%"
            PRIu64"(%"PRIu64")\n", kstats.drops, kstats.drops - last_drops, kstats.kernel_rexmit,
            kstats.kernel_rexmit - last_kernel_rexmit, kstats.ecn_marked, kstats.ecn_marked - last_ecn_marked,
            kstats.acks, kstats.acks - last_acks);

        last_drops = kstats.drops;
        last_kernel_rexmit = kstats.kernel_rexmit;
        last_ecn_marked = kstats.ecn_marked;
        last_acks = kstats.acks;
        fflush(stdout);

#if defined (UTILIZATION_TRACKING)
        char timestamp_buffer[128];
        utils_datetime(timestamp_buffer, sizeof(timestamp_buffer));

        fprintf(stderr, "{'utilization_tracker': 'slow', 'time':'%s', 'core':'0', 'idle_cycles': '%ld', 'busy_cycles':'%ld', 'total_cycles':'%ld', 'utilization':'%lf', 'total_events': '%ld', 'idle_poll': '%ld', 'busy_poll': %ld, 'total_poll': '%ld', 'empty_ratio': '%lf'}\n", timestamp_buffer, cycles - busy_cycles, busy_cycles, cycles, (double) busy_cycles / cycles, total_events, empty_poll, total_poll - empty_poll, total_poll, (double) (empty_poll) / total_poll);
        fflush(stdout);
        busy_cycles = 0;
        cycles = 0;
        empty_poll = 0;
        total_poll = 0;
        total_events = 0;
#endif
      }
      last_print = cur_ts;
#ifdef STACKBENCH_USEFUL_CPU
      useful_round(util_rdtsc());
#endif
    }
  }

  return EXIT_SUCCESS;
}

static void slowpath_block(uint32_t cur_ts)
{
  int n, i, ret, timeout_ms;
  struct epoll_event event[2];
  uint64_t val;
  uint32_t cc_timeout = cc_next_ts(cur_ts),
    util_timeout = util_timeout_next(&timeout_mgr, cur_ts),
    timeout_us;

  if(cc_timeout != -1U && util_timeout != -1U) {
    timeout_us = MIN(cc_timeout, util_timeout);
  } else if(cc_timeout != -1U) {
    timeout_us = util_timeout;
  } else {
    timeout_us = cc_timeout;
  }
  if(timeout_us != -1U) {
    timeout_ms = timeout_us / 1000;
  } else {
    timeout_ms = -1;
  }

  // Deal with load management
  if(timeout_ms == -1 || timeout_ms > 1000) {
    timeout_ms = 10;
  }

again:
  n = epoll_wait(epfd, event, 2, timeout_ms);
  if(n == -1 && errno == EINTR) {
    /* To support attaching GDB */
    goto again;
  } else if (n == -1) {
    perror("slowpath_block: epoll_wait failed");
    abort();
  }

  for(i = 0; i < n; i++) {
    assert(event[i].data.fd == kernel_notifyfd);
    ret = read(kernel_notifyfd, &val, sizeof(uint64_t));
    if ((ret > 0 && ret != sizeof(uint64_t)) ||
        (ret < 0 && errno != EAGAIN && errno != EWOULDBLOCK))
    {
      perror("slowpath_block: read failed");
      abort();
    }
  }
}

static void timeout_trigger(struct timeout *to, uint8_t type, void *opaque)
{
#ifdef STACKBENCH_USEFUL_CPU
  slow_handled++;
#endif
  switch (type) {
    case TO_ARP_REQ:
      arp_timeout(to, type);
      break;

    case TO_TCP_HANDSHAKE:
    case TO_TCP_RETRANSMIT:
    case TO_TCP_CLOSED:
      tcp_timeout(to, type);
      break;

    default:
      fprintf(stderr, "Unknown timeout type: %u\n", type);
      abort();
  }
}

static void signal_tas_ready(void)
{
  uint64_t x;

  printf("TAS ready\n");
  fflush(stdout);

  x = 1;
  if (config.ready_fd >= 0 &&
      write(config.ready_fd, &x, sizeof(x)) < 0)
  {
    perror("TAS signal: ready fd write failed");
    /* proceeed */
  }
}
