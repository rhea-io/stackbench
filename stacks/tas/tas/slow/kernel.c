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
uint64_t slow_due = 0;
uint64_t useful_slow = 0;
static uint64_t round_tsc;

/** A round of the main loop ends at tsc, and the next one begins. One that
 * handled something is useful as a whole. Of any other, only the updates of
 * connections that were due are: with many connections nearly every round has
 * one, but spends its time on looking at 512 queue entries and up to 128
 * connections. */
static inline void useful_round(uint64_t tsc)
{
  useful_slow += slow_handled != 0 ? tsc - round_tsc : slow_due;
  slow_handled = 0;
  slow_due = 0;
  round_tsc = tsc;
}
#endif

int slowpath_main(void)
{
  struct notify_blockstate nbs;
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

    if (config.fp_autoscale && cur_ts - loadmon_ts >= 10000) {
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

    if (cur_ts - last_print >= 1000000) {
      if (!config.quiet) {
        printf("stats: drops=%"PRIu64" k_rexmit=%"PRIu64" ecn=%"PRIu64" acks=%"
            PRIu64"\n", kstats.drops, kstats.kernel_rexmit, kstats.ecn_marked,
            kstats.acks);
        fflush(stdout);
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
