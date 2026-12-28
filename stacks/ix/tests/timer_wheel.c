/*
 * Copyright (c) 2025-2026 Minhu Wang
 * SPDX-License-Identifier: MIT
 *
 * Regression test for the hierarchical timer wheel (dp/core/timer.c,
 * inc/ix/timer.h):
 *  1. fg_id == -1 in Wheel 0 (timer_run_bucket): must pass NULL, not fgs[-1].
 *  2. fg_id == -1 in Wheel 1 collapse (timer_reinsert_bucket): must pass NULL,
 *     not fgs[-1].
 *  3. Mid-sweep timer_add_abs() with timestamps between pos and now_us,
 *     already past pos, and past now_us: must neither underflow/OOB nor lose
 *     overdue timers nor fire future timers early.
 *  4. Wheel 0 boundary & unaligned clock (4081 us from offset 15, and exact
 *     4096 us): must cascade via Wheel 1 and fire on time, not 16 us early.
 *  5. timer_init_entry() and __timer_del() must clear link.next as well as
 *     link.prev.
 *  6. Delays beyond 268.435 s (Wheel 2 range) must cascade without OOB write,
 *     and an established TCP connection to a blackhole peer must retransmit
 *     through all TCP_MAXRTX = 12 retries (384 s RTO at nrtx >= 7) until the
 *     PCB is removed.
 */

#include <arpa/inet.h>
/* The checks of the tests stay on where the code under test has no assertions. */
#undef NDEBUG
#include <assert.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>

#include <ix/ethfg.h>
#include <ix/timer.h>
#include <ix_socket.h>

#include "sim.h"

extern void ix_loop(void);

static int call_fcntl(int fd, int cmd, ...)
{
    va_list ap;
    int ret;

    va_start(ap, cmd);
    ret = ix_fcntl(fd, cmd, ap);
    va_end(ap);
    return ret;
}

static struct eth_fg *seen_fg;
static int fired_a, fired_b, fired_c, fired_d;
static uint64_t fired_at;
static uint64_t sweep_t0;
static struct timer timer_b, timer_c, timer_d;

static void handler_null_fg(struct timer *t, struct eth_fg *fg)
{
    (void)t;
    seen_fg = fg;
    fired_a++;
}

static void handler_b(struct timer *t, struct eth_fg *fg)
{
    (void)t;
    (void)fg;
    fired_b++;
}

static void handler_c(struct timer *t, struct eth_fg *fg)
{
    (void)t;
    (void)fg;
    fired_c++;
}

static void handler_d(struct timer *t, struct eth_fg *fg)
{
    (void)t;
    (void)fg;
    fired_d++;
}

static void handler_time(struct timer *t, struct eth_fg *fg)
{
    (void)t;
    (void)fg;
    fired_a++;
    fired_at = sim_now();
}

static void handler_mid_sweep(struct timer *t, struct eth_fg *fg)
{
    (void)t;
    fired_a++;
    /* Between pos (~t0+112) and now_us (t0+2000): orig underflows delay_us. */
    timer_add_abs(&timer_b, fg, sweep_t0 + 500);
    /* Already past current pos (~t0+112): needs tw->timer_pos updated in loop
     * and target_tick clamped to base_tick (and no abort on abs <= timer_pos). */
    timer_add_abs(&timer_c, fg, sweep_t0 + 50);
    /* Future past now_us (t0+2000): must NOT fire during this sweep. */
    timer_add_abs(&timer_d, fg, sweep_t0 + 2500);
}

static void test_null_fg_wheel0(void)
{
    struct timer t;

    seen_fg = (struct eth_fg *)(uintptr_t)0x1;
    fired_a = 0;
    timer_init_entry(&t, handler_null_fg);
    timer_add(&t, NULL, 100);
    sim_advance_us(200);
    timer_run();
    printf("null_fg_wheel0: fired=%d fg_null=%d\n", fired_a, seen_fg == NULL);
    if (fired_a != 1 || seen_fg != NULL)
        exit(1);
}

static void test_null_fg_wheel1_collapse(void)
{
    struct timer t;

    seen_fg = (struct eth_fg *)(uintptr_t)0x1;
    fired_a = 0;
    timer_init_entry(&t, handler_null_fg);
    /* 10 ms lands in Wheel 1; advancing 15 ms in one jump expires it inside
     * timer_reinsert_bucket() during timer_collapse(). */
    timer_add(&t, NULL, 10000);
    sim_advance_us(15000);
    timer_run();
    printf("null_fg_wheel1_collapse: fired=%d fg_null=%d\n", fired_a, seen_fg == NULL);
    if (fired_a != 1 || seen_fg != NULL)
        exit(1);
}

static void test_mid_sweep_rearm(void)
{
    struct timer a;

    fired_a = fired_b = fired_c = fired_d = 0;
    sweep_t0 = sim_now();
    timer_init_entry(&a, handler_mid_sweep);
    timer_init_entry(&timer_b, handler_b);
    timer_init_entry(&timer_c, handler_c);
    timer_init_entry(&timer_d, handler_d);

    timer_add(&a, fgs[0], 100);
    /* Jump 2 ms ahead so a fires mid-sweep while now_us is t0 + 2000. */
    sim_advance_us(2000);
    timer_run();

    int after_first_ok = (fired_a == 1 && fired_b == 1 && fired_c == 1 && fired_d == 0);

    sim_advance_us(1000);
    timer_run();

    int after_second_ok = (fired_a == 1 && fired_b == 1 && fired_c == 1 && fired_d == 1);
    printf("mid_sweep_rearm: first_ok=%d second_ok=%d counts=(%d,%d,%d,%d)\n",
           after_first_ok, after_second_ok, fired_a, fired_b, fired_c, fired_d);
    if (!after_first_ok || !after_second_ok)
        exit(1);
}

static void test_wheel0_boundary(void)
{
    struct timer t1, t2;

    /* Unaligned start (now_us % 16 == 15) with delay 4065 us: on original
     * timer.c, expire_us = t0 + 4065 + 16 = t0 + 4081 gives delay_us = 4081
     * (< 4096 -> Wheel 0) with the same Wheel 0 offset as timer_pos, firing
     * a 4 ms timer immediately! Must NOT fire after 200 us, and MUST fire
     * after 4065 us. */
    sim_advance_us(15);
    assert(timer_init_cpu() == 0);
    uint64_t t0 = sim_now();
    fired_a = 0;
    fired_at = 0;
    timer_init_entry(&t1, handler_time);
    timer_add(&t1, fgs[0], 4065);

    sim_advance_us(200);
    timer_run();
    int early1 = fired_a;

    sim_advance_us(3900); /* t0 + 4100 > t0 + 4065 */
    timer_run();
    int done1 = fired_a;
    int time1_ok = (fired_at >= t0 + 4065);

    /* Exact 4096 us delay from an aligned timer_pos (same Wheel 0 offset). */
    sim_advance_us(100);
    timer_run();
    uint64_t t2_start = sim_now();
    fired_a = 0;
    fired_at = 0;
    timer_init_entry(&t2, handler_time);
    timer_add(&t2, fgs[0], 4096);

    sim_advance_us(200);
    timer_run();
    int early2 = fired_a;

    sim_advance_us(4000);
    timer_run();
    int done2 = fired_a;
    int time2_ok = (fired_at >= t2_start + 4096);

    printf("wheel0_boundary: early1=%d done1=%d time1_ok=%d early2=%d done2=%d time2_ok=%d\n",
           early1, done1, time1_ok, early2, done2, time2_ok);
    if (early1 != 0 || done1 != 1 || !time1_ok || early2 != 0 || done2 != 1 || !time2_ok)
        exit(1);
}

static void test_link_next_cleared(void)
{
    struct timer t1, t2;

    memset(&t1, 0xA5, sizeof(t1));
    memset(&t2, 0xA5, sizeof(t2));
    timer_init_entry(&t1, handler_b);
    timer_init_entry(&t2, handler_c);
    int init_ok = (t1.link.prev == NULL && t1.link.next == NULL &&
                   t2.link.prev == NULL && t2.link.next == NULL);

    /* Put both in the exact same bucket so t2.link.next points to t1.link. */
    uint64_t target = sim_now() + 1000;
    timer_add_abs(&t1, fgs[0], target);
    timer_add_abs(&t2, fgs[0], target);
    assert(t2.link.next == &t1.link);

    timer_del(&t2);
    int del_ok = (t2.link.prev == NULL && t2.link.next == NULL);

    sim_advance_us(2000);
    timer_run();
    int run_ok = (t1.link.prev == NULL && t1.link.next == NULL);

    printf("link_next_cleared: init_ok=%d del_ok=%d run_ok=%d\n",
           init_ok, del_ok, run_ok);
    if (!init_ok || !del_ok || !run_ok)
        exit(1);
}

static void test_long_delay_and_maxrtx(void)
{
    /* Part A: direct 400 s timer (> MAX_DELAY_US = 268.435 s). */
    struct timer t;
    uint64_t target = sim_now() + 400ULL * ONE_SECOND;
    fired_a = 0;
    fired_at = 0;
    timer_init_entry(&t, handler_time);
    timer_add_abs(&t, fgs[0], target);

    for (int s = 0; s < 399; s++) {
        sim_advance_us(ONE_SECOND);
        timer_run();
    }
    int early = fired_a;
    for (int s = 0; s < 5 && fired_a == 0; s++) {
        sim_advance_us(ONE_SECOND);
        timer_run();
    }
    int long_ok = (early == 0 && fired_a == 1 && fired_at >= target);

    /* Part B: real established TCP connection through all TCP_MAXRTX = 12
     * retries (at nrtx=6->7, RTO reaches 384 s > 268.435 s). */
    sim_socket_init();
    struct sockaddr_in sa;
    int lfd = ix_socket(AF_INET, SOCK_STREAM, 0);
    assert(lfd >= 0);
    assert(call_fcntl(lfd, F_SETFL, O_NONBLOCK) == 0);
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_addr.s_addr = htonl(SIM_IX_IP);
    sa.sin_port = htons(8080);
    assert(ix_bind(lfd, (struct sockaddr *)&sa, sizeof(sa)) == 0);
    assert(ix_listen(lfd, 16) == 0);
    ix_loop();

    struct sim_peer peer;
    int fd = -1;
    sim_peer_init(&peer, 52001);
    sim_peer_connect(&peer, 8080);
    for (int i = 0; i < 16 && fd < 0; i++) {
        ix_loop();
        fd = ix_accept(lfd, NULL, NULL);
    }
    assert(fd >= 0);
    assert(call_fcntl(fd, F_SETFL, O_NONBLOCK) == 0);
    ix_loop();

    unsigned char data[100];
    memset(data, 'R', sizeof(data));
    peer.blackhole = 1;
    assert(ix_write(fd, data, sizeof(data)) == (ssize_t)sizeof(data));
    ix_loop();

    /* Step by 1 second up to 3000 s until PCB is removed after TCP_MAXRTX. */
    sim_set_step_us(ONE_SECOND);
    int max_nrtx = 0;
    for (int i = 0; i < 3000 && sim_pcbs() > 0; i++) {
        int nrtx = sim_pcb_nrtx(&peer);
        if (nrtx > max_nrtx)
            max_nrtx = nrtx;
        ix_loop();
    }
    int pcbs_left = sim_pcbs();
    int rtx_ok = (max_nrtx == sim_tcp_maxrtx &&
                  peer.dropped == (unsigned)(sim_tcp_maxrtx + 1) &&
                  pcbs_left == 0);

    printf("long_delay_and_maxrtx: long_ok=%d max_nrtx=%d/%d dropped=%u/%d pcbs=%d\n",
           long_ok, max_nrtx, sim_tcp_maxrtx, peer.dropped, sim_tcp_maxrtx + 1, pcbs_left);
    sim_peer_fini(&peer);
    if (!long_ok || !rtx_ok)
        exit(1);
}

static int run_case(const char *name, void (*fn)(void))
{
    fflush(stdout);
    pid_t pid = fork();
    assert(pid >= 0);
    if (pid == 0) {
        sim_dp_init();
        fn();
        exit(0);
    }
    int status = 0;
    assert(waitpid(pid, &status, 0) == pid);
    if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
        fprintf(stderr, "FAIL: %s (status=%d)\n", name, status);
        return 1;
    }
    return 0;
}

int main(void)
{
    int failed = 0;
    failed += run_case("null_fg_wheel0", test_null_fg_wheel0);
    failed += run_case("null_fg_wheel1_collapse", test_null_fg_wheel1_collapse);
    failed += run_case("mid_sweep_rearm", test_mid_sweep_rearm);
    failed += run_case("wheel0_boundary", test_wheel0_boundary);
    failed += run_case("link_next_cleared", test_link_next_cleared);
    failed += run_case("long_delay_and_maxrtx", test_long_delay_and_maxrtx);
    return failed ? 1 : 0;
}
