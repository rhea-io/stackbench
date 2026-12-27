/* Copyright (c) 2025-2026 Minhu Wang. SPDX-License-Identifier: MIT */
/*
 * SIMULATED poll_wait() trigger re-arm test: compiles runtime/poll.c against
 * minimal per-thread and parking test doubles (no IOKernel, ksched, or NIC).
 *
 * Build & run:
 *   gcc -std=gnu11 -O1 -g -Wall -D_GNU_SOURCE -DDEBUG \
 *     -m64 -mxsavec -mxsave -mfsgsbase -mssse3 \
 *     -Istacks/caladan/inc \
 *     stacks/caladan/runtime/poll.c stacks/caladan/base/list.c \
 *     stacks/caladan/tests/sim/poll_rearm.c -o poll_rearm && ./poll_rearm
 */

#include <asm/prctl.h>
#include <setjmp.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/syscall.h>
#include <unistd.h>

#include <base/list.h>
#include <runtime/poll.h>
#include <runtime/preempt.h>
#include <runtime/thread.h>

/* Minimal per-thread globals accessed via GS base 0. */
static thread_t fake_th;
DEFINE_PERTHREAD(thread_t *, __self) = &fake_th;
DEFINE_PERTHREAD_ALIAS(thread_t *const, __self, __const_self);
DEFINE_PERTHREAD(unsigned int, preempt_cnt) = PREEMPT_NOT_PENDING;

static jmp_buf park_env;
static int park_calls;
static int ready_calls;
static thread_t *last_ready;
static poll_waiter_t *wakeup_w;
static poll_trigger_t *wakeup_t;
static int failures;

void preempt(void)
{
}

void logk(int level, const char *fmt, ...)
{
	(void)level;
	(void)fmt;
}

void init_shutdown(int status)
{
	exit(status);
}

void logk_bug(bool fatal, const char *expr, const char *file, int line,
	      const char *func)
{
	fprintf(stderr, "FAIL: unexpected %s(%s) at %s:%d (%s)\n",
		fatal ? "BUG_ON" : "WARN_ON", expr, file, line, func);
	failures++;
	if (fatal)
		exit(1);
}

void thread_ready(thread_t *th)
{
	ready_calls++;
	last_ready = th;
}

void thread_park_and_unlock_np(spinlock_t *l)
{
	spin_unlock_np(l);
	park_calls++;
	if (wakeup_w && wakeup_t) {
		poll_waiter_t *w = wakeup_w;
		poll_trigger_t *t = wakeup_t;
		wakeup_w = NULL;
		wakeup_t = NULL;
		poll_trigger(w, t);
		return;
	}
	longjmp(park_env, 1);
}

static void fail(const char *msg)
{
	fprintf(stderr, "FAIL: %s\n", msg);
	failures++;
}

static void test_rearm_after_poll_wait(void)
{
	poll_waiter_t w;
	poll_trigger_t t;
	unsigned long data;

	park_calls = 0;
	wakeup_w = NULL;
	wakeup_t = NULL;

	poll_init(&w);
	poll_trigger_init(&t);
	poll_arm(&w, &t, 0x111);

	poll_trigger(&w, &t);
	if (setjmp(park_env) != 0) {
		fail("first poll_wait() parked despite fired trigger");
		return;
	}
	data = poll_wait(&w);
	if (data != 0x111) {
		fail("first poll_wait() returned wrong trigger data");
		return;
	}

	if (t.triggered) {
		fail("poll_wait() left t->triggered set after popping trigger "
		     "(next poll_trigger() is ignored and poll_disarm() would double-unlink)");
	}

	poll_trigger(&w, &t);
	if (setjmp(park_env) != 0) {
		fail("second poll_wait() parked forever: poll_trigger() did not "
		     "re-enqueue trigger after first poll_wait()");
		return;
	}
	data = poll_wait(&w);
	if (data != 0x111 || park_calls != 0) {
		fail("second poll_wait() did not return re-armed trigger immediately");
		return;
	}

	if (!t.triggered) {
		poll_disarm(&t);
		if (t.waiter != NULL || !list_empty(&w.triggered))
			fail("poll_disarm() after poll_wait() left inconsistent state");
	}
}

static void test_blocking_wait_twice(void)
{
	poll_waiter_t w;
	poll_trigger_t t;
	unsigned long data;
	int round;

	park_calls = 0;
	ready_calls = 0;
	last_ready = NULL;

	poll_init(&w);
	poll_trigger_init(&t);
	poll_arm(&w, &t, 0x222);

	for (round = 1; round <= 2; round++) {
		wakeup_w = &w;
		wakeup_t = &t;
		if (setjmp(park_env) != 0) {
			fprintf(stderr,
				"FAIL: blocking poll_wait() round %d parked forever "
				"because trigger stayed marked triggered\n",
				round);
			failures++;
			return;
		}
		data = poll_wait(&w);
		if (data != 0x222 || ready_calls != round || last_ready != &fake_th) {
			fprintf(stderr,
				"FAIL: blocking poll_wait() round %d bad wakeup "
				"(data=0x%lx ready=%d)\n",
				round, data, ready_calls);
			failures++;
			return;
		}
	}

	if (!t.triggered) {
		poll_disarm(&t);
		if (t.waiter != NULL || !list_empty(&w.triggered))
			fail("poll_disarm() after blocking poll_wait() failed");
	}
}

int main(void)
{
	if (syscall(SYS_arch_prctl, ARCH_SET_GS, 0) != 0) {
		perror("arch_prctl(ARCH_SET_GS, 0)");
		return 1;
	}

	test_rearm_after_poll_wait();
	test_blocking_wait_twice();

	if (failures) {
		fprintf(stderr, "FAIL: %d poll_wait() re-arm check(s) failed\n",
			failures);
		return 1;
	}

	printf("SIMULATED: all Caladan poll_wait() re-arm cases passed\n");
	return 0;
}
