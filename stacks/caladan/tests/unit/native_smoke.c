/* Actual native runtime; device grants and NIC handoff are simulated. */
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <runtime/runtime.h>
#include <runtime/poll.h>
#include <runtime/timer.h>
#include "../../runtime/defs.h"

#define CHECK(c) do { if (!(c)) { \
 fprintf(stderr, "native check failed: %s\n", #c); abort(); \
} } while (0)
extern void mock_verify_tcp_boundary(void);
extern void mock_verify_tcp_close(void);
extern void mock_verify_grants(void);
extern void mock_hold_grants(bool hold);
static unsigned int completed, parked_wakes;

static void wake(unsigned long arg)
{
	poll_trigger_t *t = (void *)arg;
	spin_lock_np(&t->waiter->lock);
	if (t->waiter->waiting_th)
		__atomic_add_fetch(&parked_wakes, 1, __ATOMIC_RELAXED);
	spin_unlock_np(&t->waiter->lock);
	poll_trigger(t->waiter, t);
}

static void task(void *arg)
{
	poll_waiter_t w;
	poll_trigger_t t;
	struct timer_entry timer;
	unsigned long id = (unsigned long)arg;
	set_uthread_specific(id);
	poll_init(&w);
	poll_trigger_init(&t);
	poll_arm(&w, &t, id);
	timer_init(&timer, wake, (unsigned long)&t);
	/* One persistent trigger must work repeatedly, including after parking. */
	for (unsigned int i = 0; i < 8; i++) {
		thread_yield();
		timer_start(&timer, microtime() + 1000);
		CHECK(poll_wait(&w) == id);
		timer_finish(&timer);
		CHECK(get_uthread_specific() == id);
		CHECK(!t.triggered);
	}
	/* Coalescing and disarming an unconsumed event retain their semantics. */
	poll_trigger(&w, &t);
	poll_trigger(&w, &t);
	CHECK(poll_wait(&w) == id);
	CHECK(list_empty(&w.triggered));
	poll_trigger(&w, &t);
	poll_disarm(&t);
	CHECK(list_empty(&w.triggered));
	__atomic_add_fetch(&completed, 1, __ATOMIC_RELEASE);
}

static void main_task(void *unused)
{
	CHECK(runtime_max_cores() == 2);
	while (runtime_active_cores() != 2)
		thread_yield();
	/* Cede via the real signal handler. The mock withholds this kthread's
	 * next grant until the other native scheduler steals and resumes us.
	 * No test code changes runqueues or the current green thread. */
	unsigned int before = get_current_affinity();
	mock_hold_grants(true);
	preempt_disable();
	struct kthread *k = myk();
	store_release(&k->q_ptrs->cede_gen, k->q_ptrs->curr_grant_gen);
	CHECK(raise(SIGUSR1) == 0);
	preempt_enable();
	CHECK(get_current_affinity() != before);
	mock_hold_grants(false);
	mock_verify_grants();
	puts("native signal cede + green-thread migration: PASS");

	for (unsigned long i = 1; i <= 64; i++)
		CHECK(thread_spawn(task, (void *)i) == 0);
	while (__atomic_load_n(&completed, __ATOMIC_ACQUIRE) != 64)
		thread_yield();
	CHECK(__atomic_load_n(&parked_wakes, __ATOMIC_RELAXED) > 0);
	puts("native 64 tasks / 2 kthreads, yields, timer parking, reusable poll: PASS");
	mock_verify_tcp_boundary();
	mock_verify_tcp_close();
	puts("native TCP segmentation/readiness: PASS (synthetic sockets, mocked IP handoff)");
	puts("native runtime: PASS (mock IOKernel/KSCHED; NOT a live-network test)");
}
int main(int argc, char **argv)
{
	if (argc != 2)
		return 2;
	int ret = runtime_init(argv[1], main_task, NULL);
	fprintf(stderr, "native runtime unexpectedly returned: %d\n", ret);
	return 1;
}
