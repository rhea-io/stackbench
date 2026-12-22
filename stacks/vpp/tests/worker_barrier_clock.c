/*
 * Regression test for a worker's clock across a barrier: it, and the TCP
 * timestamp (TSval) made from it, must not step back (RFC 7323 5.4: a peer
 * discards segments whose TSval is older than the last one it saw).
 *
 * Main and worker estimate the CPU counter's rate separately
 * (clib_time_init), so their clocks drift apart; at the end of a barrier the
 * worker takes main's time. Upstream FD.io VPP 5c19169 stops that from moving
 * a fast worker back. Its own test (src/plugins/unittest/time_test.c) needs a
 * running VPP with workers and a plugin this build does not include.
 *
 * SIMULATED: this tree's vlib_worker_thread_barrier_check (vlib/threads.h)
 * and tcp_set_time_now run in one thread, as worker 1. The clocks are set to
 * a given count and rate, and from there follow the CPU's counter for the
 * microseconds a check takes. The check's own "enter" callback, called after
 * it has read the time and before it waits, plays main's
 * vlib_worker_thread_barrier_release. No VPP process, privileges, hugepages
 * or NIC are needed.
 */

#include <stdio.h>
#include <vlib/vlib.h>
#include <vnet/tcp/tcp.h>
#include <vnet/tcp/tcp_inlines.h>

/* The counter's true rate */
#define SIM_HZ 2.4e9

static int failures, checks;

#define CHECK(_cond, _fmt, _args...)                                          \
  do                                                                          \
    {                                                                         \
      checks++;                                                               \
      if (!(_cond))                                                           \
	{                                                                     \
	  failures++;                                                         \
	  printf ("    FAIL line %d: " _fmt "\n", __LINE__, ##_args);         \
	}                                                                     \
    }                                                                         \
  while (0)

static vlib_main_t sim_main, sim_worker;
static tcp_worker_ctx_t sim_tcp;
static volatile u32 wait_at_barrier, workers_at_barrier, node_reforks_required;

/* A clock at 0 whose estimate makes it run fast by _err (slow if negative).
 * It never verifies its rate during the test. */
static void
sim_clock_init (vlib_main_t *vm, f64 err)
{
  clib_time_t *c = &vm->clib_time;

  clib_memset (c, 0, sizeof (*c));
  c->clocks_per_second = SIM_HZ / (1 + err);
  c->seconds_per_clock = 1 / c->clocks_per_second;
  c->last_cpu_time = c->last_verify_cpu_time = clib_cpu_time_now ();
  c->log2_clocks_per_frequency_verify = 63;
  vm->time_offset = 0;
}

/* _seconds of true time pass */
static void
sim_clock_advance (vlib_main_t *vm, f64 seconds)
{
  vm->clib_time.total_cpu_time += seconds * SIM_HZ;
}

static f64
sim_time_now (vlib_main_t *vm)
{
  clib_thread_index_t thread_index = os_get_thread_index ();
  f64 now;

  os_set_thread_index (vm->thread_index);
  now = vlib_time_now (vm);
  os_set_thread_index (thread_index);
  return now;
}

/* What session dispatch does before it sends */
static u32
sim_tsval (void)
{
  tcp_set_time_now (&sim_tcp, sim_time_now (&sim_worker));
  return sim_tcp.time_tstamp;
}

static void
sim_main_releases (vlib_main_t *vm, u64 t, int leave)
{
  if (leave)
    return;
  sim_main.time_last_barrier_release = sim_time_now (&sim_main);
  wait_at_barrier = 0;
}

static void
sim_barrier (void)
{
  wait_at_barrier = 1;
  vlib_worker_thread_barrier_check ();
  CHECK (!wait_at_barrier && !workers_at_barrier, "barrier not passed");
}

static void
sim_init (void)
{
  void (**callbacks) (vlib_main_t *, u64, int) = 0;

  sim_main.thread_index = 0;
  sim_worker.thread_index = 1;
  vec_add1 (vlib_global_main.vlib_mains, &sim_main);
  vec_add1 (vlib_global_main.vlib_mains, &sim_worker);

  vec_validate_aligned (vlib_worker_threads, 1, CLIB_CACHE_LINE_BYTES);
  vlib_worker_threads->wait_at_barrier = &wait_at_barrier;
  vlib_worker_threads->workers_at_barrier = &workers_at_barrier;
  vlib_worker_threads->node_reforks_required = &node_reforks_required;

  vec_add1 (callbacks, sim_main_releases);
  sim_worker.barrier_perf_callbacks = callbacks;
  os_set_thread_index (sim_worker.thread_index);
}

/* A worker 1e-4 fast is 2.85 ms ahead after 28.5 s */
static void
test_fast_worker (void)
{
  f64 before, after, lead;
  u32 tsval_before, tsval_after;

  printf ("a fast worker's clock does not step back at a barrier\n");
  sim_clock_init (&sim_main, 0);
  sim_clock_init (&sim_worker, 1e-4);
  sim_clock_advance (&sim_main, 28.5);
  sim_clock_advance (&sim_worker, 28.5);

  before = sim_time_now (&sim_worker);
  tsval_before = sim_tsval ();
  sim_barrier ();
  after = sim_time_now (&sim_worker);
  tsval_after = sim_tsval ();
  CHECK (after >= before, "time stepped back by %.3f ms",
	 (before - after) * 1e3);
  CHECK ((i32) (tsval_after - tsval_before) >= 0, "TSval went from %u to %u",
	 tsval_before, tsval_after);

  /* Its lead is not kept: once main is past it, it takes main's time */
  sim_clock_advance (&sim_main, 10e-3);
  sim_barrier ();
  lead = sim_worker.time_last_barrier_release -
	 sim_main.time_last_barrier_release;
  CHECK (lead >= 0 && lead < 1e-3, "%.3f ms from main's time", lead * 1e3);
}

/* As in a run: a barrier every 3 s, the worker ahead at each */
static void
test_fast_worker_many_barriers (void)
{
  u32 tsval, last = 0;
  int i, back = 0;

  printf ("nor at any of many barriers\n");
  sim_clock_init (&sim_main, 0);
  sim_clock_init (&sim_worker, 1e-3);
  for (i = 0; i < 100; i++)
    {
      sim_clock_advance (&sim_main, 3);
      sim_clock_advance (&sim_worker, 3);
      tsval = sim_tsval ();
      back += (i32) (tsval - last) < 0;
      last = tsval;
      sim_barrier ();
      tsval = sim_tsval ();
      back += (i32) (tsval - last) < 0;
      last = tsval;
    }
  CHECK (!back, "TSval went back %d times", back);
}

/* The barrier still sets a slow worker's clock to main's */
static void
test_slow_worker (void)
{
  f64 lead;

  printf ("a slow worker still takes main's time\n");
  sim_clock_init (&sim_main, 0);
  sim_clock_init (&sim_worker, -1e-4);
  sim_clock_advance (&sim_main, 28.5);
  sim_clock_advance (&sim_worker, 28.5);
  sim_barrier ();
  lead = sim_worker.time_last_barrier_release -
	 sim_main.time_last_barrier_release;
  CHECK (lead >= 0 && lead < 1e-3, "%.3f ms from main's time", lead * 1e3);
}

int
main (void)
{
  clib_mem_init (0, 64 << 20);
  sim_init ();

  test_fast_worker ();
  test_fast_worker_many_barriers ();
  test_slow_worker ();

  printf ("%d/%d checks passed\n", checks - failures, checks);
  return failures ? 1 : 0;
}
