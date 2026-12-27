/* Copyright (c) 2025-2026 Minhu Wang. SPDX-License-Identifier: MIT
 * useful_cpu.h - the useful CPU time of the kthreads (deps/useful-cpu)
 *
 * A kthread has one account for all that runs on it. A round ends when the
 * application's event poll returns and, while nothing is runnable, after each
 * pass of the scheduler's search for work. It was useful if in it the poll
 * returned events, a packet was received or sent, the application read data,
 * accepted or closed a connection, or RCU freed objects. Time parked in the
 * kernel is idle.
 */

#pragma once

#ifdef STACKBENCH_USEFUL_CPU

/**
 * useful_cpu_poll_done - ends a round: the application's event poll returns
 * @nr_events: the number of events it returns
 */
extern void useful_cpu_poll_done(int nr_events);

/**
 * useful_cpu_report - prints the kthreads' accounts to stderr
 *
 * Must be called from a uthread.
 */
extern void useful_cpu_report(void);

#endif
