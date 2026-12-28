/*
 * Copyright (c) 2025-2026 Minhu Wang
 * SPDX-License-Identifier: MIT
 *
 * SIMULATED: the production timer wheel on a manual microsecond clock.
 */
#include <stdint.h>

#include <asm/cpu.h>
#include <ix/cpu.h>
#include <ix/ethfg.h>
#include <ix/kstats.h>
#include <ix/log.h>
#include <ix/timer.h>

#include "sim.h"

static uint64_t sim_clock_us = 1000000;

#define rdtsc() sim_clock_us
#include "../dp/core/timer.c"
#undef rdtsc

/* The checks of the tests stay on where the code under test has no assertions. */
#undef NDEBUG
#include <assert.h>

uint64_t sim_now(void)
{
	return sim_clock_us;
}

void sim_advance_us(uint64_t us)
{
	sim_clock_us += us;
}

void sim_timer_init(void)
{
	cycles_per_us = 1;
	assert(timer_init_cpu() == 0);
}
