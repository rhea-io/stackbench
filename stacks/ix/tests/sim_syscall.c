/*
 * Copyright (c) 2025-2026 Minhu Wang
 * SPDX-License-Identifier: MIT
 *
 * SIMULATED: the production batched-syscall dispatch and kern_sys_bpoll().
 * Only the EAL thread registration and dataplane boot are left out.
 */
#define kern_sys_register_thread sim_eal_register_thread
#define kern_sys_init_ix sim_eal_init_ix
#include "../dp/core/syscall.c"

/* The checks of the tests stay on where the code under test has no assertions. */
#undef NDEBUG
#include <assert.h>
#undef kern_sys_register_thread
#undef kern_sys_init_ix

/* Every KSYS number has its handler; KSYS_TCP_SHUTDOWN comes last. */
_Static_assert(sizeof(bsys_tbl) / sizeof(bsys_tbl[0]) == KSYS_NR,
	       "bsys_tbl must cover every KSYS number");

void kern_sys_register_thread(void)
{
}

void kern_sys_init_ix(int argc, char *argv[])
{
	abort();
}

int init_main(int argc, char *argv[])
{
	abort();
}
