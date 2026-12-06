/*
 * test_hooks.h - counters only the SIMULATED tests read (stacks/ix/tests).
 *
 * The test build defines IX_TEST_HOOKS and the harness defines
 * ix_test_counts. Without it, as in every IX build, IX_TEST_COUNT() is
 * ((void) 0): no code. It is an expression, so it also stands as a for
 * loop's first clause.
 */

#pragma once

#ifdef IX_TEST_HOOKS

struct ix_test_counts {
	unsigned long ooseq_walk;	/* ooseq nodes visited to insert a segment */
	unsigned long unacked_walk;	/* unacked nodes tcp_output() visited to find the last */
};

extern struct ix_test_counts ix_test_counts;

#define IX_TEST_COUNT(field) ((void) ix_test_counts.field++)

#else

#define IX_TEST_COUNT(field) ((void) 0)

#endif
