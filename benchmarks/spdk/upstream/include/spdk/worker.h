/* Copyright (c) 2025-2026 Minhu Wang. SPDX-License-Identifier: MIT */
#ifndef SPDK_WORKER_H
#define SPDK_WORKER_H

#include "spdk/stdinc.h"
#include "spdk/config.h"

#ifdef __cplusplus
extern "C" {
#endif

/* Optional poll-mode executor. Install once, before spdk_app_start().
 * run() must execute every callback, including the main reactor, and join
 * before returning. local() returns NULL outside managed workers. */
struct spdk_worker_ops {
	int (*run)(unsigned count, const uint32_t *cores, int (*fn)(void *), void **args);
	uint32_t (*current_core)(void);
	void *(*local)(const void *key, size_t size);
	bool (*active)(void);
	void (*yield)(void);
	int (*critical_enter)(void);
	void (*critical_exit)(int token);
};

#ifdef SPDK_CONFIG_WORKER_EXECUTION
extern const struct spdk_worker_ops *g_spdk_worker_ops;
int spdk_worker_set_ops(const struct spdk_worker_ops *ops);
#else
/* Built without worker execution (configure --enable-worker-execution): no
 * executor can be installed, and every hook below folds away at compile time. */
static const struct spdk_worker_ops *const g_spdk_worker_ops = NULL;
#endif

static inline void *
spdk_worker_local(const void *key, size_t size)
{
	return g_spdk_worker_ops ? g_spdk_worker_ops->local(key, size) : NULL;
}

/* Unlike a native contended mutex, this leaves its holder schedulable.
 * Never call this with preemption disabled. No guard spans the lock body:
 * transport callbacks may park while holding a transport mutex. */
static inline int
spdk_worker_mutex_lock(pthread_mutex_t *mutex)
{
	int rc;
	if (!g_spdk_worker_ops || !g_spdk_worker_ops->active()) {
		return pthread_mutex_lock(mutex);
	}
	while ((rc = pthread_mutex_trylock(mutex)) == EBUSY) {
		g_spdk_worker_ops->yield();
	}
	return rc;
}

static inline int
spdk_worker_spin_lock(pthread_spinlock_t *lock)
{
	int rc;
	if (!g_spdk_worker_ops || !g_spdk_worker_ops->active()) {
		return pthread_spin_lock(lock);
	}
	while ((rc = pthread_spin_trylock(lock)) == EBUSY) {
		g_spdk_worker_ops->yield();
	}
	return rc;
}

static inline void
spdk_worker_critical_cleanup(int *token)
{
	if (g_spdk_worker_ops) {
		g_spdk_worker_ops->critical_exit(*token);
	}
}

/* Only for nonparking env operations and their memory-notification callees. */
#define SPDK_WORKER_CRITICAL() \
	int worker_token __attribute__((cleanup(spdk_worker_critical_cleanup))) = \
		g_spdk_worker_ops ? g_spdk_worker_ops->critical_enter() : 0

#ifdef __cplusplus
}
#endif
#endif
