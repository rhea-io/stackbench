/* Copyright (c) 2025-2026 Minhu Wang. SPDX-License-Identifier: MIT */
#ifndef SPDK_NATIVE_REACTOR_H
#define SPDK_NATIVE_REACTOR_H

#include "spdk/stdinc.h"
#include "spdk/config.h"

/* Optional native lifecycle only: no replacement of EAL identity or TLS.
 * run must gate the entire enabled-core batch before invoking any callback,
 * and join every launched owner even on failure. NULL retains EAL launching.
 * fini runs on each reactor after its SPDK threads have drained. Leave NULL
 * when the batch executor already owns backend initialization/cleanup.
 * Hooks return zero or negative errno. Install before spdk_app_start(). */
struct spdk_native_reactor_ops {
	int (*run)(unsigned count, const uint32_t *cores, int (*fn)(void *), void **args);
	int (*fini)(void);
};
#ifdef SPDK_CONFIG_NATIVE_EXECUTION
extern const struct spdk_native_reactor_ops *g_spdk_native_reactor_ops;
int spdk_native_reactor_set_ops(const struct spdk_native_reactor_ops *ops);
int spdk_native_reactor_status(void);
#else
/* Built without native execution (configure --enable-native-execution): no
 * hooks can be installed, and the reactor's hook sites fold away at compile time. */
static const struct spdk_native_reactor_ops *const g_spdk_native_reactor_ops = NULL;

static inline int
spdk_native_reactor_status(void)
{
	return 0;
}
#endif

#endif
