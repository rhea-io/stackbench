/* Copyright (c) 2025-2026 Minhu Wang. SPDX-License-Identifier: MIT */
#include "spdk/worker.h"

const struct spdk_worker_ops *g_spdk_worker_ops;

int
spdk_worker_set_ops(const struct spdk_worker_ops *ops)
{
	if (g_spdk_worker_ops) {
		return -EBUSY;
	}
	if (!ops || !ops->run || !ops->current_core || !ops->local ||
	    !ops->active || !ops->yield || !ops->critical_enter || !ops->critical_exit) {
		return -EINVAL;
	}
	g_spdk_worker_ops = ops;
	return 0;
}

