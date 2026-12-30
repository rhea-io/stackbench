/* Copyright (c) 2025-2026 Minhu Wang. SPDX-License-Identifier: MIT */
#define main recorder_main
#include "linux_record.c"
#undef main
#undef NDEBUG
#include <assert.h>

int main(void)
{
	for (int stride = 4; stride <= 8; stride += 4) {
		struct btf *btf = btf__new_empty();
		assert(btf);
		int counter = btf__add_int(btf, stride == 4 ? "unsigned int" : "unsigned long", stride, 0);
		int array = btf__add_array(btf, counter, counter, LR_SOFTIRQS);
		int stat = btf__add_struct(btf, "kernel_stat", 8 + stride * LR_SOFTIRQS);
		assert(counter > 0 && array > 0 && stat > 0);
		assert(!btf__add_field(btf, "softirqs", array, 64, 0));
		assert(btf__add_var(btf, "kstat", BTF_VAR_GLOBAL_ALLOCATED, stat) > 0);
		assert(softirqs_match(btf) == (stride == 4));
		btf__free(btf);
	}
}
