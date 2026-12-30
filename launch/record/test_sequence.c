/* Copyright (c) 2025-2026 Minhu Wang. SPDX-License-Identifier: MIT */
#undef NDEBUG
#include <assert.h>
#include <limits.h>
#include "linux_record.h"

_Static_assert(sizeof(struct lr_connection) == 32, "connection slot size");

int main(void)
{
	struct lr_connection c = {0};
	assert(!lr_in_order(&c, 0));
	lr_advance(&c, 8);
	assert(lr_in_order(&c, 8));

	/* End at zero, then receive a duplicate from before the wrap. */
	c = (struct lr_connection){0};
	lr_advance(&c, UINT_MAX - 7);
	assert(lr_in_order(&c, UINT_MAX - 7));
	lr_advance(&c, c.highest + 8);
	assert(lr_in_order(&c, 0));
	lr_advance(&c, UINT_MAX - 3);
	assert(lr_in_order(&c, 0));

	/* Fill an eight-word ring exactly, then lose a short or a long entry. */
	for (unsigned int words = 1; words <= 3; words += 2) {
		unsigned int end = c.highest;
		assert(lr_frame_fits(&c, 8, 7));
		assert(lr_in_order(&c, end));
		assert(!lr_frame_fits(&c, 8 + words, 7));
		assert(!lr_in_order(&c, end));
		assert(lr_frame_fits(&c, 3, 7));
		lr_advance(&c, end - 1);
		assert(lr_in_order(&c, end - 1));
	}
	return 0;
}
