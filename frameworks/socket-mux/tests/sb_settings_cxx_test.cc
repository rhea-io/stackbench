/* Copyright (c) 2025-2026 Minhu Wang. SPDX-License-Identifier: MIT */
#include "sb_settings.h"
#include <cassert>

int main() {
    uint64_t val = sb_setting_u64("SB_SET_CXX_TEST_UNSET", 212992, 212992, 425984);
    assert(val == 212992);
    sb_setting_print("cxx_test", val);
    return 0;
}
