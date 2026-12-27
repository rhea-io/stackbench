# Copyright (c) 2025-2026 Minhu Wang
# SPDX-License-Identifier: MIT

add_library(ix STATIC
    ixev_timer.c
    ixev.c
    main.c
    mem.c
    mempool.c
)

target_compile_definitions(ix PRIVATE
    NO_DUNE
)

target_include_directories(ix PUBLIC
    ${CMAKE_CURRENT_LIST_DIR}
    ${CMAKE_CURRENT_SOURCE_DIR}/../inc
)
