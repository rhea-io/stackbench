# Copyright (c) 2025-2026 Minhu Wang
# SPDX-License-Identifier: MIT

cmake_minimum_required(VERSION 3.15)
project(mtcp LANGUAGES C)

list(APPEND CMAKE_MODULE_PATH "${CMAKE_CURRENT_LIST_DIR}/cmake")

option(NETSTACKBENCH_FIXED "Enable StackBench repairs and 32 MiB window scale" OFF)
option(PROFILING "Enable global profiling mode" OFF)
set(SB_ROUNDS_DIR "" CACHE PATH "Directory of sb_rounds.c and sb_rounds.h to stamp receive bursts (empty for none)")
set(SANITIZER "" CACHE STRING "Enable sanitizer (address, thread, or empty for none)")
set_property(CACHE SANITIZER PROPERTY STRINGS "" "address" "thread")

set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

find_package(PkgConfig REQUIRED)
pkg_check_modules(DPDK REQUIRED IMPORTED_TARGET libdpdk)
find_package(GMP REQUIRED)
find_package(Threads REQUIRED)

include(GNUInstallDirs)

configure_file(${CMAKE_CURRENT_LIST_DIR}/cmake/MTCPConfig.cmake.in MTCPConfig.cmake @ONLY)
install(FILES
    "${CMAKE_CURRENT_BINARY_DIR}/MTCPConfig.cmake"
    "${CMAKE_CURRENT_LIST_DIR}/cmake/FindGMP.cmake"
    DESTINATION ${CMAKE_INSTALL_FULL_LIBDIR}/mtcp
)

if (PROFILING)
    set(PROFILING_FLAGS
        -g
        -fno-omit-frame-pointer
        -fno-optimize-sibling-calls
        "$<$<C_COMPILER_ID:GNU>:-fno-shrink-wrap>"
    )
endif()

if (NOT SANITIZER STREQUAL "")
    set(SANITIZER_FLAGS
        -fsanitize=${SANITIZER}
        -fno-omit-frame-pointer
    )
endif()

add_subdirectory(mtcp/src)
