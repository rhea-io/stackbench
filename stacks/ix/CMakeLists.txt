# Copyright (c) 2025-2026 Minhu Wang
# SPDX-License-Identifier: MIT

cmake_minimum_required(VERSION 3.15)
project(ix LANGUAGES C)

message(STATUS "C Compiler: ${CMAKE_C_COMPILER}")
message(STATUS "C Compiler ID: ${CMAKE_C_COMPILER_ID}")

list(APPEND CMAKE_MODULE_PATH "${CMAKE_CURRENT_LIST_DIR}/cmake")

option(NETSTACKBENCH_FIXED "enable StackBench IX repairs and 32 MiB buffers" OFF)
set(SANITIZER "" CACHE STRING "enable sanitizer (address, thread, or empty for none)")
set_property(CACHE SANITIZER PROPERTY STRINGS "" "address" "thread")

set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

find_package(PkgConfig REQUIRED)
pkg_check_modules(DPDK REQUIRED IMPORTED_TARGET libdpdk)

include(GNUInstallDirs)

configure_file(${CMAKE_CURRENT_LIST_DIR}/cmake/IXConfig.cmake.in IXConfig.cmake @ONLY)
install(FILES "${CMAKE_CURRENT_BINARY_DIR}/IXConfig.cmake"
    DESTINATION ${CMAKE_INSTALL_FULL_LIBDIR}/ix
)

find_package(Threads REQUIRED)

if (NOT SANITIZER STREQUAL "")
    set(SANITIZER_FLAGS
        -fsanitize=${SANITIZER}
        -fno-omit-frame-pointer
    )
    message(STATUS "Sanitizer enabled: ${SANITIZER}")
endif()

add_subdirectory(dp)
add_subdirectory(libix)
add_subdirectory(sockets)
