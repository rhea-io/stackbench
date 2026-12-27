CMAKE_MINIMUM_REQUIRED(VERSION 3.15)
PROJECT(tas LANGUAGES C)

list(APPEND CMAKE_MODULE_PATH "${CMAKE_CURRENT_LIST_DIR}/cmake")

option(PROFILING "enable global profiling mode" OFF)
option(TAS_TESTS "build hardware-free simulation tests (run with ctest)" OFF)
option(NETSTACKBENCH_FIXED "enable StackBench repairs and 32 MiB window scaling" OFF)
option(USEFUL_CPU "print the cycles of tas-dp's loop rounds that handled something" OFF)
set(SANITIZER "" CACHE STRING "enable sanitizer (address, thread, or empty for none)")
set_property(CACHE SANITIZER PROPERTY STRINGS "" "address" "thread")

set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

find_package(PkgConfig REQUIRED)
pkg_check_modules(DPDK REQUIRED IMPORTED_TARGET libdpdk)

include(GNUInstallDirs)

configure_file(${CMAKE_CURRENT_LIST_DIR}/cmake/TASConfig.cmake.in TASConfig.cmake @ONLY)
install(FILES "${CMAKE_CURRENT_BINARY_DIR}/TASConfig.cmake"
    DESTINATION ${CMAKE_INSTALL_FULL_LIBDIR}/tas
)

find_package(Threads REQUIRED)
find_package(hugetlbfs REQUIRED)

# Match authors' Makefile defaults (-std=gnu99 -O3 -g -Wall -fno-omit-frame-pointer;
# -march=native is supplied by the compiler wrapper; -Werror is omitted because
# unmodified upstream code emits newer GCC/glibc/DPDK warnings).
# Compile with -O3 -fno-omit-frame-pointer in every build and keep assertions
# off (-DNDEBUG) as in a normal release build; all upstream assert() calls were
# audited and hold no side-effecting work.
set(TAS_COMMON_CFLAGS
    -std=gnu99
    -Wall
    -O3
    -fno-omit-frame-pointer
    -DNDEBUG
)
if (NOT CMAKE_BUILD_TYPE)
    list(APPEND TAS_COMMON_CFLAGS -g)
endif()
add_compile_options(${TAS_COMMON_CFLAGS})

if (NETSTACKBENCH_FIXED)
    add_compile_definitions(NETSTACKBENCH_FIXED=1)
endif()

if (PROFILING)
    set(PROFILING_FLAGS
        -g
        -gdwarf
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
    message(STATUS "Sanitizer enabled: ${SANITIZER}")
endif()

add_subdirectory(lib)
add_subdirectory(tas)

if (TAS_TESTS)
    enable_testing()
    add_subdirectory(tests)
endif()
