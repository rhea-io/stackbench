CMAKE_MINIMUM_REQUIRED(VERSION 3.15)
PROJECT(tas LANGUAGES C)

list(APPEND CMAKE_MODULE_PATH "${CMAKE_CURRENT_LIST_DIR}/cmake")

option(PROFILING "enable global profiling mode" OFF)
option(TAS_TESTS "build hardware-free simulation tests (run with ctest)" OFF)
option(TRACEPOINT "enable tracing" OFF)
option(USEFUL_CPU "print the cycles of tas-dp's loop rounds that handled something" OFF)
set(SANITIZER "" CACHE STRING "enable sanitizer (address, thread, or empty for none)")
set_property(CACHE SANITIZER PROPERTY STRINGS "" "address" "thread")

set(CMAKE_PREFIX_PATH ${CMAKE_PREFIX_PATH} ${CMAKE_CURRENT_BINARY_DIR}/deps/deps)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

find_package(PkgConfig REQUIRED)
set(ENV{PKG_CONFIG_PATH} "${CMAKE_BINARY_DIR}/deps/deps/lib/x86_64-linux-gnu/pkgconfig:$ENV{PKG_CONFIG_PATH}")
set(ENV{PKG_CONFIG_PATH} "${CMAKE_CURRENT_BINARY_DIR}/deps/cmake/dpdk/dpdk/lib64/pkgconfig:$ENV{PKG_CONFIG_PATH}")
set(ENV{PKG_CONFIG_PATH} "${CMAKE_CURRENT_BINARY_DIR}/deps/cmake/dpdk/dpdk/lib/pkgconfig:$ENV{PKG_CONFIG_PATH}")
set(ENV{PKG_CONFIG_PATH} "${CMAKE_CURRENT_BINARY_DIR}/deps/cmake/dpdk/dpdk/lib/x86_64-linux-gnu/pkgconfig:$ENV{PKG_CONFIG_PATH}")

pkg_check_modules(DPDK REQUIRED IMPORTED_TARGET libdpdk)

include(GNUInstallDirs)

configure_file(${CMAKE_CURRENT_LIST_DIR}/cmake/TASConfig.cmake.in TASConfig.cmake @ONLY)
install(FILES "${CMAKE_CURRENT_BINARY_DIR}/TASConfig.cmake"
    DESTINATION ${CMAKE_INSTALL_FULL_LIBDIR}/tas
)

find_package(Threads REQUIRED)
find_package(hugetlbfs REQUIRED)

if (TRACEPOINT)
    find_package(LTTngUST REQUIRED)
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
