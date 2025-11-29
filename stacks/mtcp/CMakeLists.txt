CMAKE_MINIMUM_REQUIRED(VERSION 3.15)
PROJECT(mtcp LANGUAGES C)

message(STATUS "C Compiler: ${CMAKE_C_COMPILER}")
message(STATUS "C Compiler ID: ${CMAKE_C_COMPILER_ID}")

list(APPEND CMAKE_MODULE_PATH "${CMAKE_CURRENT_LIST_DIR}/cmake")

option(PROFILING "enable global profiling mode" OFF)
option(TRACEPOINT "enable tracing" OFF)
option(NIX_BUILD "It's a NIX build" OFF)
set(SANITIZER "" CACHE STRING "enable sanitizer (address, thread, or empty for none)")
set_property(CACHE SANITIZER PROPERTY STRINGS "" "address" "thread")

set(DPDK_SOURCE CACHE STRING "custom DPDK path")

message(STATUS "Profiling: ${PROFILING}")

if (NOT EXISTS ${CMAKE_CURRENT_BINARY_DIR}/deps)
    file(MAKE_DIRECTORY ${CMAKE_CURRENT_BINARY_DIR}/deps)
endif()

if (NOT NIX_BUILD)
    execute_process(
        COMMAND ${CMAKE_COMMAND} ${CMAKE_CURRENT_SOURCE_DIR}/deps -DCMAKE_BUILD_TYPE=${CMAKE_BUILD_TYPE} -DPROFILING=${PROFILING} -DDPDK_SOURCE=${DPDK_SOURCE}
        WORKING_DIRECTORY ${CMAKE_CURRENT_BINARY_DIR}/deps
    )

    execute_process(
        COMMAND ${CMAKE_COMMAND} --build . -j
        WORKING_DIRECTORY ${CMAKE_CURRENT_BINARY_DIR}/deps
    )
endif()

set(CMAKE_PREFIX_PATH ${CMAKE_PREFIX_PATH} ${CMAKE_CURRENT_BINARY_DIR}/deps/deps)

set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

find_package(PkgConfig REQUIRED)
set(ENV{PKG_CONFIG_PATH} "${CMAKE_BINARY_DIR}/deps/deps/lib/x86_64-linux-gnu/pkgconfig:$ENV{PKG_CONFIG_PATH}")
set(ENV{PKG_CONFIG_PATH} "${CMAKE_CURRENT_BINARY_DIR}/deps/cmake/dpdk/dpdk/lib64/pkgconfig:$ENV{PKG_CONFIG_PATH}")
set(ENV{PKG_CONFIG_PATH} "${CMAKE_CURRENT_BINARY_DIR}/deps/cmake/dpdk/dpdk/lib/pkgconfig:$ENV{PKG_CONFIG_PATH}")
set(ENV{PKG_CONFIG_PATH} "${CMAKE_CURRENT_BINARY_DIR}/deps/cmake/dpdk/dpdk/lib/x86_64-linux-gnu/pkgconfig:$ENV{PKG_CONFIG_PATH}")
message($ENV{PKG_CONFIG_PATH})

pkg_check_modules(DPDK REQUIRED IMPORTED_TARGET libdpdk)

include(GNUInstallDirs)

if (NOT NIX_BUILD)
    install(DIRECTORY ${CMAKE_CURRENT_BINARY_DIR}/deps/cmake/dpdk/dpdk/lib/ DESTINATION ${CMAKE_INSTALL_LIBDIR})
endif()

configure_file(${CMAKE_CURRENT_LIST_DIR}/cmake/MTCPConfig.cmake.in MTCPConfig.cmake @ONLY)
install(FILES "${CMAKE_CURRENT_BINARY_DIR}/MTCPConfig.cmake"
    DESTINATION ${CMAKE_INSTALL_FULL_LIBDIR}/mtcp
)
install(FILES "${CMAKE_CURRENT_LIST_DIR}/cmake/FindGMP.cmake"
    DESTINATION ${CMAKE_INSTALL_FULL_LIBDIR}/mtcp
)

find_package(GMP REQUIRED)
find_package(Threads REQUIRED)

if (TRACEPOINT)
    find_package(LTTngUST REQUIRED)
endif()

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
    message(STATUS "Sanitizer enabled: ${SANITIZER}")
endif()

add_subdirectory(util)
add_subdirectory(mtcp)
add_subdirectory(config)
add_subdirectory(apps)
