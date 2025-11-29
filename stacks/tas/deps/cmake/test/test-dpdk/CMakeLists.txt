cmake_minimum_required(VERSION 3.15)

project(dpdk-test LANGUAGES C)

if (NOT EXISTS ${CMAKE_CURRENT_BINARY_DIR}/deps)
    file(MAKE_DIRECTORY ${CMAKE_CURRENT_BINARY_DIR}/deps)
endif()

execute_process(
    COMMAND ${CMAKE_COMMAND} ${CMAKE_CURRENT_SOURCE_DIR}/deps -DCMAKE_BUILD_TYPE=${CMAKE_BUILD_TYPE} -DPROFILING=${PROFILING} -DDPDK_SOURCE=${DPDK_SOURCE}
    WORKING_DIRECTORY ${CMAKE_CURRENT_BINARY_DIR}/deps
)

execute_process(
    COMMAND ${CMAKE_COMMAND} --build . -j
    WORKING_DIRECTORY ${CMAKE_CURRENT_BINARY_DIR}/deps
)

set(CMAKE_PREFIX_PATH ${CMAKE_PREFIX_PATH} ${CMAKE_CURRENT_BINARY_DIR}/deps/deps)

find_package(PkgConfig REQUIRED)
set(ENV{PKG_CONFIG_PATH} "${CMAKE_BINARY_DIR}/deps/deps/lib/x86_64-linux-gnu/pkgconfig:ENV{PKG_CONFIG_PATH}")
set(ENV{PKG_CONFIG_PATH} "${CMAKE_CURRENT_BINARY_DIR}/deps/cmake/dpdk/dpdk/lib64/pkgconfig:ENV{PKG_CONFIG_PATH}")

pkg_check_modules(DPDK REQUIRED IMPORTED_TARGET libdpdk)

include(CMakePrintHelpers)

add_executable(hello-dpdk
    main.c
)

target_link_libraries(hello-dpdk
    PkgConfig::DPDK
)
