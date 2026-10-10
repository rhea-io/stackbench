cmake_minimum_required(VERSION 3.20)
project(spdk-userspace-nvmf-target LANGUAGES C)

set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

option(PROFILING "Enable profiling" OFF)
option(SPDK_WORKER_EXECUTION "Enable optional socket-mux reactor execution" OFF)
option(SPDK_NATIVE_EXECUTION "Enable native reactor lifecycle hooks" OFF)
option(SPDK_NATIVE_BATCH "Launch all native reactors through the batch executor" OFF)
if((SPDK_WORKER_EXECUTION AND SPDK_NATIVE_EXECUTION) OR
   (SPDK_NATIVE_BATCH AND NOT SPDK_NATIVE_EXECUTION))
    message(FATAL_ERROR "Invalid SPDK execution mode combination")
endif()
set(SANITIZER "" CACHE STRING "Sanitizer")
if(SANITIZER)
    add_compile_options(-fsanitize=${SANITIZER} -fno-omit-frame-pointer)
    add_link_options(-fsanitize=${SANITIZER})
endif()
include(CTest)

include(CMakePrintHelpers)

find_package(PkgConfig REQUIRED)
pkg_check_modules(SPDK_BDEV_MALLOC REQUIRED IMPORTED_TARGET spdk_bdev_malloc)
pkg_check_modules(SPDK_BDEV_NULL REQUIRED IMPORTED_TARGET spdk_bdev_null)
pkg_check_modules(SPDK_SOCK_POSIX REQUIRED IMPORTED_TARGET spdk_sock_posix)
pkg_check_modules(SPDK_ACCEL_IOAT REQUIRED IMPORTED_TARGET spdk_accel_ioat)
pkg_check_modules(SPDK_IOAT REQUIRED IMPORTED_TARGET spdk_ioat)

pkg_check_modules(SPDK_EVENT REQUIRED IMPORTED_TARGET spdk_event)
pkg_check_modules(SPDK_EVENT_NVMF REQUIRED IMPORTED_TARGET spdk_event_nvmf)
pkg_check_modules(SPDK_EVENT_NBD REQUIRED IMPORTED_TARGET spdk_event_nbd)

pkg_check_modules(SPDK_ENV_DPDK REQUIRED IMPORTED_TARGET spdk_env_dpdk)
pkg_check_modules(SPDK_ENV_DPDK_RPC REQUIRED IMPORTED_TARGET spdk_env_dpdk_rpc)

if (PROFILING)
    SET(PROFILING_FLAGS -g -ggdb -gdwarf -fno-omit-frame-pointer -fno-optimize-sibling-calls "$<$<C_COMPILER_ID:GNU>:-fno-shrink-wrap>")
endif()

find_package(SocketMux REQUIRED)
find_package(evalsync REQUIRED)

add_subdirectory(src)
