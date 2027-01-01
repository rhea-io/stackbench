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
option(SPDK_PDU_RECORD "Record the target's PDUs, with an SPDK configured --enable-pdu-record" OFF)
set(SPDK_SOCKET_MARKS "" CACHE PATH "Directory of sb_marks.h, if socket-mux records its calls with it (empty if not)")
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

# The stack's library links DPDK itself (ntcp's shim: ntcp-mux.pc names every
# DPDK library in --whole-archive). SPDK's pkg-config files name DPDK's libraries
# too (spdk_dpdklibs), which would link a second copy beside the stack's: drop
# them, and refuse a target that still names one. SPDK's virtio library and
# its virtio bdev module (spdk_bdev_modules, whole-archived with the rest) go
# too: whole-archived beside the stack's DPDK they collide with net_virtio's
# virtio_dev_stop, virtio_recv_pkts and virtio_user_dev_init, and no other SPDK
# library refers to either, so nothing binds to DPDK's functions of those names;
# the target serves a Malloc namespace, no virtio one.
option(SPDK_DPDK_FROM_STACK "Link no DPDK library of SPDK's own; the stack's library links DPDK" OFF)
if(SPDK_DPDK_FROM_STACK)
    foreach(module SPDK_BDEV_MALLOC SPDK_BDEV_NULL SPDK_SOCK_POSIX SPDK_ACCEL_IOAT SPDK_IOAT SPDK_EVENT
            SPDK_EVENT_NVMF SPDK_EVENT_NBD SPDK_ENV_DPDK SPDK_ENV_DPDK_RPC)
        get_target_property(libraries PkgConfig::${module} INTERFACE_LINK_LIBRARIES)
        list(FILTER libraries EXCLUDE REGEX "/librte_[^/]*\\.(so|a)$")
        list(FILTER libraries EXCLUDE REGEX "/libspdk_(bdev_)?virtio\\.a$")
        set_target_properties(PkgConfig::${module} PROPERTIES INTERFACE_LINK_LIBRARIES "${libraries}")
        foreach(property INTERFACE_LINK_LIBRARIES INTERFACE_LINK_OPTIONS)
            get_target_property(left PkgConfig::${module} ${property})
            if(left AND "${left}" MATCHES "rte_")
                message(FATAL_ERROR "PkgConfig::${module} still links DPDK (${property}): ${left}")
            endif()
        endforeach()
    endforeach()
endif()

if (PROFILING)
    SET(PROFILING_FLAGS -g -ggdb -gdwarf -fno-omit-frame-pointer -fno-optimize-sibling-calls "$<$<C_COMPILER_ID:GNU>:-fno-shrink-wrap>")
endif()

find_package(SocketMux REQUIRED)
find_package(evalsync REQUIRED)

add_subdirectory(src)
