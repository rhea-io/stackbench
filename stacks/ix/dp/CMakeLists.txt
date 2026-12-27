# Copyright (c) 2025-2026 Minhu Wang
# SPDX-License-Identifier: MIT

set(CORE_SRC
    core/cfg.c
    core/control_plane.c
    core/cpu.c
    core/dpdk.c
    core/ethfg.c
    core/ethqueue.c
    core/init.c
    core/log.c
    core/mem.c
    core/page.c
    core/perf.c
    core/stats.c
    core/syscall.c
    core/timer.c
    core/utimer.c
    core/vm.c

    lwip/inet_chksum.c
    lwip/ip4_addr.c
    lwip/memp_min.c
    lwip/misc.c
    lwip/pbuf.c

    net/arp.c
    net/dump.c
    net/icmp.c
    net/ip.c
    net/net.c
    net/tcp_api.c
    net/tcp_in.c
    net/tcp_out.c
    net/tcp.c
    net/udp.c
)

add_library(ix_kernel
    ${CORE_SRC}
)

set(WARNING_DISABLE_FLAGS
    -Wno-address-of-packed-member
    -Wno-deprecated-declarations
)

set(COMPILER_OPTIONS
    ${DPDK_STATIC_CFLAGS}
    ${SANITIZER_FLAGS}
    ${WARNING_DISABLE_FLAGS}
    -fno-dwarf2-cfi-asm
    -fno-asynchronous-unwind-tables
    -mno-red-zone
)

target_compile_options(ix_kernel PUBLIC
    ${COMPILER_OPTIONS}
)

target_link_options(ix_kernel PUBLIC
    -no-pie
    -T $<BUILD_INTERFACE:${CMAKE_CURRENT_LIST_DIR}/ix.ld>$<INSTALL_INTERFACE:${CMAKE_INSTALL_FULL_DATADIR}/ix.ld>
    ${SANITIZER_FLAGS}
)

install(FILES ${CMAKE_CURRENT_LIST_DIR}/ix.ld DESTINATION ${CMAKE_INSTALL_FULL_DATADIR})

target_compile_definitions(ix_kernel PRIVATE
    __KERNEL__
    NO_DUNE
)

if (NETSTACKBENCH_FIXED)
    target_compile_definitions(ix_kernel PUBLIC
        NETSTACKBENCH_FIXED
    )
endif()

target_include_directories(ix_kernel PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/../inc
    ${CMAKE_CURRENT_SOURCE_DIR}/../inc/lwip
    ${CMAKE_CURRENT_SOURCE_DIR}/../inc/lwip/ipv4
    ${CMAKE_CURRENT_SOURCE_DIR}/../inc/lwip/ipv6
)

target_link_libraries(ix_kernel
PRIVATE
    Threads::Threads
    config
    m
    numa
    rt
PUBLIC
    PkgConfig::DPDK
)

install(TARGETS ix_kernel EXPORT IXTargets)
