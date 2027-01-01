# Copyright (c) 2025-2026 Minhu Wang
# SPDX-License-Identifier: MIT

add_library(mtcp STATIC
    addr_pool.c
    api.c
    arp.c
    config.c
    core.c
    cpu.c
    debug.c
    dpdk_module.c
    eth_in.c
    eth_out.c
    eventpoll.c
    fhash.c
    icmp.c
    io_module.c
    ip_in.c
    ip_out.c
    logger.c
    memory_mgt.c
    netmap_module.c
    onvm_module.c
    pipe.c
    psio_module.c
    rss.c
    socket.c
    tcp_in.c
    tcp_out.c
    tcp_rb_frag_queue.c
    tcp_ring_buffer.c
    tcp_sb_queue.c
    tcp_send_buffer.c
    tcp_stream.c
    tcp_stream_queue.c
    tcp_util.c
    timer.c
)

# Match the authors' mtcp/src/Makefile.in flags (DPDK-only, -fPIC -fgnu89-inline,
# -DNETSTAT -DINFO -DDBGERR -DDBGCERR -D__USRLIB__). Optimization (-O3 -DNDEBUG)
# comes from CMAKE_BUILD_TYPE=Release.
target_compile_options(mtcp PRIVATE
    -fPIC
    -fgnu89-inline
    -DNETSTAT
    -DINFO
    -DDBGERR
    -DDBGCERR
    -D__USRLIB__
    -DDISABLE_PSIO
    -DDISABLE_NETMAP
    -DALLOW_EXPERIMENTAL_API
    ${PROFILING_FLAGS}
    ${SANITIZER_FLAGS}
)

if (NETSTACKBENCH_FIXED)
    target_compile_definitions(mtcp PRIVATE NETSTACKBENCH_FIXED)
endif()

# The network thread's own stream of receive bursts.
if (SB_ROUNDS_DIR)
    target_sources(mtcp PRIVATE "${SB_ROUNDS_DIR}/sb_rounds.c")
    target_include_directories(mtcp PRIVATE "${SB_ROUNDS_DIR}")
    target_compile_definitions(mtcp PRIVATE SB_RECORD)
endif()

target_include_directories(mtcp PUBLIC
    $<BUILD_INTERFACE:${CMAKE_CURRENT_LIST_DIR}/include>
    $<INSTALL_INTERFACE:${CMAKE_INSTALL_FULL_INCLUDEDIR}>
)

target_link_libraries(mtcp
PRIVATE
    m
PUBLIC
    Threads::Threads
    GMP::GMP
    PkgConfig::DPDK
)

target_link_options(mtcp PUBLIC
    ${SANITIZER_FLAGS}
)

set_target_properties(mtcp PROPERTIES
    INSTALL_RPATH ${CMAKE_INSTALL_FULL_LIBDIR}
    PUBLIC_HEADER "${CMAKE_CURRENT_LIST_DIR}/include/mtcp_api.h;${CMAKE_CURRENT_LIST_DIR}/include/mtcp_epoll.h"
)

install(TARGETS mtcp EXPORT MTCPTargets)
install(EXPORT MTCPTargets DESTINATION ${CMAKE_INSTALL_LIBDIR}/mtcp)
