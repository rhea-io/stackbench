add_library(mtcp
    addr_pool.c
    api.c
    arp.c
    ccp.c
    clock.c
    config.c
    core.c
    cpu.c
    debug.c
    dpdk_module.c
    eth_in.c
    eth_out.c
    eventpoll.c
    equal_flow_tp.c
    fhash.c
    icmp.c
    io_module.c
    ip_in.c
    ip_out.c
    logger.c
    memory_mgt.c
    pacing.c
    pipe.c
    rss.c
    socket.c
    tcp_in.c
    tcp_out.c
    tcp_rb_frag_queue.c
    tcp_ring_buffer.c
    tcp_sb_queue.c
    tcp_send_buffer.c
    tcp_stream_queue.c
    tcp_stream.c
    tcp_util.c
    timer.c
)

target_compile_options(mtcp PUBLIC
    -DALLOW_EXPERIMENTAL_API
    -DDBGERR
    ${PROFILING_FLAGS}
    ${SANITIZER_FLAGS}
)

target_include_directories(mtcp PUBLIC
    $<BUILD_INTERFACE:${CMAKE_CURRENT_LIST_DIR}/include>
    $<BUILD_INTERFACE:${CMAKE_CURRENT_LIST_DIR}/../util/include>
    $<INSTALL_INTERFACE:${CMAKE_INSTALL_FULL_INCLUDEDIR}>
)

target_link_libraries(mtcp
PRIVATE
    m
    util
PUBLIC
    Threads::Threads
    GMP::GMP
    PkgConfig::DPDK
)

if (TRACEPOINT)
target_link_libraries(mtcp
PUBLIC
    LTTng::UST
)

target_compile_definitions(mtcp PUBLIC
    TRACEPOINT_ENABLED
)
endif()

target_link_options(mtcp PUBLIC
    ${SANITIZER_FLAGS}
)

set_target_properties(mtcp PROPERTIES INSTALL_RPATH ${CMAKE_INSTALL_FULL_LIBDIR})
set_target_properties(mtcp PROPERTIES PUBLIC_HEADER "${CMAKE_CURRENT_LIST_DIR}/include/mtcp_api.h;${CMAKE_CURRENT_LIST_DIR}/include/mtcp_epoll.h")

install(TARGETS mtcp EXPORT MTCPTargets)
install(EXPORT MTCPTargets DESTINATION ${CMAKE_INSTALL_LIBDIR}/mtcp)
