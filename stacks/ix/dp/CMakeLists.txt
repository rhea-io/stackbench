set (SANDBOX_SRC
    sandbox/exec.c
    sandbox/main.c
    sandbox/trap.c
    sandbox/umm.c
)

set (CORE_SRC
    core/cfg.c
    core/control_plane.c
    core/cpu.c
    core/dpdk.c
    core/ethfg.c
    core/ethqueue.c
    core/init.c
    core/kstats.c
    core/log.c
    core/mem.c
    core/tcp_stats.c
    core/page.c
    core/perf.c
    core/stats.c
    core/syscall.c
    core/tailqueue.c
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
    net/ix_tp.c
)

if (DUNE_MODE)
    add_executable(ix_kernel
        ${CORE_SRC}
        ${SANDBOX_SRC}
    )
else()
    add_library(ix_kernel
        ${CORE_SRC}
    )
endif()

set(WARNING_DISABLE_FLAGS
    -Wno-address-of-packed-member
    -Wno-deprecated-declarations
)

set(COMPILER_OPTIONS
    ${DPDK_STATIC_CFLAGS}
    ${PROFILING_FLAGS}
    ${SANITIZER_FLAGS}
    ${WARNING_DISABLE_FLAGS}
    -fno-dwarf2-cfi-asm
    -fno-asynchronous-unwind-tables
    -mno-red-zone
)

target_compile_options(ix_kernel PUBLIC
    ${COMPILER_OPTIONS}
)

if (DUNE_MODE)
    target_link_options(ix_kernel PRIVATE
        -no-pie
        -T $<BUILD_INTERFACE:${CMAKE_CURRENT_LIST_DIR}/ix.ld>$<INSTALL_INTERFACE:${CMAKE_INSTALL_FULL_DATADIR}/ix.ld>
        -mno-red-zone
    )
else()
    target_link_options(ix_kernel PUBLIC
        -no-pie
        -T $<BUILD_INTERFACE:${CMAKE_CURRENT_LIST_DIR}/ix.ld>$<INSTALL_INTERFACE:${CMAKE_INSTALL_FULL_DATADIR}/ix.ld>
    )
endif()

target_link_options(ix_kernel PUBLIC
    ${SANITIZER_FLAGS}
)

install(FILES ${CMAKE_CURRENT_LIST_DIR}/ix.ld DESTINATION ${CMAKE_INSTALL_FULL_DATADIR})

set(COMPILE_DEFINITIONS
    __KERNEL__
    # ENABLE_KSTATS
)

if (DUNE_MODE)
    target_compile_definitions(ix_kernel PRIVATE
        ${COMPILE_DEFINITIONS}
    )
else()
    target_compile_definitions(ix_kernel PRIVATE
        ${COMPILE_DEFINITIONS}
        NO_DUNE
    )

    if (PROFILING)
        target_compile_definitions(ix_kernel PUBLIC
            ENABLE_TCP_STATS
        )
    endif()
endif()

if (NOT TCP_FIN_WAIT_TIMEOUT STREQUAL "")
    target_compile_definitions(ix_kernel PRIVATE
        TCP_FIN_WAIT_TIMEOUT=${TCP_FIN_WAIT_TIMEOUT}
    )
endif()

set(INCLUDE_DIRECTORIES
    ${CMAKE_CURRENT_SOURCE_DIR}/../inc
    ${CMAKE_CURRENT_SOURCE_DIR}/../inc/lwip
    ${CMAKE_CURRENT_SOURCE_DIR}/../inc/lwip/ipv4
    ${CMAKE_CURRENT_SOURCE_DIR}/../inc/lwip/ipv6
)

if (DUNE_MODE)
target_include_directories(ix_kernel PRIVATE
    ${INCLUDE_DIRECTORIES}
    ${CMAKE_CURRENT_BINARY_DIR}/deps/deps/src/dune/libdune
)
else()
target_include_directories(ix_kernel PRIVATE
    ${INCLUDE_DIRECTORIES}
)
endif()

if (DUNE_MODE)
target_link_directories(ix_kernel PRIVATE
    ${CMAKE_CURRENT_BINARY_DIR}/deps/deps/src/dune/libdune
)
endif()

if (DUNE_MODE)
target_link_libraries(ix_kernel
PRIVATE
    Threads::Threads
    config
    m
    numa
    rt
    dune
PUBLIC
    PkgConfig::DPDK
)
else()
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

if (TRACEPOINT)
target_link_libraries(ix_kernel PRIVATE
    LTTng::UST
)

target_compile_definitions(ix_kernel PRIVATE
    TRACEPOINT_ENABLED
)
endif()

endif()

install(TARGETS ix_kernel EXPORT IXTargets)
