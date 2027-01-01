add_executable(tas-dp
    blocking.c
    config.c
    shm.c
    tas.c

    fast/fast_appctx.c
    fast/fast_flows.c
    fast/fast_kernel.c
    fast/fastemu.c
    fast/network.c
    fast/qman.c
    fast/trace.c

    slow/appif_ctx.c
    slow/appif.c
    slow/arp.c
    slow/cc.c
    slow/kernel.c
    slow/kni.c
    slow/nicif.c
    slow/packetmem.c
    slow/routing.c
    slow/tcp.c
)

target_compile_options(tas-dp PUBLIC
    ${DPDK_STATIC_CFLAGS}
    ${PROFILING_FLAGS}
    ${SANITIZER_FLAGS}
)

target_link_options(tas-dp PUBLIC
    ${SANITIZER_FLAGS}
)

set_target_properties(PkgConfig::DPDK PROPERTIES INTERFACE_LINK_OPTIONS "-Wl,--no-as-needed")

if (USEFUL_CPU)
target_compile_definitions(tas-dp PRIVATE
    STACKBENCH_USEFUL_CPU
)
endif()

if (SB_ROUNDS_DIR)
target_sources(tas-dp PRIVATE "${SB_ROUNDS_DIR}/sb_rounds.c")
target_include_directories(tas-dp PRIVATE "${SB_ROUNDS_DIR}")
target_compile_definitions(tas-dp PRIVATE SB_RECORD)
endif()

target_include_directories(tas-dp PRIVATE
    ${CMAKE_CURRENT_LIST_DIR}/include
    ${CMAKE_CURRENT_SOURCE_DIR}/include
)

target_link_libraries(tas-dp PUBLIC
    m
    PkgConfig::DPDK
    hugetlbfs::hugetlbfs
    rt
    Threads::Threads
    tas_utils
)

install(TARGETS tas-dp EXPORT TASTargets)
