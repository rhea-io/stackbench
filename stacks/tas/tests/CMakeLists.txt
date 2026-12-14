# Hardware-free simulation tests: in-memory queues and stubbed kernel/NIC
# interfaces stand in for the TAS daemon, fast path and NIC. No DPDK EAL,
# hugepages, NIC or running TAS is needed.

# Compile the test sources and the TAS sources they compile directly with the
# configuration's profiling and sanitizer flags, as the package's own targets
# are. This directory is only added with TAS_TESTS=ON, so the package build
# is unaffected.
add_compile_options(${PROFILING_FLAGS} ${SANITIZER_FLAGS})
add_link_options(${SANITIZER_FLAGS})

# libtas against the harness's simulated slow/fast-path queues.
add_executable(tas_ll_test
    libtas/tas_ll.c
    libtas/harness.c
    testutils.c
    ../lib/tas/conn.c
    ../lib/tas/init.c
)
target_include_directories(tas_ll_test PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/../include
    ${CMAKE_CURRENT_SOURCE_DIR}/../lib/tas/include
)
target_compile_options(tas_ll_test PRIVATE -UNDEBUG)
target_link_libraries(tas_ll_test PRIVATE tas_utils)
add_test(NAME tas_ll COMMAND tas_ll_test)

# Slow-path connection lists driven through a simulated application context.
add_executable(tas_slowpath_conns_test
    tas_unit/slowpath_conns.c
    testutils.c
    ../tas/slow/appif_ctx.c
    ../tas/slow/cc.c
    ../tas/slow/tcp.c
)
target_include_directories(tas_slowpath_conns_test PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/../tas/include
    ${CMAKE_CURRENT_SOURCE_DIR}/../include
    $<TARGET_PROPERTY:PkgConfig::DPDK,INTERFACE_INCLUDE_DIRECTORIES>
)
target_compile_options(tas_slowpath_conns_test PRIVATE
    $<TARGET_PROPERTY:PkgConfig::DPDK,INTERFACE_COMPILE_OPTIONS>
    -UNDEBUG
)
target_link_options(tas_slowpath_conns_test PRIVATE
    -Wl,--wrap=malloc
    -Wl,--wrap=free
)
target_link_libraries(tas_slowpath_conns_test PRIVATE
    tas_utils
    m
    Threads::Threads
)
add_test(NAME tas_slowpath_conns COMMAND tas_slowpath_conns_test)

# 32 MiB connection buffers through the slow path's flow state setup, and
# the configuration's refusal of lengths the flow state cannot hold.
add_executable(tas_flowst_len_test
    tas_unit/flowst_len.c
    testutils.c
    ../tas/config.c
    ../tas/slow/nicif.c
    ../tas/slow/packetmem.c
)
target_include_directories(tas_flowst_len_test PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/../tas/include
    ${CMAKE_CURRENT_SOURCE_DIR}/../include
    $<TARGET_PROPERTY:PkgConfig::DPDK,INTERFACE_INCLUDE_DIRECTORIES>
)
target_compile_options(tas_flowst_len_test PRIVATE
    $<TARGET_PROPERTY:PkgConfig::DPDK,INTERFACE_COMPILE_OPTIONS>
    -UNDEBUG
)
target_link_libraries(tas_flowst_len_test PRIVATE tas_utils)
add_test(NAME tas_flowst_len COMMAND tas_flowst_len_test)
