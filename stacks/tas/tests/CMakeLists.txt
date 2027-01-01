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

# The slow path's main loop and congestion control (kernel.c and cc.c, which the
# test includes) against stubs and a simulated clock: what USEFUL_CPU counts.
# DPDK's headers only.
add_executable(slow_useful_test
    tas_unit/slow_useful.c
    testutils.c
)
target_include_directories(slow_useful_test PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/../include
    ${CMAKE_CURRENT_SOURCE_DIR}/../tas/include
)
target_compile_definitions(slow_useful_test PRIVATE STACKBENCH_USEFUL_CPU)
target_compile_options(slow_useful_test PRIVATE -UNDEBUG ${DPDK_STATIC_CFLAGS})
add_test(NAME slow_useful COMMAND slow_useful_test)

# Fast-path flow control credit clamp when peer window shrinks below tx_sent.
add_executable(tas_fast_fc_avail_test
    tas_unit/fast_fc_avail.c
)
target_include_directories(tas_fast_fc_avail_test PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/../include
    ${CMAKE_CURRENT_SOURCE_DIR}/../tas/include
)
target_compile_options(tas_fast_fc_avail_test PRIVATE -UNDEBUG)
add_test(NAME tas_fast_fc_avail COMMAND tas_fast_fc_avail_test)

# Fast-path retransmit must not inflate peer receive window by tx_sent.
add_executable(tas_fast_rexmit_wnd_test
    tas_unit/fast_rexmit_wnd.c
    ../tas/fast/fast_flows.c
    ../tas/slow/cc.c
)
target_include_directories(tas_fast_rexmit_wnd_test PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/../include
    ${CMAKE_CURRENT_SOURCE_DIR}/../tas/include
    $<TARGET_PROPERTY:PkgConfig::DPDK,INTERFACE_INCLUDE_DIRECTORIES>
)
target_compile_options(tas_fast_rexmit_wnd_test PRIVATE
    $<TARGET_PROPERTY:PkgConfig::DPDK,INTERFACE_COMPILE_OPTIONS>
    -UNDEBUG
)
target_link_libraries(tas_fast_rexmit_wnd_test PRIVATE tas_utils)
add_test(NAME tas_fast_rexmit_wnd COMMAND tas_fast_rexmit_wnd_test)

# Fast-path out-of-order/stale ACKs must not overwrite peer receive window.
add_executable(tas_fast_ooo_ack_test
    tas_unit/fast_ooo_ack.c
    ../tas/fast/fast_flows.c
)
target_include_directories(tas_fast_ooo_ack_test PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/../include
    ${CMAKE_CURRENT_SOURCE_DIR}/../tas/include
    $<TARGET_PROPERTY:PkgConfig::DPDK,INTERFACE_INCLUDE_DIRECTORIES>
)
target_compile_options(tas_fast_ooo_ack_test PRIVATE
    $<TARGET_PROPERTY:PkgConfig::DPDK,INTERFACE_COMPILE_OPTIONS>
    -UNDEBUG
)
target_link_libraries(tas_fast_ooo_ack_test PRIVATE tas_utils)
add_test(NAME tas_fast_ooo_ack COMMAND tas_fast_ooo_ack_test)

# The peer's window beside a lost segment: taken with the ACK, also beyond a gap.
add_executable(tas_fast_gap_ack_test
    tas_unit/fast_gap_ack.c
    ../tas/fast/fast_flows.c
)
target_include_directories(tas_fast_gap_ack_test PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/../include
    ${CMAKE_CURRENT_SOURCE_DIR}/../tas/include
    $<TARGET_PROPERTY:PkgConfig::DPDK,INTERFACE_INCLUDE_DIRECTORIES>
)
target_compile_options(tas_fast_gap_ack_test PRIVATE
    $<TARGET_PROPERTY:PkgConfig::DPDK,INTERFACE_COMPILE_OPTIONS>
    -UNDEBUG
)
target_link_libraries(tas_fast_gap_ack_test PRIVATE tas_utils)
add_test(NAME tas_fast_gap_ack COMMAND tas_fast_gap_ack_test)

# A full queue from TAS to an application. The test includes fastemu.c; the
# linker drops its main loop, and with it DPDK and the parts of TAS it needs.
add_executable(tas_fast_arx_full_test
    tas_unit/fast_arx_full.c
    ../tas/fast/fast_appctx.c
    ../tas/fast/fast_flows.c
)
target_include_directories(tas_fast_arx_full_test PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/../include
    ${CMAKE_CURRENT_SOURCE_DIR}/../tas/include
    $<TARGET_PROPERTY:PkgConfig::DPDK,INTERFACE_INCLUDE_DIRECTORIES>
)
target_compile_options(tas_fast_arx_full_test PRIVATE
    $<TARGET_PROPERTY:PkgConfig::DPDK,INTERFACE_COMPILE_OPTIONS>
    -UNDEBUG -ffunction-sections
)
target_link_options(tas_fast_arx_full_test PRIVATE -Wl,--gc-sections)
target_link_libraries(tas_fast_arx_full_test PRIVATE tas_utils)
add_test(NAME tas_fast_arx_full COMMAND tas_fast_arx_full_test)

# Slow-path application struct zero-initialization under poisoned malloc.
add_executable(tas_slow_appif_init_test
    tas_unit/slow_appif_init.c
)
target_include_directories(tas_slow_appif_init_test PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/../include
    ${CMAKE_CURRENT_SOURCE_DIR}/../tas/include
    $<TARGET_PROPERTY:PkgConfig::DPDK,INTERFACE_INCLUDE_DIRECTORIES>
)
target_compile_options(tas_slow_appif_init_test PRIVATE
    $<TARGET_PROPERTY:PkgConfig::DPDK,INTERFACE_COMPILE_OPTIONS>
    -UNDEBUG
)
target_link_options(tas_slow_appif_init_test PRIVATE -Wl,--wrap=malloc)
target_link_libraries(tas_slow_appif_init_test PRIVATE tas_utils Threads::Threads)
add_test(NAME tas_slow_appif_init COMMAND tas_slow_appif_init_test)

# Socket EPOLLOUT/POLLOUT clear when send buffer is full and restore on TX bump.
add_executable(tas_epollout_full_test
    libtas/epollout_full.c
    libtas/harness.c
    testutils.c
    ../lib/sockets/context.c
    ../lib/sockets/control.c
    ../lib/sockets/transfer.c
    ../lib/sockets/manage_fd.c
    ../lib/sockets/epoll.c
    ../lib/sockets/poll.c
    ../lib/sockets/libc.c
    ../lib/tas/conn.c
    ../lib/tas/init.c
)
target_include_directories(tas_epollout_full_test PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/../include
    ${CMAKE_CURRENT_SOURCE_DIR}/../lib/tas/include
    ${CMAKE_CURRENT_SOURCE_DIR}/../lib/sockets/include
)
target_compile_options(tas_epollout_full_test PRIVATE -UNDEBUG)
target_link_libraries(tas_epollout_full_test PRIVATE
    tas_utils
    dl
    Threads::Threads
)
add_test(NAME tas_epollout_full COMMAND tas_epollout_full_test)

# RFC 7323 TCP window scaling for 32 MiB per direction across slow, CC & fast paths.
add_executable(tas_window_scale_32m_test
    tas_unit/window_scale_32m.c
    ../tas/slow/packetmem.c
    ../tas/slow/nicif.c
    ../tas/slow/tcp.c
    ../tas/slow/cc.c
    ../tas/fast/fast_flows.c
)
target_include_directories(tas_window_scale_32m_test PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/../include
    ${CMAKE_CURRENT_SOURCE_DIR}/../tas/include
    $<TARGET_PROPERTY:PkgConfig::DPDK,INTERFACE_INCLUDE_DIRECTORIES>
)
target_compile_options(tas_window_scale_32m_test PRIVATE
    $<TARGET_PROPERTY:PkgConfig::DPDK,INTERFACE_COMPILE_OPTIONS>
    -UNDEBUG
)
target_link_libraries(tas_window_scale_32m_test PRIVATE
    tas_utils
    Threads::Threads
)
add_test(NAME tas_window_scale_32m COMMAND tas_window_scale_32m_test)

# Small answers whose ACKs come late, and one that is lost.
add_executable(tas_small_answers_test
    tas_unit/small_answers.c
    ../tas/slow/packetmem.c
    ../tas/slow/nicif.c
    ../tas/slow/tcp.c
    ../tas/slow/cc.c
    ../tas/fast/fast_flows.c
    ../tas/fast/fast_kernel.c
)
target_include_directories(tas_small_answers_test PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/../include
    ${CMAKE_CURRENT_SOURCE_DIR}/../tas/include
    $<TARGET_PROPERTY:PkgConfig::DPDK,INTERFACE_INCLUDE_DIRECTORIES>
)
target_compile_options(tas_small_answers_test PRIVATE
    $<TARGET_PROPERTY:PkgConfig::DPDK,INTERFACE_COMPILE_OPTIONS>
    -UNDEBUG
)
target_link_options(tas_small_answers_test PRIVATE -Wl,--wrap=malloc)
target_link_libraries(tas_small_answers_test PRIVATE
    tas_utils
    Threads::Threads
)
add_test(NAME tas_small_answers COMMAND tas_small_answers_test)

# 128 KiB to a client whose window is 64 KiB at first: closed, opened, with
# overtaken ACKs, a lost ACK that opens the window, one and four lost segments;
# and many such answers in a row at the rate TAS itself gives the connection.
add_executable(tas_spdk_case_test
    tas_unit/spdk_case.c
    ../tas/slow/packetmem.c
    ../tas/slow/nicif.c
    ../tas/slow/tcp.c
    ../tas/slow/cc.c
    ../tas/fast/fast_flows.c
    ../tas/fast/fast_kernel.c
)
target_include_directories(tas_spdk_case_test PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/../include
    ${CMAKE_CURRENT_SOURCE_DIR}/../tas/include
    $<TARGET_PROPERTY:PkgConfig::DPDK,INTERFACE_INCLUDE_DIRECTORIES>
)
target_compile_options(tas_spdk_case_test PRIVATE
    $<TARGET_PROPERTY:PkgConfig::DPDK,INTERFACE_COMPILE_OPTIONS>
    -UNDEBUG
)
target_link_libraries(tas_spdk_case_test PRIVATE
    tas_utils
    Threads::Threads
)
add_test(NAME tas_spdk_case COMMAND tas_spdk_case_test)

# A segment for no connection gets a reset, with a time stamp or without one.
add_executable(tas_slow_reset_test
    tas_unit/slow_reset.c
    ../tas/slow/packetmem.c
    ../tas/slow/nicif.c
    ../tas/slow/tcp.c
)
target_include_directories(tas_slow_reset_test PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/../include
    ${CMAKE_CURRENT_SOURCE_DIR}/../tas/include
    $<TARGET_PROPERTY:PkgConfig::DPDK,INTERFACE_INCLUDE_DIRECTORIES>
)
target_compile_options(tas_slow_reset_test PRIVATE
    $<TARGET_PROPERTY:PkgConfig::DPDK,INTERFACE_COMPILE_OPTIONS>
    -UNDEBUG
)
target_link_libraries(tas_slow_reset_test PRIVATE
    tas_utils
    Threads::Threads
)
add_test(NAME tas_slow_reset COMMAND tas_slow_reset_test)

# Without the repairs each test of one must still find its fault and say so.
if (NOT NETSTACKBENCH_FIXED)
    get_property(FAULT_TESTS DIRECTORY PROPERTY TESTS)
    list(REMOVE_ITEM FAULT_TESTS tas_ll slow_useful tas_slow_reset)
    set_tests_properties(${FAULT_TESTS} PROPERTIES PASS_REGULAR_EXPRESSION "FAIL: ")
endif()
