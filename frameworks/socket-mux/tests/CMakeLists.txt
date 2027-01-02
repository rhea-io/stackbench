cmake_minimum_required(VERSION 3.18)
project(socket_mux_checks LANGUAGES C CXX)
find_package(SocketMux CONFIG REQUIRED)
enable_testing()

add_executable(sb_settings_test sb_settings_test.c)
set_target_properties(sb_settings_test PROPERTIES C_STANDARD 11 C_STANDARD_REQUIRED ON C_EXTENSIONS OFF)
target_compile_options(sb_settings_test PRIVATE -UNDEBUG -Wall -Wextra -Werror)
target_include_directories(sb_settings_test PRIVATE
    $<TARGET_PROPERTY:socket_mux,INTERFACE_INCLUDE_DIRECTORIES>)
add_test(NAME sb_settings_test COMMAND sb_settings_test)
set_tests_properties(sb_settings_test PROPERTIES TIMEOUT 30)

add_executable(sb_settings_cxx_test sb_settings_cxx_test.cc)
set_target_properties(sb_settings_cxx_test PROPERTIES CXX_STANDARD 20 CXX_STANDARD_REQUIRED ON CXX_EXTENSIONS OFF)
target_compile_options(sb_settings_cxx_test PRIVATE -UNDEBUG -Wall -Wextra -Werror)
target_include_directories(sb_settings_cxx_test PRIVATE
    $<TARGET_PROPERTY:socket_mux,INTERFACE_INCLUDE_DIRECTORIES>)
add_test(NAME sb_settings_cxx_test COMMAND sb_settings_cxx_test)
set_tests_properties(sb_settings_cxx_test PROPERTIES TIMEOUT 30)
if(BACKEND STREQUAL "caladan")
    add_executable(caladan_consumer caladan_consumer.c)
    target_link_libraries(caladan_consumer PRIVATE socket_mux)
    # The live echo probe is built but never run by CTest.
    add_executable(caladan_echo caladan_echo.c)
    target_link_libraries(caladan_echo PRIVATE socket_mux Threads::Threads)
    add_test(NAME caladan_consumer COMMAND caladan_consumer)
    # SIMULATED readiness conversion: the adapter's private event helper with a
    # double of tcp_get_status, compiled against Caladan's headers only; the
    # runtime is never linked or started. Linux references use loopback sockets.
    add_executable(caladan_events_simulated caladan_events_simulated.c)
    target_compile_options(caladan_events_simulated PRIVATE -UNDEBUG -Wall -Wextra -Werror
        $<TARGET_PROPERTY:Caladan::runtime,INTERFACE_COMPILE_OPTIONS>)
    target_compile_definitions(caladan_events_simulated PRIVATE
        $<TARGET_PROPERTY:Caladan::runtime,INTERFACE_COMPILE_DEFINITIONS>)
    target_include_directories(caladan_events_simulated PRIVATE ../src)
    target_include_directories(caladan_events_simulated SYSTEM PRIVATE
        $<TARGET_PROPERTY:Caladan::runtime,INTERFACE_INCLUDE_DIRECTORIES>)
    add_test(NAME caladan_simulated_events COMMAND caladan_events_simulated)
    # The final line is printed only after every case passed.
    set_tests_properties(caladan_simulated_events PROPERTIES TIMEOUT 30
        PASS_REGULAR_EXPRESSION "SIMULATED: caladan readiness cases passed")
    # SIMULATED connection status (getpeername, SO_ERROR) the same way.
    add_executable(caladan_status_simulated caladan_status_simulated.c)
    target_compile_options(caladan_status_simulated PRIVATE -UNDEBUG -Wall -Wextra -Werror
        $<TARGET_PROPERTY:Caladan::runtime,INTERFACE_COMPILE_OPTIONS>)
    target_compile_definitions(caladan_status_simulated PRIVATE
        $<TARGET_PROPERTY:Caladan::runtime,INTERFACE_COMPILE_DEFINITIONS>)
    target_include_directories(caladan_status_simulated PRIVATE ../src)
    target_include_directories(caladan_status_simulated SYSTEM PRIVATE
        $<TARGET_PROPERTY:Caladan::runtime,INTERFACE_INCLUDE_DIRECTORIES>)
    add_test(NAME caladan_simulated_status COMMAND caladan_status_simulated)
    set_tests_properties(caladan_simulated_status PROPERTIES TIMEOUT 30
        PASS_REGULAR_EXPRESSION "SIMULATED: caladan status cases passed")
    # SIMULATED ready lists in both versions: the adapter source on doubles of the runtime,
    # with callbacks from other threads. libevent-mux's adapter: see the test's head.
    foreach(version original fixed)
        add_executable(caladan_ready_simulated_${version} caladan_ready_simulated.c)
        target_compile_options(caladan_ready_simulated_${version} PRIVATE -UNDEBUG -Wall -Wextra -Werror
            $<TARGET_PROPERTY:Caladan::runtime,INTERFACE_COMPILE_OPTIONS>)
        target_compile_definitions(caladan_ready_simulated_${version} PRIVATE USE_CALADAN
            $<$<STREQUAL:${version},fixed>:NETSTACKBENCH_FIXED>
            $<TARGET_PROPERTY:Caladan::runtime,INTERFACE_COMPILE_DEFINITIONS>)
        target_include_directories(caladan_ready_simulated_${version} PRIVATE ../src ../src/include)
        target_include_directories(caladan_ready_simulated_${version} SYSTEM PRIVATE
            $<TARGET_PROPERTY:socket_mux,INTERFACE_INCLUDE_DIRECTORIES>
            $<TARGET_PROPERTY:Caladan::runtime,INTERFACE_INCLUDE_DIRECTORIES>)
        target_link_libraries(caladan_ready_simulated_${version} PRIVATE Threads::Threads)
        add_test(NAME caladan_simulated_ready_${version} COMMAND caladan_ready_simulated_${version})
        set_tests_properties(caladan_simulated_ready_${version} PROPERTIES TIMEOUT 120
            PASS_REGULAR_EXPRESSION "SIMULATED: Caladan ready list cases passed")
    endforeach()
endif()

if(BACKEND STREQUAL "linux")
    add_executable(execution_primitives execution_primitives.c)
    target_compile_options(execution_primitives PRIVATE -UNDEBUG)
    socket_mux_configure_workers(execution_primitives)
    add_test(NAME execution_primitives COMMAND execution_primitives payload --)
    set_tests_properties(execution_primitives PROPERTIES TIMEOUT 30 RUN_SERIAL TRUE)
endif()

if(BACKEND STREQUAL "linux" OR BACKEND STREQUAL "caladan")
    add_executable(execution_errno execution_primitives.c)
    target_compile_definitions(execution_errno PRIVATE MUX_TEST_ERRNO)
    target_compile_options(execution_errno PRIVATE -UNDEBUG)
    socket_mux_configure_workers_errno(execution_errno)
    # Caladan requires a real configured runtime; build only, never mock it.
    if(BACKEND STREQUAL "linux")
        add_test(NAME execution_errno COMMAND execution_errno payload --)
        set_tests_properties(execution_errno PROPERTIES TIMEOUT 30 RUN_SERIAL TRUE)
    endif()
endif()

if(BACKEND STREQUAL "vpp")
    add_executable(vpp_contract vpp_contract.c)
    target_compile_options(vpp_contract PRIVATE -UNDEBUG)
    target_link_libraries(vpp_contract PRIVATE socket_mux)
    add_test(NAME vpp_contract COMMAND vpp_contract)
endif()

if(BACKEND STREQUAL "fstack")
    add_executable(fstack_contract fstack_contract.c)
    target_compile_options(fstack_contract PRIVATE -UNDEBUG)
    target_link_libraries(fstack_contract PRIVATE socket_mux)
    add_test(NAME fstack_contract COMMAND fstack_contract)
    set_tests_properties(fstack_contract PROPERTIES TIMEOUT 30)
    # H2O's older CMake policy must also retain the native archive link option.
    cmake_policy(PUSH)
    cmake_policy(SET CMP0099 OLD)
    add_executable(fstack_legacy_contract fstack_contract.c)
    target_compile_options(fstack_legacy_contract PRIVATE -UNDEBUG)
    target_link_libraries(fstack_legacy_contract PRIVATE socket_mux)
    cmake_policy(POP)
    add_test(NAME fstack_legacy_contract COMMAND fstack_legacy_contract)
    set_tests_properties(fstack_legacy_contract PROPERTIES TIMEOUT 30)
    # SIMULATED readiness conversion: compiles the adapter source with native
    # init/run/ctl/wait hooks replaced by doubles; never initializes EAL.
    add_executable(fstack_events_simulated fstack_contract.c)
    target_compile_definitions(fstack_events_simulated PRIVATE FSTACK_SIMULATED_EVENTS USE_FSTACK)
    target_compile_options(fstack_events_simulated PRIVATE -UNDEBUG -Wall -Wextra -Werror)
    target_include_directories(fstack_events_simulated PRIVATE ../src/include)
    target_link_libraries(fstack_events_simulated PRIVATE PkgConfig::FSTACK Threads::Threads)
    add_test(NAME fstack_simulated_event_conversion COMMAND fstack_events_simulated)
    set_tests_properties(fstack_simulated_event_conversion PROPERTIES TIMEOUT 30)
    # SIMULATED back-to-back sends through every send entry point on a full
    # so_snd that only a native run drains.
    add_test(NAME fstack_simulated_pipelined_send COMMAND fstack_events_simulated pipeline)
    set_tests_properties(fstack_simulated_pipelined_send PROPERTIES TIMEOUT 30
        PASS_REGULAR_EXPRESSION "SIMULATED: pipelined send cases passed")
    # SIMULATED start with net.inet.tcp.persmin refused by F-Stack, and with the setting missing.
    foreach(case refused missing)
        add_test(NAME fstack_simulated_setting_${case} COMMAND fstack_events_simulated ${case})
        set_tests_properties(fstack_simulated_setting_${case} PROPERTIES TIMEOUT 30)
    endforeach()
endif()

if(BACKEND STREQUAL "demikernel")
    add_executable(demikernel_contract demikernel_contract.c)
    target_compile_options(demikernel_contract PRIVATE -UNDEBUG)
    target_link_libraries(demikernel_contract PRIVATE socket_mux)
    add_test(NAME demikernel_real_library_no_init COMMAND demikernel_contract)
    # Deliberate ABI doubles; this target never links or initializes the native engine.
    add_executable(demikernel_async_simulated demikernel_async_simulated.c)
    target_compile_options(demikernel_async_simulated PRIVATE -UNDEBUG -Wall -Wextra -Werror)
    target_compile_definitions(demikernel_async_simulated PRIVATE USE_DEMIKERNEL)
    target_include_directories(demikernel_async_simulated PRIVATE ../src/include ${DEMIKERNEL_INCLUDE_DIRS}
        $<TARGET_PROPERTY:socket_mux,INTERFACE_INCLUDE_DIRECTORIES>)
    target_link_libraries(demikernel_async_simulated PRIVATE PkgConfig::DPDK Threads::Threads)
    add_test(NAME demikernel_simulated_completions COMMAND demikernel_async_simulated)
    add_executable(demikernel_capacity_simulated demikernel_capacity_simulated.c)
    target_compile_options(demikernel_capacity_simulated PRIVATE -UNDEBUG -Wall -Wextra -Werror)
    target_compile_definitions(demikernel_capacity_simulated PRIVATE USE_DEMIKERNEL)
    target_include_directories(demikernel_capacity_simulated PRIVATE ../src/include ${DEMIKERNEL_INCLUDE_DIRS}
        $<TARGET_PROPERTY:socket_mux,INTERFACE_INCLUDE_DIRECTORIES>)
    target_link_libraries(demikernel_capacity_simulated PRIVATE PkgConfig::DPDK Threads::Threads)
    add_test(NAME demikernel_capacity_listener_first COMMAND demikernel_capacity_simulated)
    add_test(NAME demikernel_capacity_client_first COMMAND demikernel_capacity_simulated client-first)
    add_executable(demikernel_lifecycle_simulated demikernel_lifecycle_simulated.c)
    target_compile_options(demikernel_lifecycle_simulated PRIVATE -UNDEBUG -Wall -Wextra -Werror)
    target_compile_definitions(demikernel_lifecycle_simulated PRIVATE USE_DEMIKERNEL)
    target_include_directories(demikernel_lifecycle_simulated PRIVATE ../src/include ${DEMIKERNEL_INCLUDE_DIRS}
        $<TARGET_PROPERTY:socket_mux,INTERFACE_INCLUDE_DIRECTORIES>)
    target_link_libraries(demikernel_lifecycle_simulated PRIVATE PkgConfig::DPDK Threads::Threads)
    add_test(NAME demikernel_simulated_lifecycle COMMAND demikernel_lifecycle_simulated)
    add_test(NAME demikernel_simulated_quarantine COMMAND demikernel_lifecycle_simulated quarantine)
    add_test(NAME demikernel_simulated_terminal COMMAND demikernel_lifecycle_simulated --terminal)
    add_test(NAME demikernel_simulated_bind_errors COMMAND demikernel_lifecycle_simulated --bind-progress)
    add_executable(demikernel_init_failure demikernel_init_failure.c)
    target_compile_options(demikernel_init_failure PRIVATE -UNDEBUG -Wall -Wextra -Werror)
    target_link_libraries(demikernel_init_failure PRIVATE socket_mux)
    add_test(NAME demikernel_mux_init_failure COMMAND demikernel_init_failure)
    add_test(NAME demikernel_provider_init_failure COMMAND demikernel_init_failure provider)
    set_tests_properties(demikernel_real_library_no_init demikernel_simulated_completions
        demikernel_capacity_listener_first demikernel_capacity_client_first
        demikernel_simulated_lifecycle demikernel_simulated_quarantine
        demikernel_simulated_terminal demikernel_simulated_bind_errors
        demikernel_mux_init_failure demikernel_provider_init_failure PROPERTIES TIMEOUT 30)
endif()

if(BACKEND STREQUAL "mtcp")
    # SIMULATED half-close contract: compiles the adapter source against mTCP
    # API doubles; never links mTCP, starts its engine or initializes DPDK.
    add_executable(mtcp_half_close_simulated mtcp_half_close_simulated.c ../src/backend_context.c)
    target_compile_definitions(mtcp_half_close_simulated PRIVATE USE_MTCP)
    target_compile_options(mtcp_half_close_simulated PRIVATE -UNDEBUG -Wall -Werror)
    target_include_directories(mtcp_half_close_simulated PRIVATE ../src/include
        $<TARGET_PROPERTY:mtcp,INTERFACE_INCLUDE_DIRECTORIES>)
    target_link_libraries(mtcp_half_close_simulated PRIVATE Threads::Threads)
    add_test(NAME mtcp_simulated_half_close COMMAND mtcp_half_close_simulated)
    set_tests_properties(mtcp_simulated_half_close PROPERTIES TIMEOUT 30)
endif()

if(BACKEND STREQUAL "tas")
    # SIMULATED init placement: compiles the adapter and executor-provider
    # sources against doubles of tas_init and the EAL; never links TAS or DPDK.
    add_executable(tas_main_lcore_simulated tas_main_lcore_simulated.c)
    target_compile_definitions(tas_main_lcore_simulated PRIVATE USE_TAS SOCKET_MUX_USE_NOTIFICATION)
    target_compile_options(tas_main_lcore_simulated PRIVATE -UNDEBUG -Wall -Wextra -Wno-unused-parameter -Werror)
    target_include_directories(tas_main_lcore_simulated PRIVATE ../src ../src/include
        $<TARGET_PROPERTY:tas_sockets,INTERFACE_INCLUDE_DIRECTORIES>
        $<TARGET_PROPERTY:PkgConfig::DPDK,INTERFACE_INCLUDE_DIRECTORIES>
        $<TARGET_PROPERTY:StackExecutor::executor,INTERFACE_INCLUDE_DIRECTORIES>)
    foreach(case direct executor)
        add_test(NAME tas_simulated_main_lcore_${case} COMMAND tas_main_lcore_simulated ${case})
        set_tests_properties(tas_simulated_main_lcore_${case} PROPERTIES TIMEOUT 30
            PASS_REGULAR_EXPRESSION "SIMULATED: tas ${case} init placement passed")
    endforeach()
    install(TARGETS tas_main_lcore_simulated)
endif()

if(BACKEND STREQUAL "ix")
    # SIMULATED write half-close and readiness contract: compiles the adapter
    # source against doubles of the IX socket-layer calls; IX never starts.
    add_executable(ix_half_close_simulated ix_half_close_simulated.c)
    target_compile_definitions(ix_half_close_simulated PRIVATE USE_IX)
    target_compile_options(ix_half_close_simulated PRIVATE -UNDEBUG -Wall -Wextra -Wno-unused-parameter -Werror)
    target_include_directories(ix_half_close_simulated PRIVATE ../src/include
        $<TARGET_PROPERTY:ix_socket,INTERFACE_INCLUDE_DIRECTORIES>)
    add_test(NAME ix_simulated_half_close COMMAND ix_half_close_simulated)
    set_tests_properties(ix_simulated_half_close PROPERTIES TIMEOUT 30)
endif()

if(BACKEND STREQUAL "demikernel")
    # SIMULATED write half-close, readiness and release: the adapter source with
    # link-local doubles of the native C ABI; never starts the native engine.
    add_executable(demikernel_half_close_simulated demikernel_half_close_simulated.c)
    target_compile_options(demikernel_half_close_simulated PRIVATE -UNDEBUG -Wall -Wextra -Werror)
    target_compile_definitions(demikernel_half_close_simulated PRIVATE USE_DEMIKERNEL)
    target_include_directories(demikernel_half_close_simulated PRIVATE ../src/include ${DEMIKERNEL_INCLUDE_DIRS}
        $<TARGET_PROPERTY:socket_mux,INTERFACE_INCLUDE_DIRECTORIES>)
    target_link_libraries(demikernel_half_close_simulated PRIVATE PkgConfig::DPDK Threads::Threads)
    foreach(case shutdown readiness close capacity reuse)
        add_test(NAME demikernel_simulated_half_close_${case}
            COMMAND demikernel_half_close_simulated ${case})
        # The final line is printed only after every case passed.
        set_tests_properties(demikernel_simulated_half_close_${case} PROPERTIES TIMEOUT 30
            PASS_REGULAR_EXPRESSION "SIMULATED: ${case} cases passed")
    endforeach()
    # SIMULATED back-to-back sends through every send entry point while the
    # one push slot waits for a completion that only demi_poll delivers.
    add_test(NAME demikernel_simulated_pipelined_send
        COMMAND demikernel_half_close_simulated pipeline)
    set_tests_properties(demikernel_simulated_pipelined_send PROPERTIES TIMEOUT 30
        PASS_REGULAR_EXPRESSION "SIMULATED: pipeline cases passed")
    # SIMULATED sends of many segments into a send buffer of a known size.
    foreach(case long random)
        add_test(NAME demikernel_simulated_${case}_send COMMAND demikernel_half_close_simulated ${case})
        set_tests_properties(demikernel_simulated_${case}_send PROPERTIES TIMEOUT 30
            PASS_REGULAR_EXPRESSION "SIMULATED: ${case} cases passed")
    endforeach()
    # The fixed build's runtime TX_LIMIT setting, keeping the 256 reserved slots.
    add_executable(demikernel_half_close_simulated_fixed demikernel_half_close_simulated.c)
    target_compile_options(demikernel_half_close_simulated_fixed PRIVATE -UNDEBUG -Wall -Wextra -Werror)
    target_compile_definitions(demikernel_half_close_simulated_fixed PRIVATE USE_DEMIKERNEL NETSTACKBENCH_FIXED)
    target_include_directories(demikernel_half_close_simulated_fixed PRIVATE ../src/include ${DEMIKERNEL_INCLUDE_DIRS}
        $<TARGET_PROPERTY:socket_mux,INTERFACE_INCLUDE_DIRECTORIES>)
    target_link_libraries(demikernel_half_close_simulated_fixed PRIVATE PkgConfig::DPDK Threads::Threads)
    foreach(case long random tx_limit)
        add_test(NAME demikernel_simulated_${case}_fixed COMMAND demikernel_half_close_simulated_fixed ${case})
        set_tests_properties(demikernel_simulated_${case}_fixed PROPERTIES TIMEOUT 30
            PASS_REGULAR_EXPRESSION "SIMULATED: ${case} cases passed")
    endforeach()
endif()

if(BACKEND STREQUAL "ntcp")
    # The mux_* API end to end between two ntcp owners of this process over
    # the shim's in-process datagram link; no DPDK initialization, no NIC.
    add_executable(ntcp_loopback ntcp_loopback.c)
    target_compile_options(ntcp_loopback PRIVATE -UNDEBUG -Wall -Wextra -Werror)
    target_link_libraries(ntcp_loopback PRIVATE socket_mux Threads::Threads)
    add_test(NAME ntcp_loopback COMMAND ntcp_loopback)
    # The program's own watchdog fails a hang after 60 seconds.
    set_tests_properties(ntcp_loopback PROPERTIES TIMEOUT 90
        PASS_REGULAR_EXPRESSION "ntcp loopback: every mux_\\* case passed")
    # Further contract cases over the same link, one process each; the
    # program's watchdog fails a hang after 60 seconds.
    add_executable(ntcp_contract ntcp_contract.c)
    target_compile_options(ntcp_contract PRIVATE -UNDEBUG -Wall -Wextra -Werror)
    target_link_libraries(ntcp_contract PRIVATE socket_mux Threads::Threads)
    foreach(case api config errors pinning owner-driven push bulk epoll executor)
        add_test(NAME ntcp_contract_${case} COMMAND ntcp_contract ${case})
        set_tests_properties(ntcp_contract_${case} PROPERTIES TIMEOUT 90
            PASS_REGULAR_EXPRESSION "ntcp contract: ${case} passed")
    endforeach()
endif()

if(BACKEND STREQUAL "rdma")
    # A server for a VM with software RDMA (rdma-vm.sh), never run by CTest.
    add_executable(rdma_server rdma_server.c)
    target_compile_options(rdma_server PRIVATE -UNDEBUG -Wall -Wextra -Werror)
    socket_mux_configure_workers(rdma_server)
endif()

if(BACKEND STREQUAL "gvisor")
    # An owner that polls with timeout 0, and a connection's buffers, against the
    # kernel's TCP over a veth pair. They need a network namespace, and the first
    # two CPUs and their timing: run-gvisor-poll-veth-tests runs them on a host,
    # never CTest.
    foreach(test gvisor_poll_veth gvisor_buffers_veth)
        add_executable(${test} ${test}.c)
        target_compile_options(${test} PRIVATE -UNDEBUG -Wall -Wextra -Werror)
        target_link_libraries(${test} PRIVATE socket_mux)
        install(TARGETS ${test})
    endforeach()
endif()

if(BACKEND STREQUAL "seastar" AND DPDK_SOURCE)
    # One NVMe/TCP PDU through the adapter onto an in-process port
    # (DPDK_SOURCE: the DPDK tree, for the driver headers DPDK doesn't
    # install). EAL needs /sys: run-seastar-pdu-wire-tests runs it on a host,
    # never CTest.
    add_library(seastar_fake_port STATIC seastar_fake_port.c)
    target_compile_options(seastar_fake_port PRIVATE -Wall -Wextra -Werror
        "SHELL:-idirafter ${DPDK_SOURCE}/lib/ethdev" "SHELL:-idirafter ${DPDK_SOURCE}/lib/eal/include")
    target_compile_definitions(seastar_fake_port PRIVATE ALLOW_INTERNAL_API)
    target_link_libraries(seastar_fake_port PRIVATE PkgConfig::DPDK)
    add_executable(seastar_pdu_wire seastar_pdu_wire.cc)
    target_compile_options(seastar_pdu_wire PRIVATE -UNDEBUG -Wall -Wextra -Werror)
    # rte_eal_init is interposed for libseastar.
    set_target_properties(seastar_pdu_wire PROPERTIES ENABLE_EXPORTS ON)
    target_link_libraries(seastar_pdu_wire PRIVATE seastar_fake_port PkgConfig::DPDK ${CMAKE_DL_LIBS})
    socket_mux_configure_workers(seastar_pdu_wire)
    install(TARGETS seastar_pdu_wire)
endif()
