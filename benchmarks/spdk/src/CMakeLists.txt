add_subdirectory(userspace_tcp)

add_library(spdk_combined INTERFACE)

set(SPDK_MODULES
    PkgConfig::SPDK_BDEV_MALLOC
    PkgConfig::SPDK_BDEV_NULL
    PkgConfig::SPDK_SOCK_POSIX
    PkgConfig::SPDK_ACCEL_IOAT
    PkgConfig::SPDK_IOAT

    PkgConfig::SPDK_EVENT
    PkgConfig::SPDK_EVENT_NVMF
    PkgConfig::SPDK_EVENT_NBD

    PkgConfig::SPDK_ENV_DPDK
    PkgConfig::SPDK_ENV_DPDK_RPC
)

# Keep SPDK module constructors and the utcp registration constructor. Each
# flag is spelt as no other link item is: CMake keeps one of equal items of the
# link graph, so ntcp-mux.pc's -Wl,--whole-archive (its DPDK drivers) and this
# one would collapse into one and leave both unwrapped.
target_link_libraries(spdk_combined INTERFACE
    -Wl,--no-as-needed,--whole-archive
    ${SPDK_MODULES} sock_userspace_tcp
    -Wl,--no-whole-archive,--no-as-needed
    evalsync::evalsync socket_mux m uuid ssl crypto aio
)
target_compile_definitions(spdk_combined INTERFACE SOCKET_MUX)

add_executable(nvmf_tgt_userspace
    nvmf_main.c
)

target_compile_options(nvmf_tgt_userspace PUBLIC
    ${PROFILING_FLAGS}
)

target_link_libraries(nvmf_tgt_userspace PUBLIC
    spdk_combined
)

target_link_options(nvmf_tgt_userspace PUBLIC

)

if(SPDK_WORKER_EXECUTION)
    target_sources(nvmf_tgt_userspace PRIVATE worker_execution.c)
    target_compile_definitions(nvmf_tgt_userspace PRIVATE SPDK_WORKER_EXECUTION)
    target_compile_definitions(sock_userspace_tcp PRIVATE SPDK_WORKER_EXECUTION)
    socket_mux_configure_workers_errno(nvmf_tgt_userspace sock_userspace_tcp)
endif()

if(SPDK_NATIVE_EXECUTION)
    target_sources(nvmf_tgt_userspace PRIVATE native_execution.c)
    target_compile_definitions(nvmf_tgt_userspace PRIVATE SPDK_NATIVE_EXECUTION)
    if(SPDK_NATIVE_BATCH)
        target_compile_definitions(nvmf_tgt_userspace PRIVATE SPDK_NATIVE_BATCH)
    endif()
endif()

if(SPDK_PDU_RECORD)
    target_sources(nvmf_tgt_userspace PRIVATE pdu_record.c)
    target_compile_definitions(nvmf_tgt_userspace PRIVATE SPDK_PDU_RECORD)
endif()

install(TARGETS nvmf_tgt_userspace)

add_executable(spdk_nvmf_perf
    nvmf_perf.c
)

target_compile_options(spdk_nvmf_perf PUBLIC
    ${PROFILING_FLAGS}
)

target_link_libraries(spdk_nvmf_perf PUBLIC
    spdk_combined
)

install(TARGETS spdk_nvmf_perf)

if(BUILD_TESTING)
    add_executable(spdk_mux_smoke ../tests/mux_smoke.c)
    target_link_libraries(spdk_mux_smoke PRIVATE spdk_combined)
    install(TARGETS spdk_mux_smoke RUNTIME DESTINATION libexec/spdk)
    add_executable(spdk_external_eal ../tests/external_eal.c)
    target_link_libraries(spdk_external_eal PRIVATE spdk_combined)
    add_executable(spdk_nvme_integrity ../tests/nvme_integrity.c)
    target_link_libraries(spdk_nvme_integrity PRIVATE spdk_combined)
    install(TARGETS spdk_external_eal spdk_nvme_integrity RUNTIME DESTINATION libexec/spdk)
    if(BACKEND STREQUAL "caladan" AND NOT SPDK_PDU_RECORD)
        # SIMULATED: utcp's source on doubles of socket-mux, whose library is
        # not linked, and a clock by --wrap: no runtime, EAL or NIC
        # (benchmarks.spdk.caladan.tests.receive-between). Without the
        # recorder, whose symbols are in that library and the NVMe-oF one.
        add_executable(spdk_receive_between ../tests/receive_between.c userspace_tcp/userspace_tcp.c)
        set_source_files_properties(../tests/receive_between.c PROPERTIES COMPILE_OPTIONS "-UNDEBUG;-Wall;-Wextra")
        target_include_directories(spdk_receive_between PRIVATE
            $<TARGET_PROPERTY:socket_mux,INTERFACE_INCLUDE_DIRECTORIES>)
        target_compile_definitions(spdk_receive_between PRIVATE
            $<TARGET_PROPERTY:socket_mux,INTERFACE_COMPILE_DEFINITIONS>)
        target_compile_options(spdk_receive_between PRIVATE
            $<TARGET_PROPERTY:socket_mux,INTERFACE_COMPILE_OPTIONS>)
        target_link_libraries(spdk_receive_between PRIVATE PkgConfig::SPDK_SOCK_POSIX PkgConfig::SPDK_ENV_DPDK)
        target_link_options(spdk_receive_between PRIVATE
            "LINKER:--wrap=spdk_env_get_core_count,--wrap=spdk_env_get_first_core"
            "LINKER:--wrap=spdk_env_get_next_core,--wrap=spdk_env_get_current_core"
            "LINKER:--wrap=spdk_get_ticks,--wrap=spdk_get_ticks_hz")
        add_test(NAME receive-between COMMAND spdk_receive_between)
        set_tests_properties(receive-between PROPERTIES TIMEOUT 30
            PASS_REGULAR_EXPRESSION "SIMULATED: utcp receives between long writes and reads: PASS")
    endif()
    if(BACKEND STREQUAL "ntcp")
        # Every owner ends on its reactor (benchmarks.spdk.ntcp.tests.loopback):
        # two reactors over ntcp's loopback-pair link, SPDK's cores by --wrap.
        add_executable(spdk_ntcp_owners ../tests/ntcp_owners.c)
        target_include_directories(spdk_ntcp_owners PRIVATE ${CMAKE_CURRENT_SOURCE_DIR})
        target_link_libraries(spdk_ntcp_owners PRIVATE spdk_combined)
        target_link_options(spdk_ntcp_owners PRIVATE
            "LINKER:--wrap=spdk_env_get_core_count,--wrap=spdk_env_get_first_core"
            "LINKER:--wrap=spdk_env_get_next_core,--wrap=spdk_env_get_current_core")
        add_test(NAME ntcp-owners COMMAND spdk_ntcp_owners)
        set_tests_properties(ntcp-owners PROPERTIES TIMEOUT 90)
    else()
        add_test(NAME mux-loopback COMMAND spdk_mux_smoke)
        set_tests_properties(mux-loopback PROPERTIES TIMEOUT 15)
    endif()
endif()

# Runtime EAL/network checks are run explicitly outside the Nix sandbox.
install(FILES ../tests/runtime_smoke.py DESTINATION libexec/spdk)
