add_library(socket_mux
    ix.c
    linux.c
    lyco.c
    mtcp.c
    socket_bench.c
    socket_mux.c
    socket_mux_tp.c
    tas.c
    latency_diag.c
)

if (PROFILING)
target_compile_options(socket_mux PUBLIC
    -g
    -gdwarf
    -fno-omit-frame-pointer
    -fno-optimize-sibling-calls
    "$<$<C_COMPILER_ID:GNU>:-fno-shrink-wrap>"
)

if (ENABLE_LIKWID)
    find_package(likwid REQUIRED)

    # For likwid marker API
    target_compile_definitions(socket_mux PUBLIC
        LIKWID_PERFMON
    )

    target_link_libraries(socket_mux PUBLIC
        likwid
    )
endif()

endif()

if (NOT SANITIZER STREQUAL "")
    set(SANITIZER_FLAGS
        -fsanitize=${SANITIZER}
        -fno-omit-frame-pointer
    )
    message(STATUS "Sanitizer enabled: ${SANITIZER}")
endif()

if (TRACEPOINT)
    find_package(LTTngUST REQUIRED)
    target_link_libraries(socket_mux PRIVATE
        LTTng::UST
    )

    target_compile_definitions(socket_mux PRIVATE
        TRACEPOINT_ENABLED
    )
endif()

target_compile_options(socket_mux PUBLIC ${SANITIZER_FLAGS})

target_link_options(socket_mux PUBLIC ${SANITIZER_FLAGS})

target_link_libraries(socket_mux PUBLIC
    PkgConfig::DPDK
)

target_include_directories(socket_mux PUBLIC
    $<BUILD_INTERFACE:${CMAKE_CURRENT_LIST_DIR}/include>
    $<INSTALL_INTERFACE:${CMAKE_INSTALL_FULL_INCLUDEDIR}>
)

if (BACKEND STREQUAL "mtcp")
    target_compile_definitions(socket_mux PUBLIC
        USE_MTCP
    )
    target_link_libraries(socket_mux PUBLIC
        mtcp
    )
    get_target_property(MTCP_INCLUDE_DIR mtcp INTERFACE_INCLUDE_DIRECTORIES)
    target_include_directories(socket_mux PUBLIC
        $<INSTALL_INTERFACE:${MTCP_INCLUDE_DIR}>
    )

elseif (BACKEND STREQUAL "ix")
    target_compile_definitions(socket_mux PUBLIC
        USE_IX
    )
    target_link_libraries(socket_mux PUBLIC
        ix_socket
    )
elseif (BACKEND STREQUAL "tas")
    target_compile_definitions(socket_mux PUBLIC
        USE_TAS
    )
    target_link_libraries(socket_mux PUBLIC
        tas_sockets
    )
elseif (BACKEND STREQUAL "linux")
    target_compile_definitions(socket_mux PUBLIC
        USE_LINUX
    )
elseif (BACKEND STREQUAL "lyco")
    target_compile_definitions(socket_mux PUBLIC
        USE_LYCO
    )
endif()

set_target_properties(socket_mux PROPERTIES PUBLIC_HEADER "${CMAKE_CURRENT_LIST_DIR}/include/socket_mux.h;${CMAKE_CURRENT_LIST_DIR}/include/backend.h;${CMAKE_CURRENT_LIST_DIR}/include/ix.h;${CMAKE_CURRENT_LIST_DIR}/include/mtcp.h;${CMAKE_CURRENT_LIST_DIR}/include/tas.h;${CMAKE_CURRENT_LIST_DIR}/include/linux.h;${CMAKE_CURRENT_LIST_DIR}/include/lyco.h")

install(TARGETS socket_mux
    EXPORT SocketMuxTargets
    INCLUDES DESTINATION
)

install(EXPORT SocketMuxTargets DESTINATION ${CMAKE_INSTALL_LIBDIR}/socketmux)

add_executable(pdump pdump.c)

target_link_libraries(pdump
    PkgConfig::DPDK
)

target_compile_options(pdump PUBLIC ${SANITIZER_FLAGS})
target_link_options(pdump PUBLIC ${SANITIZER_FLAGS})

if (PROFILING)
    target_compile_options(pdump PUBLIC
        -g
        -gdwarf
        -fno-omit-frame-pointer
        -fno-optimize-sibling-calls
        "$<$<C_COMPILER_ID:GNU>:-fno-shrink-wrap>"
    )
endif()

set_target_properties(pdump PROPERTIES LINKER_LANGUAGE C)

install(TARGETS pdump)

add_executable(dumpcap dumpcap.c)

target_link_libraries(dumpcap
    PkgConfig::DPDK
    pcap
)

target_compile_options(dumpcap PUBLIC ${SANITIZER_FLAGS})
target_link_options(dumpcap PUBLIC ${SANITIZER_FLAGS})

if (PROFILING)
    target_compile_options(dumpcap PUBLIC
        -g
        -gdwarf
        -fno-omit-frame-pointer
        -fno-optimize-sibling-calls
        "$<$<C_COMPILER_ID:GNU>:-fno-shrink-wrap>"
    )
endif()

set_target_properties(dumpcap PROPERTIES LINKER_LANGUAGE C)

install(TARGETS dumpcap)
