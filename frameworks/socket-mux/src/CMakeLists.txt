set(_socket_mux_own socket_bench socket_mux stack_exec_backend socket_mux_tp ${BACKEND})
if (BACKEND STREQUAL "ix" OR BACKEND STREQUAL "mtcp")
    list(APPEND _socket_mux_own backend_context)
endif()
# The common files and the backend's own adapter; Nix's source of a backend
# holds no other (default.nix). They keep their place in the list that once
# compiled every adapter: archive member order sets each consumer's link layout.
set(_socket_mux_order caladan gvisor ix iip demikernel fstack ntcp rdma epoll_uring linux lyco mtcp
                       backend_context socket_bench socket_mux stack_exec_backend socket_mux_tp tas vpp)
if (NOT BACKEND IN_LIST _socket_mux_order AND NOT BACKEND STREQUAL "seastar")
    message(FATAL_ERROR "socket-mux backend '${BACKEND}' has no place in _socket_mux_order")
endif()
add_library(socket_mux)
foreach (_src ${_socket_mux_order})
    if (_src IN_LIST _socket_mux_own)
        target_sources(socket_mux PRIVATE ${_src}.c)
    endif()
endforeach()
# Linux's flow tracker, on DPDK's hash and mempool.
if (NOT BACKEND MATCHES "^(ntcp|rdma)$")
    target_sources(socket_mux PRIVATE latency_diag.c)
endif()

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

target_compile_options(socket_mux PRIVATE -Werror=return-type)
target_compile_options(socket_mux PUBLIC ${SANITIZER_FLAGS})

target_link_options(socket_mux PUBLIC ${SANITIZER_FLAGS})

target_link_libraries(socket_mux PUBLIC
    PkgConfig::DPDK
    Threads::Threads
)

if (NETSTACKBENCH_FIXED)
    target_compile_definitions(socket_mux PUBLIC NETSTACKBENCH_FIXED)
endif()

if (EXISTS "${CMAKE_CURRENT_LIST_DIR}/include/sb_settings.h")
    set(_sb_settings_header "${CMAKE_CURRENT_LIST_DIR}/include/sb_settings.h")
else()
    set(_sb_settings_header "${CMAKE_CURRENT_LIST_DIR}/../../settings/sb_settings.h")
    target_include_directories(socket_mux PUBLIC
        $<BUILD_INTERFACE:${CMAKE_CURRENT_LIST_DIR}/../../settings>)
endif()

target_include_directories(socket_mux PUBLIC
    $<BUILD_INTERFACE:${CMAKE_CURRENT_LIST_DIR}/include>
    $<INSTALL_INTERFACE:${CMAKE_INSTALL_FULL_INCLUDEDIR}>
)

if (BACKEND STREQUAL "gvisor")
    target_compile_definitions(socket_mux PUBLIC USE_GVISOR SOCKET_MUX_USE_NOTIFICATION)
    target_link_libraries(socket_mux PUBLIC PkgConfig::GVISOR)
elseif (BACKEND STREQUAL "demikernel")
    target_compile_definitions(socket_mux PUBLIC USE_DEMIKERNEL SOCKET_MUX_USE_NOTIFICATION)
    target_link_libraries(socket_mux PUBLIC PkgConfig::DEMIKERNEL)
elseif (BACKEND STREQUAL "ntcp")
    target_compile_definitions(socket_mux PUBLIC USE_NTCP SOCKET_MUX_USE_NOTIFICATION)
    target_link_libraries(socket_mux PUBLIC NtcpMux::ntcp_mux)
elseif (BACKEND STREQUAL "rdma")
    target_compile_definitions(socket_mux PUBLIC USE_RDMA SOCKET_MUX_USE_NOTIFICATION)
    target_link_libraries(socket_mux PUBLIC RdmaMux::rdma_mux)
elseif (BACKEND STREQUAL "fstack")
    target_compile_definitions(socket_mux PUBLIC USE_FSTACK SOCKET_MUX_USE_NOTIFICATION)
    # The native archive is a link option; legacy consumers (e.g. H2O) do
    # not propagate options through PRIVATE static dependencies (CMP0099).
    target_link_libraries(socket_mux PUBLIC PkgConfig::FSTACK)
elseif (BACKEND STREQUAL "iip")
    target_compile_definitions(socket_mux PUBLIC USE_IIP SOCKET_MUX_USE_NOTIFICATION)
    # iip.pc's flags (-O3 -UNDEBUG) compile iip.c alone, for the engine it
    # includes; the adapter's code after it takes the build type's NDEBUG back.
    set_source_files_properties(iip.c PROPERTIES
        INCLUDE_DIRECTORIES "$<TARGET_PROPERTY:PkgConfig::IIP,INTERFACE_INCLUDE_DIRECTORIES>"
        COMPILE_OPTIONS "$<TARGET_PROPERTY:PkgConfig::IIP,INTERFACE_COMPILE_OPTIONS>")
    string(TOUPPER "${CMAKE_BUILD_TYPE}" _iip_build_type)
    if(" ${CMAKE_C_FLAGS_${_iip_build_type}} " MATCHES " -DNDEBUG ")
        set_property(SOURCE iip.c APPEND PROPERTY COMPILE_DEFINITIONS IIP_ADAPTER_NDEBUG)
    endif()
    target_link_libraries(socket_mux PRIVATE $<LINK_ONLY:PkgConfig::IIP>)
elseif (BACKEND STREQUAL "vpp")
    target_compile_definitions(socket_mux PUBLIC USE_VPP SOCKET_MUX_USE_NOTIFICATION)
    target_link_libraries(socket_mux PRIVATE VPP::vppcom)
elseif (BACKEND STREQUAL "seastar")
    target_sources(socket_mux PRIVATE seastar.cc)
    target_compile_definitions(socket_mux PUBLIC USE_SEASTAR SOCKET_MUX_USE_NOTIFICATION)
    target_link_libraries(socket_mux PRIVATE Seastar::seastar)
elseif (BACKEND STREQUAL "caladan")
    target_compile_definitions(socket_mux PUBLIC USE_CALADAN SOCKET_MUX_USE_NOTIFICATION)
    target_link_libraries(socket_mux PUBLIC Caladan::runtime)
elseif (BACKEND STREQUAL "mtcp")
    target_compile_definitions(socket_mux PUBLIC
        USE_MTCP
        SOCKET_MUX_USE_NOTIFICATION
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
        SOCKET_MUX_USE_NOTIFICATION
    )
    target_link_libraries(socket_mux PUBLIC
        ix_socket
    )
elseif (BACKEND STREQUAL "tas")
    target_compile_definitions(socket_mux PUBLIC
        USE_TAS
        SOCKET_MUX_USE_NOTIFICATION
    )
    target_link_libraries(socket_mux PUBLIC
        tas_sockets
    )
elseif (BACKEND STREQUAL "linux")
    target_compile_definitions(socket_mux PUBLIC
        USE_LINUX
        SOCKET_MUX_USE_NOTIFICATION
    )
elseif (BACKEND STREQUAL "lyco")
    target_compile_definitions(socket_mux PUBLIC
        USE_LYCO
        SOCKET_MUX_USE_NOTIFICATION
    )
elseif (BACKEND STREQUAL "epoll_uring")
    find_package(PkgConfig REQUIRED)
    pkg_check_modules(URING REQUIRED liburing)

    target_compile_definitions(socket_mux PUBLIC
        USE_EPOLL_URING
        SOCKET_MUX_USE_COMPLETION
    )

    target_link_libraries(socket_mux PUBLIC
        ${URING_LINK_LIBRARIES}
    )

    target_link_directories(socket_mux PUBLIC
        ${URING_LIBRARY_DIRS}
    )

    target_include_directories(socket_mux PUBLIC
        ${URING_INCLUDE_DIRS}
    )
endif()

set_target_properties(socket_mux PROPERTIES PUBLIC_HEADER "${CMAKE_CURRENT_LIST_DIR}/include/gvisor.h;${CMAKE_CURRENT_LIST_DIR}/include/socket_mux_worker.h;${CMAKE_CURRENT_LIST_DIR}/include/socket_mux.h;${CMAKE_CURRENT_LIST_DIR}/include/caladan.h;${CMAKE_CURRENT_LIST_DIR}/include/seastar.h;${CMAKE_CURRENT_LIST_DIR}/include/backend.h;${CMAKE_CURRENT_LIST_DIR}/include/vpp.h;${CMAKE_CURRENT_LIST_DIR}/include/iip.h;${CMAKE_CURRENT_LIST_DIR}/include/fstack.h;${CMAKE_CURRENT_LIST_DIR}/include/demikernel.h;${CMAKE_CURRENT_LIST_DIR}/include/ntcp.h;${CMAKE_CURRENT_LIST_DIR}/include/rdma.h;${CMAKE_CURRENT_LIST_DIR}/include/ix.h;${CMAKE_CURRENT_LIST_DIR}/include/mtcp.h;${CMAKE_CURRENT_LIST_DIR}/include/tas.h;${CMAKE_CURRENT_LIST_DIR}/include/linux.h;${CMAKE_CURRENT_LIST_DIR}/include/lyco.h;${CMAKE_CURRENT_LIST_DIR}/include/epoll_uring.h;${_sb_settings_header}")

install(TARGETS socket_mux
    EXPORT SocketMuxTargets
    INCLUDES DESTINATION
)

# Force the single provider translation unit out of the archive even when an
# application references only stack_controller_run in the neutral runtime.
target_link_options(socket_mux INTERFACE "LINKER:--undefined=stack_exec_backend_init")
target_link_libraries(socket_mux PUBLIC StackExecutor::executor)
add_library(socket_mux_workers INTERFACE)
target_link_libraries(socket_mux_workers INTERFACE StackExecutor::workers socket_mux)
add_library(socket_mux_workers_errno INTERFACE)
target_link_libraries(socket_mux_workers_errno INTERFACE StackExecutor::workers_errno socket_mux)
install(TARGETS socket_mux_workers socket_mux_workers_errno EXPORT SocketMuxTargets)

install(EXPORT SocketMuxTargets DESTINATION ${CMAKE_INSTALL_LIBDIR}/socketmux)

# DPDK's capture tools attach to a primary process's shared memory; ntcp's
# EAL runs --in-memory, with nothing to attach to, and rdma has none.
if (NOT BACKEND MATCHES "^(ntcp|rdma)$")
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
endif()
