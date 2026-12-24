cmake_minimum_required(VERSION 3.18)

project(socket_mux LANGUAGES C)

message(STATUS "C Compiler: ${CMAKE_C_COMPILER}")
message(STATUS "C Compiler ID: ${CMAKE_C_COMPILER_ID}")

list(APPEND CMAKE_MODULE_PATH "${CMAKE_CURRENT_LIST_DIR}/cmake")

set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

set(BACKEND "mtcp" CACHE STRING "applied stack backend, currently supports mtcp, ix, tas, linux, lyco, epoll_uring, caladan, seastar, vpp, iip, fstack, ntcp, rdma")
set(SANITIZER "" CACHE STRING "enable sanitizer (address, thread, or empty for none)")
set_property(CACHE SANITIZER PROPERTY STRINGS "" "address" "thread")
option(TRACEPOINT "compile lttng tracepoint" OFF)
option(PROFILING "whether compile binary for profiling" OFF)
option(MUX_LATENCY_TRACE "Enable compile-time latency breakdown flight recorder" OFF)

if (BACKEND STREQUAL "vpp")
    find_package(VPPCom REQUIRED)
elseif (BACKEND STREQUAL "seastar")
    enable_language(CXX)
    set(CMAKE_CXX_STANDARD 23)
    set(CMAKE_CXX_STANDARD_REQUIRED ON)
    find_package(Seastar CONFIG REQUIRED)
elseif (BACKEND STREQUAL "caladan")
    find_package(Caladan CONFIG REQUIRED)
elseif (BACKEND STREQUAL "mtcp")
    find_package(MTCP REQUIRED)
elseif (BACKEND STREQUAL "ix")
    find_package(IX REQUIRED)
elseif (BACKEND STREQUAL "tas")
    find_package(TAS REQUIRED)
endif()

include(CMakePrintHelpers)

find_package(Threads REQUIRED)
find_package(StackExecutor CONFIG REQUIRED)

find_package(PkgConfig REQUIRED)
if (BACKEND STREQUAL "ntcp")
    # The shim links its own DPDK (FindNtcpMux.cmake); socket-mux none.
    find_package(NtcpMux REQUIRED)
    add_library(PkgConfig::DPDK INTERFACE IMPORTED)
elseif (BACKEND STREQUAL "rdma")
    if (MUX_LATENCY_TRACE)
        message(FATAL_ERROR "the rdma backend has no latency trace")
    endif()
    # Verbs only, no DPDK.
    find_package(RdmaMux REQUIRED)
    add_library(PkgConfig::DPDK INTERFACE IMPORTED)
else()
    pkg_check_modules(DPDK REQUIRED IMPORTED_TARGET libdpdk)
endif()
if (BACKEND STREQUAL "gvisor")
    pkg_check_modules(GVISOR REQUIRED IMPORTED_TARGET gvisor-netstack)
elseif (BACKEND STREQUAL "demikernel")
    pkg_check_modules(DEMIKERNEL REQUIRED IMPORTED_TARGET demikernel)
elseif (BACKEND STREQUAL "fstack")
    pkg_check_modules(FSTACK REQUIRED IMPORTED_TARGET fstack)
elseif (BACKEND STREQUAL "iip")
    pkg_check_modules(IIP REQUIRED IMPORTED_TARGET iip)
endif()

include(GNUInstallDirs)
configure_file(${CMAKE_CURRENT_LIST_DIR}/cmake/SocketMuxConfig.cmake.in SocketMuxConfig.cmake @ONLY)
install(FILES "${CMAKE_CURRENT_BINARY_DIR}/SocketMuxConfig.cmake"
    DESTINATION ${CMAKE_INSTALL_FULL_LIBDIR}/socketmux
)

add_subdirectory(src)

include(cmake/SocketMuxWorkers.cmake)
install(FILES cmake/SocketMuxWorkers.cmake cmake/FindVPPCom.cmake cmake/FindNtcpMux.cmake cmake/FindRdmaMux.cmake DESTINATION ${CMAKE_INSTALL_LIBDIR}/socketmux)
