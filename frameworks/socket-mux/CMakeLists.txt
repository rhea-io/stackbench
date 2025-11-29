cmake_minimum_required(VERSION 3.18)

project(socket_mux LANGUAGES C)

message(STATUS "C Compiler: ${CMAKE_C_COMPILER}")
message(STATUS "C Compiler ID: ${CMAKE_C_COMPILER_ID}")

list(APPEND CMAKE_MODULE_PATH "${CMAKE_CURRENT_LIST_DIR}/cmake")

set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

set(BACKEND "mtcp" CACHE STRING "applied stack backend, currently supports mtcp and linux")
set(SANITIZER "" CACHE STRING "enable sanitizer (address, thread, or empty for none)")
set_property(CACHE SANITIZER PROPERTY STRINGS "" "address" "thread")
option(TRACEPOINT "compile lttng tracepoint" OFF)
option(PROFILING "whether compile binary for profiling" OFF)
set(DPDK_SOURCE CACHE STRING "custom DPDK path")
option(NIX_BUILD "It's a nix build" OFF)

message("use DPDK from source: ${DPDK_SOURCE}")

if (NOT NIX_BUILD)
    if (BACKEND STREQUAL "mtcp")
        add_subdirectory(extern/mtcp)
    elseif (BACKEND STREQUAL "ix")
        add_subdirectory(extern/ix)
    elseif (BACKEND STREQUAL "tas")
        add_subdirectory(extern/tas)
    else()
        # Build DPDK if use the linux backend
        if (NOT EXISTS ${CMAKE_CURRENT_BINARY_DIR}/extern)
            file(MAKE_DIRECTORY ${CMAKE_CURRENT_BINARY_DIR}/extern)
        endif()

        execute_process(
            COMMAND ${CMAKE_COMMAND} ${CMAKE_CURRENT_SOURCE_DIR}/extern -DCMAKE_BUILD_TYPE=${CMAKE_BUILD_TYPE} -DPROFILING=${PROFILING} -DDUNE_MODE=${DUNE_MODE} -DDPDK_SOURCE=${DPDK_SOURCE}
            WORKING_DIRECTORY ${CMAKE_CURRENT_BINARY_DIR}/extern
        )
        execute_process(
            COMMAND ${CMAKE_COMMAND} --build . -j
            WORKING_DIRECTORY ${CMAKE_CURRENT_BINARY_DIR}/extern
        )
    endif()
else()
    if (BACKEND STREQUAL "mtcp")
        find_package(MTCP REQUIRED)
    elseif (BACKEND STREQUAL "ix")
        find_package(IX REQUIRED)
    elseif (BACKEND STREQUAL "tas")
        find_package(TAS REQUIRED)
    endif()
endif()

include(CMakePrintHelpers)

find_package(PkgConfig REQUIRED)
set(ENV{PKG_CONFIG_PATH} "${CMAKE_CURRENT_BINARY_DIR}/extern/cmake/dpdk/dpdk/lib64/pkgconfig:$ENV{PKG_CONFIG_PATH}")
set(ENV{PKG_CONFIG_PATH} "${CMAKE_CURRENT_BINARY_DIR}/extern/cmake/dpdk/dpdk/lib/x86_64-linux-gnu/pkgconfig:$ENV{PKG_CONFIG_PATH}")
set(ENV{PKG_CONFIG_PATH} "${CMAKE_CURRENT_BINARY_DIR}/extern/cmake/dpdk/dpdk/lib/pkgconfig:$ENV{PKG_CONFIG_PATH}")
pkg_check_modules(DPDK REQUIRED IMPORTED_TARGET libdpdk)

include(GNUInstallDirs)
configure_file(${CMAKE_CURRENT_LIST_DIR}/cmake/SocketMuxConfig.cmake.in SocketMuxConfig.cmake @ONLY)
install(FILES "${CMAKE_CURRENT_BINARY_DIR}/SocketMuxConfig.cmake"
    DESTINATION ${CMAKE_INSTALL_FULL_LIBDIR}/socketmux
)

add_subdirectory(src)
