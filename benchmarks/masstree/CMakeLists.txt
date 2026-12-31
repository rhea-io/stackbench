cmake_minimum_required(VERSION 3.18)

project(masstree LANGUAGES C CXX)

set(CACHE_LINE_SIZE 64)
set(MASSTREE_MAXKEYLEN 255)
option(PRECONDITIONS "enable precondition" OFF)
option(INVARIANTS "enable invariants" OFF)
option(ASSERTIONS "enable assertions" OFF)
option(FORCE_ASSERTIONS "force enable assertions" OFF)

set(SANITIZER "" CACHE STRING "enable sanitizer (address, thread, or empty for none)")
set_property(CACHE SANITIZER PROPERTY STRINGS "" "address" "thread")
option(PROFILING "compile binary for profiling" OFF)
option(TRACEPOINT "compile lttng tracepoint" OFF)
set(LATENCY_RECORD "" CACHE PATH "deps/latency-record for mtd on Linux or ntcp")

set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

find_package(SocketMux REQUIRED)

find_package(evalsync CONFIG REQUIRED)

# cmake-config.h.in fixes configure.ac's detections to the values they have here.
if (NOT (CMAKE_SYSTEM_NAME STREQUAL "Linux"
         AND CMAKE_SYSTEM_PROCESSOR STREQUAL "x86_64"
         AND CMAKE_SIZEOF_VOID_P EQUAL 8
         AND CMAKE_CXX_BYTE_ORDER STREQUAL "LITTLE_ENDIAN"
         AND CMAKE_CXX_COMPILER_ID MATCHES "^(GNU|Clang)$"))
    message(FATAL_ERROR "cmake-config.h.in holds for x86-64 Linux (LP64, little-endian) with GCC or Clang, "
        "not ${CMAKE_SYSTEM_NAME} ${CMAKE_SYSTEM_PROCESSOR} (void* ${CMAKE_SIZEOF_VOID_P} bytes, "
        "${CMAKE_CXX_BYTE_ORDER}) with ${CMAKE_CXX_COMPILER_ID}")
endif()

configure_file(cmake-config.h.in config.h)

set_source_files_properties(clp.c PROPERTIES LANGUAGE CXX)

if (PROFILING)
    set(PROFILING_FLAGS
        -g
        -fno-omit-frame-pointer
        -fno-optimize-sibling-calls
        "$<$<CXX_COMPILER_ID:GNU>:-fno-shrink-wrap>"
    )
endif()

add_library(json STATIC
    json.cc
    string.cc
    straccum.cc
    str.cc
    msgpack.cc
    clp.c
    kvrandom.cc
    compiler.cc
    memdebug.cc
    kvthread.cc
)

target_precompile_headers(json PRIVATE
    ${CMAKE_BINARY_DIR}/config.h
)

target_compile_options(json PUBLIC
    ${PROFILING_FLAGS}
)

add_executable(mtd
    mtd.cc
    log.cc
    checkpoint.cc
    file.cc
    misc.cc
    query_masstree.cc
    value_string.cc
    value_array.cc
    value_versioned_array.cc
    string_slice.cc
    kvio.cc
    masstree_tp.cc
)

if (TRACEPOINT)
    find_package(LTTngUST REQUIRED)
    target_link_libraries(mtd PRIVATE
        LTTng::UST
    )

    target_compile_definitions(mtd PRIVATE
        TRACEPOINT_ENABLED
    )

    target_include_directories(mtd PRIVATE
        ${CMAKE_CURRENT_LIST_DIR}
    )
endif()

if (STACKBENCH_ETHDEV_RECORD)
    target_sources(mtd PRIVATE ethdev_record.cc ethdev_port.cc)
    target_compile_definitions(mtd PRIVATE STACKBENCH_ETHDEV_RECORD)
    target_link_options(mtd PRIVATE -Wl,--wrap=mux_accept,--wrap=mux_close,--wrap=mux_recv,--wrap=mux_send)
    add_executable(ethdev-join ethdev_join.cc)
    target_compile_features(ethdev-join PRIVATE cxx_std_17)
    install(TARGETS ethdev-join)
endif()

if (LATENCY_RECORD)
    # json holds kvthread.cc.
    target_compile_definitions(json PRIVATE MASSTREE_LATENCY_RECORD)
    target_compile_definitions(mtd PRIVATE MASSTREE_LATENCY_RECORD)
    target_include_directories(mtd PRIVATE ${LATENCY_RECORD})
    if (BACKEND STREQUAL "linux")
        target_sources(mtd PRIVATE record_linux.cc)
        target_include_directories(mtd PRIVATE ${NTCP_RECORD_INCLUDE})
        target_compile_definitions(mtd PRIVATE MASSTREE_RECORD_LINUX)
        target_link_options(mtd PRIVATE -Wl,--wrap=mux_listen,--wrap=mux_recv,--wrap=mux_epoll_wait)
    endif()
endif()

if (NOT SANITIZER STREQUAL "")
    set(SANITIZER_FLAGS
        -fsanitize=${SANITIZER}
        -fno-omit-frame-pointer
    )
    target_compile_options(mtd PRIVATE
        ${SANITIZER_FLAGS}
    )

    target_link_options(mtd PRIVATE
        ${SANITIZER_FLAGS}
    )
    message(STATUS "Sanitizer enabled: ${SANITIZER}")
endif()

target_link_libraries(mtd PRIVATE
    socket_mux
    json
    jemalloc
    evalsync
    # tcmalloc
)

target_precompile_headers(mtd PRIVATE
    ${CMAKE_BINARY_DIR}/config.h
)

target_compile_definitions(mtd PRIVATE
    SOCKET_MUX_ENABLED
)

set_property(TARGET mtd PROPERTY CXX_STANDARD 17)

add_executable(mtclient
    mtclient.cc
    misc.cc
    testrunner.cc
    kvio.cc
)

target_precompile_headers(mtclient PRIVATE
    ${CMAKE_BINARY_DIR}/config.h
)

target_link_libraries(mtclient PRIVATE
    json
)

set_property(TARGET mtclient PROPERTY CXX_STANDARD 17)

add_executable(mttest
    mttest.cc
    misc.cc
    checkpoint.cc
    query_masstree.cc
    value_string.cc
    value_array.cc
    value_versioned_array.cc
    string_slice.cc
    testrunner.cc
    kvio.cc
)

target_precompile_headers(mttest PRIVATE
    ${CMAKE_BINARY_DIR}/config.h
)

target_link_libraries(mttest PRIVATE
    json
)

set_property(TARGET mttest PROPERTY CXX_STANDARD 17)

install(TARGETS mttest mtclient mtd)

socket_mux_configure_workers(mtd json)
