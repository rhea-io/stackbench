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
option(NIX_BUILD "It's a nix build" OFF)
option(IO_URING "It's a nix build" OFF)

set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

if (NOT NIX_BUILD)
    add_subdirectory(socket_mux)
else()
    find_package(SocketMux REQUIRED)
endif()

find_package(evalsync CONFIG REQUIRED)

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

if (IO_URING)
    target_link_libraries(mtd PRIVATE
        uring
    )

    target_compile_definitions(mtd PRIVATE
        USE_LIBURING
    )
endif()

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

include(CheckIncludeFile)
check_include_file(sys/epoll.h HAVE_SYS_EPOLL_H)

message(${HAVE_SYS_EPOLL_H})

target_compile_definitions(mtd PRIVATE
    HAVE_SYS_EPOLL_H=${HAVE_SYS_EPOLL_H}
)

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
