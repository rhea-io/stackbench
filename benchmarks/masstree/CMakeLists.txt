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

set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

find_package(SocketMux REQUIRED)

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

# The native C API is propagated by socket_mux; never link Caladan's pthread shim.
if(TARGET Caladan::runtime)
    target_sources(mtd PRIVATE caladan_support.c caladan_libc.cc)
    set_source_files_properties(caladan_support.c PROPERTIES SKIP_PRECOMPILE_HEADERS ON)
    # Prevent compiler builtin rewrites; libc fortify redirects are wrapped too.
    target_compile_options(mtd PRIVATE -fno-builtin)
    target_compile_options(json PRIVATE -fno-builtin)
    foreach(symbol malloc calloc realloc free posix_memalign
            _Znwm _Znam _ZdlPv _ZdaPv _ZdlPvm _ZdaPvm
            fflush puts fputs fwrite fputc putchar perror
            strtod strtol strtoll strtoul strtoull
            printf fprintf sprintf snprintf vsnprintf vsprintf vfprintf vprintf
            __isoc23_strtol __isoc23_strtoll __isoc23_strtoul __isoc23_strtoull
            __printf_chk __fprintf_chk __sprintf_chk __snprintf_chk
            __vfprintf_chk __vsprintf_chk __vsnprintf_chk)
        target_link_options(mtd PRIVATE "LINKER:--wrap=${symbol}")
    endforeach()
endif()

option(MASSTREE_CALADAN_NATIVE_TEST "Replace device/IOKernel and evalsync boundaries for hardware-free tests" OFF)
if(MASSTREE_CALADAN_NATIVE_TEST)
    if(NOT TARGET Caladan::runtime)
        message(FATAL_ERROR "Native test requires the Caladan backend")
    endif()
    set(caladan_source "${CMAKE_CURRENT_SOURCE_DIR}/../../stacks/caladan")
    target_sources(mtd PRIVATE tests/native.cc tests/cede.c
        "${caladan_source}/tests/unit/native_syscalls.c")
    set_source_files_properties(tests/cede.c
        "${caladan_source}/tests/unit/native_syscalls.c" PROPERTIES SKIP_PRECOMPILE_HEADERS ON)
    target_include_directories(mtd PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}")
    foreach(symbol mem_map_shm_rdonly connect open ioctl syscall_ioctl memfd_create
            evalsync_init_env evalsync_ready evalsync_measure_start evalsync_measure_end evalsync_stop
            masstree_spawn mux_epoll_wait mux_errno mux_accept mux_epoll_ctl mux_recv mux_send
            mux_caladan_worker_fini exit)
        target_link_options(mtd PRIVATE "LINKER:--wrap=${symbol}")
    endforeach()
endif()
