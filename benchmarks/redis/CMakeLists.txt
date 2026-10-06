cmake_minimum_required(VERSION 3.18)

project(redis LANGUAGES C CXX)

set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

# Set default build type if not specified
if(NOT CMAKE_BUILD_TYPE)
    set(CMAKE_BUILD_TYPE "RelWithDebInfo")
endif()

# Redis version information
set(REDIS_VERSION "7.2.0")
set(REDIS_GIT_SHA1 "00000000")
set(REDIS_GIT_DIRTY "0")

# Build options
option(USE_JEMALLOC "Use jemalloc allocator" ON)
option(USE_TCMALLOC "Use tcmalloc allocator" OFF)
option(USE_SYSTEMD "Enable systemd support" OFF)
option(BUILD_TLS "Enable TLS support" OFF)
option(BUILD_MODULES "Build Redis modules" ON)
option(USE_SANITIZER "Enable sanitizer (address, thread, undefined, memory)" OFF)
option(USE_BACKTRACE "Enable backtrace support" OFF)
option(PROFILING "Enable profiling" OFF)

# Find required packages
find_package(PkgConfig QUIET)

# Find evalsync package (required for benchmarking)
find_package(evalsync CONFIG REQUIRED)
find_package(SocketMux CONFIG REQUIRED)

# Platform detection
if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
    set(REDIS_DEFAULT_MALLOC "jemalloc")
else()
    set(REDIS_DEFAULT_MALLOC "libc")
endif()

# Set allocator
if(USE_JEMALLOC AND NOT USE_TCMALLOC)
    set(MALLOC_TYPE "jemalloc")
elseif(USE_TCMALLOC AND NOT USE_JEMALLOC)
    set(MALLOC_TYPE "tcmalloc")
else()
    set(MALLOC_TYPE "libc")
    set(USE_JEMALLOC OFF)
endif()

# Common compile flags
set(REDIS_CFLAGS
    -pedantic
    -Wall
    -W
    -Wno-missing-field-initializers
    -Werror=deprecated-declarations
    -Wstrict-prototypes
    -Wno-array-bounds
    -Wno-stringop-overflow
    -g
    -ggdb
)

# Optimization flags
if(CMAKE_BUILD_TYPE STREQUAL "Release")
    list(APPEND REDIS_CFLAGS -O3 -fno-omit-frame-pointer)
elseif(CMAKE_BUILD_TYPE STREQUAL "Debug")
    list(APPEND REDIS_CFLAGS -O0)
endif()

# Platform-specific flags
if(CMAKE_C_COMPILER_ID MATCHES "Clang")
    list(APPEND REDIS_CFLAGS -Wno-c11-extensions)
endif()

# Check for C11 atomic support
include(CheckCSourceCompiles)
check_c_source_compiles(
    "#include <stdatomic.h>
     int main() { return 0; }"
    HAVE_C11_ATOMIC
)

if(HAVE_C11_ATOMIC)
    list(APPEND REDIS_CFLAGS -std=gnu11)
else()
    list(APPEND REDIS_CFLAGS -std=c99)
    set(SKIP_VEC_SETS ON)
endif()

# ARM specific flags
if(CMAKE_SYSTEM_PROCESSOR MATCHES "^(aarch64|armv)")
    list(APPEND REDIS_CFLAGS -funwind-tables)
endif()

# Sanitizer support
if(USE_SANITIZER)
    if(USE_SANITIZER STREQUAL "address")
        list(APPEND REDIS_CFLAGS -fsanitize=address -fno-sanitize-recover=all -fno-omit-frame-pointer)
        list(APPEND REDIS_LDFLAGS -fsanitize=address)
        set(MALLOC_TYPE "libc")
    elseif(USE_SANITIZER STREQUAL "thread")
        list(APPEND REDIS_CFLAGS -fsanitize=thread -fno-sanitize-recover=all -fno-omit-frame-pointer)
        list(APPEND REDIS_LDFLAGS -fsanitize=thread)
    elseif(USE_SANITIZER STREQUAL "undefined")
        list(APPEND REDIS_CFLAGS -fsanitize=undefined -fno-sanitize-recover=all -fno-omit-frame-pointer)
        list(APPEND REDIS_LDFLAGS -fsanitize=undefined)
        set(MALLOC_TYPE "libc")
    elseif(USE_SANITIZER STREQUAL "memory")
        if(CMAKE_C_COMPILER_ID MATCHES "Clang")
            list(APPEND REDIS_CFLAGS -fsanitize=memory -fsanitize-memory-track-origins=2 -fno-sanitize-recover=all -fno-omit-frame-pointer)
            list(APPEND REDIS_LDFLAGS -fsanitize=memory)
            set(MALLOC_TYPE "libc")
        else()
            message(FATAL_ERROR "MemorySanitizer requires Clang")
        endif()
    endif()
endif()

# Profiling support
if(PROFILING)
    list(APPEND REDIS_CFLAGS
        -fno-omit-frame-pointer
        -fno-optimize-sibling-calls
        -fno-shrink-wrap
    )
endif()

# System libraries
set(REDIS_LIBS m)
if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
    list(APPEND REDIS_LIBS dl pthread rt)
    list(APPEND REDIS_LDFLAGS -rdynamic)
    if(CMAKE_SYSTEM_PROCESSOR MATCHES "^armv")
        list(APPEND REDIS_LIBS atomic)
    endif()
elseif(CMAKE_SYSTEM_NAME STREQUAL "Darwin")
    list(APPEND REDIS_LIBS dl)
elseif(CMAKE_SYSTEM_NAME STREQUAL "FreeBSD")
    list(APPEND REDIS_LIBS pthread execinfo)
elseif(CMAKE_SYSTEM_NAME STREQUAL "OpenBSD")
    list(APPEND REDIS_LIBS pthread)
    if(USE_BACKTRACE)
        list(APPEND REDIS_CFLAGS -DUSE_BACKTRACE -I/usr/local/include)
        list(APPEND REDIS_LDFLAGS -L/usr/local/lib)
        list(APPEND REDIS_LIBS execinfo)
    endif()
endif()

# TLS support
if(BUILD_TLS)
    find_package(OpenSSL REQUIRED)
    list(APPEND REDIS_CFLAGS -DUSE_OPENSSL=1)
    list(APPEND REDIS_LIBS OpenSSL::SSL OpenSSL::Crypto)
endif()

# Systemd support
if(USE_SYSTEMD)
    if(PkgConfig_FOUND)
        pkg_check_modules(SYSTEMD libsystemd)
        if(SYSTEMD_FOUND)
            list(APPEND REDIS_CFLAGS -DHAVE_LIBSYSTEMD ${SYSTEMD_CFLAGS})
            list(APPEND REDIS_LIBS ${SYSTEMD_LIBRARIES})
        endif()
    endif()
endif()

# Generate config.h after all variables are set
configure_file(cmake-config.h.in config.h)

# Generate release.h using the mkreleasehdr.sh script
add_custom_command(
    OUTPUT ${CMAKE_CURRENT_SOURCE_DIR}/src/release.h
    COMMAND cd ${CMAKE_CURRENT_SOURCE_DIR}/src && ./mkreleasehdr.sh
    DEPENDS ${CMAKE_CURRENT_SOURCE_DIR}/src/mkreleasehdr.sh
    WORKING_DIRECTORY ${CMAKE_CURRENT_SOURCE_DIR}/src
    COMMENT "Generating release.h with git information"
)

# Create a custom target for release.h
add_custom_target(generate_release_header DEPENDS ${CMAKE_CURRENT_SOURCE_DIR}/src/release.h)

# Dependencies directory
add_subdirectory(deps)

# Include directories
include_directories(
    ${CMAKE_BINARY_DIR}
    deps/hiredis
    deps/linenoise
    deps/lua/src
    deps/hdr_histogram
    deps/fpconv
    deps/fast_float
)

# Allocator setup
if(MALLOC_TYPE STREQUAL "jemalloc")
    list(APPEND REDIS_CFLAGS -DUSE_JEMALLOC)
    list(APPEND REDIS_LIBS jemalloc)
elseif(MALLOC_TYPE STREQUAL "tcmalloc")
    list(APPEND REDIS_CFLAGS -DUSE_TCMALLOC)
    list(APPEND REDIS_LIBS tcmalloc)
endif()

# Vector sets support
if(NOT SKIP_VEC_SETS)
    list(APPEND REDIS_CFLAGS -DINCLUDE_VEC_SETS=1)
    set(REDIS_VEC_SETS_SOURCES
        modules/vector-sets/hnsw.c
        modules/vector-sets/vset.c
        modules/vector-sets/vset_config.c
    )
endif()

# Redis server sources
set(REDIS_SERVER_SOURCES
    src/redis_mux.c
    src/threads_mngr.c
    src/memory_prefetch.c
    src/adlist.c
    src/quicklist.c
    src/ae.c
    src/anet.c
    src/dict.c
    src/ebuckets.c
    src/eventnotifier.c
    src/iothread.c
    src/mstr.c
    src/kvstore.c
    src/server.c
    src/sds.c
    src/zmalloc.c
    src/lzf_c.c
    src/lzf_d.c
    src/pqsort.c
    src/zipmap.c
    src/sha1.c
    src/ziplist.c
    src/release.c
    src/networking.c
    src/util.c
    src/object.c
    src/db.c
    src/replication.c
    src/rdb.c
    src/t_string.c
    src/t_list.c
    src/t_set.c
    src/t_zset.c
    src/t_hash.c
    src/config.c
    src/aof.c
    src/pubsub.c
    src/multi.c
    src/debug.c
    src/sort.c
    src/intset.c
    src/syncio.c
    src/cluster.c
    src/cluster_legacy.c
    src/cluster_slot_stats.c
    src/cluster_asm.c
    src/estore.c
    src/fwtree.c
    src/crc16.c
    src/endianconv.c
    src/slowlog.c
    src/eval.c
    src/bio.c
    src/rio.c
    src/rand.c
    src/memtest.c
    src/syscheck.c
    src/crcspeed.c
    src/crccombine.c
    src/crc64.c
    src/bitops.c
    src/sentinel.c
    src/notify.c
    src/setproctitle.c
    src/blocked.c
    src/hyperloglog.c
    src/latency.c
    src/sparkline.c
    src/redis-check-rdb.c
    src/redis-check-aof.c
    src/geo.c
    src/lazyfree.c
    src/module.c
    src/evict.c
    src/expire.c
    src/geohash.c
    src/geohash_helper.c
    src/childinfo.c
    src/defrag.c
    src/siphash.c
    src/rax.c
    src/t_stream.c
    src/listpack.c
    src/localtime.c
    src/lolwut.c
    src/lolwut5.c
    src/lolwut6.c
    src/lolwut8.c
    src/acl.c
    src/tracking.c
    src/socket.c
    src/tls.c
    src/sha256.c
    src/timeout.c
    src/setcpuaffinity.c
    src/monotonic.c
    src/mt19937-64.c
    src/resp_parser.c
    src/call_reply.c
    src/script_lua.c
    src/script.c
    src/functions.c
    src/function_lua.c
    src/commands.c
    src/strl.c
    src/connection.c
    src/unix.c
    src/logreqres.c
    ${REDIS_VEC_SETS_SOURCES}
)

# Redis CLI sources
set(REDIS_CLI_SOURCES
    src/anet.c
    src/adlist.c
    src/dict.c
    src/redis-cli.c
    src/zmalloc.c
    src/release.c
    src/ae.c
    src/redisassert.c
    src/crcspeed.c
    src/crccombine.c
    src/crc64.c
    src/siphash.c
    src/crc16.c
    src/monotonic.c
    src/cli_common.c
    src/mt19937-64.c
    src/strl.c
    src/cli_commands.c
)

# Redis benchmark sources
set(REDIS_BENCHMARK_SOURCES
    src/ae.c
    src/anet.c
    src/redis-benchmark.c
    src/adlist.c
    src/dict.c
    src/zmalloc.c
    src/redisassert.c
    src/release.c
    src/crcspeed.c
    src/crccombine.c
    src/crc64.c
    src/siphash.c
    src/crc16.c
    src/monotonic.c
    src/cli_common.c
    src/mt19937-64.c
    src/strl.c
)

# Redis server executable
add_executable(redis-server ${REDIS_SERVER_SOURCES})
target_compile_options(redis-server PRIVATE ${REDIS_CFLAGS})
target_link_options(redis-server PRIVATE ${REDIS_LDFLAGS})
target_link_libraries(redis-server PRIVATE
    hiredis
    lua
    hdr_histogram
    fpconv
    fast_float
    xxhash
    evalsync
    ${REDIS_LIBS}
)

target_compile_definitions(redis-server PRIVATE REDIS_SOCKET_MUX=1)
socket_mux_configure_workers(redis-server lua hdr_histogram fpconv fast_float xxhash)

# Redis CLI executable
add_executable(redis-cli ${REDIS_CLI_SOURCES})
target_compile_options(redis-cli PRIVATE ${REDIS_CFLAGS})
target_link_options(redis-cli PRIVATE ${REDIS_LDFLAGS})
target_link_libraries(redis-cli PRIVATE
    hiredis
    linenoise
    hdr_histogram
    ${REDIS_LIBS}
)

# Redis benchmark executable
add_executable(redis-benchmark ${REDIS_BENCHMARK_SOURCES})
target_compile_options(redis-benchmark PRIVATE ${REDIS_CFLAGS})
target_link_options(redis-benchmark PRIVATE ${REDIS_LDFLAGS})
target_link_libraries(redis-benchmark PRIVATE
    hiredis
    hdr_histogram
    ${REDIS_LIBS}
)

# Ensure release.h is generated before building Redis executables (all include src/release.c)
add_dependencies(redis-server generate_release_header)
add_dependencies(redis-cli generate_release_header)
add_dependencies(redis-benchmark generate_release_header)

# Ensure jemalloc is built before Redis executables when using jemalloc
if(MALLOC_TYPE STREQUAL "jemalloc")
    add_dependencies(redis-server jemalloc)
    add_dependencies(redis-cli jemalloc)
    add_dependencies(redis-benchmark jemalloc)
endif()

# Sentinel, check-rdb, and check-aof are symlinks/copies of redis-server
add_custom_target(redis-sentinel ALL
    COMMAND ${CMAKE_COMMAND} -E copy $<TARGET_FILE:redis-server> redis-sentinel
    DEPENDS redis-server
)

add_custom_target(redis-check-rdb ALL
    COMMAND ${CMAKE_COMMAND} -E copy $<TARGET_FILE:redis-server> redis-check-rdb
    DEPENDS redis-server
)

add_custom_target(redis-check-aof ALL
    COMMAND ${CMAKE_COMMAND} -E copy $<TARGET_FILE:redis-server> redis-check-aof
    DEPENDS redis-server
)

# Install targets
install(TARGETS redis-server redis-cli redis-benchmark
    RUNTIME DESTINATION bin
)

install(PROGRAMS
    ${CMAKE_BINARY_DIR}/redis-sentinel
    ${CMAKE_BINARY_DIR}/redis-check-rdb
    ${CMAKE_BINARY_DIR}/redis-check-aof
    DESTINATION bin
)

install(FILES worker.conf DESTINATION share/redis)

# Testing
enable_testing()
add_test(NAME redis-test COMMAND ${CMAKE_SOURCE_DIR}/runtest)
