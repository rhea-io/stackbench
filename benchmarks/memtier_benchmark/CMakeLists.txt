cmake_minimum_required(VERSION 3.15)
project(memtier_benchmark VERSION 2.1.4 LANGUAGES CXX C)

# Options
option(USE_TLS "Enable TLS/SSL support" ON)
option(PROFILING "compile binary for profiling" OFF)
option(NIX_BUILD "It's a nix build" OFF)

# Set C++ standard
set(CMAKE_CXX_STANDARD 11)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

# Set build flags
if (PROFILING)
    set(PROFILING_FLAGS
        -g
        -fno-omit-frame-pointer
        -fno-optimize-sibling-calls
        -fno-shrink-wrap
    )
    target_compile_options(${PROJECT_NAME} PRIVATE ${PROFILING_FLAGS})
endif()

set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

# Find required packages
find_package(PkgConfig REQUIRED)
find_package(Threads REQUIRED)

# Required libraries
pkg_check_modules(PCRE REQUIRED libpcre)
find_package(ZLIB REQUIRED)
find_package(PkgConfig REQUIRED)
pkg_check_modules(LIBEVENT REQUIRED libevent>=2.0.10)

# evalsync library
find_package(evalsync CONFIG REQUIRED)

# Optional TLS support
if(USE_TLS)
    find_package(OpenSSL REQUIRED COMPONENTS SSL Crypto)
    pkg_check_modules(LIBEVENT_OPENSSL REQUIRED libevent_openssl>=2.0.10)
    add_compile_definitions(USE_TLS)
endif()

# Define HAVE_CONFIG_H so config.h gets included
add_compile_definitions(HAVE_CONFIG_H)

# Feature detection
include(CheckIncludeFiles)
include(CheckFunctionExists)
include(CheckSymbolExists)

# Check for headers
check_include_files("assert.h" HAVE_ASSERT_H)
check_include_files("dirent.h" HAVE_DIRENT_H)
check_include_files("dlfcn.h" HAVE_DLFCN_H)
check_include_files("event2/event.h" HAVE_EVENT2_EVENT_H)
check_include_files("fcntl.h" HAVE_FCNTL_H)
check_include_files("getopt.h" HAVE_GETOPT_H)
check_include_files("inttypes.h" HAVE_INTTYPES_H)
check_include_files("limits.h" HAVE_LIMITS_H)
check_include_files("malloc.h" HAVE_MALLOC_H)
check_include_files("memory.h" HAVE_MEMORY_H)
check_include_files("netinet/tcp.h" HAVE_NETINET_TCP_H)
check_include_files("pcre.h" HAVE_PCRE_H)
check_include_files("pthread.h" HAVE_PTHREAD_H)
check_include_files("stdint.h" HAVE_STDINT_H)
check_include_files("stdlib.h" HAVE_STDLIB_H)
check_include_files("strings.h" HAVE_STRINGS_H)
check_include_files("string.h" HAVE_STRING_H)
check_include_files("sys/socket.h" HAVE_SYS_SOCKET_H)
check_include_files("sys/stat.h" HAVE_SYS_STAT_H)
check_include_files("sys/time.h" HAVE_SYS_TIME_H)
check_include_files("sys/types.h" HAVE_SYS_TYPES_H)
check_include_files("unistd.h" HAVE_UNISTD_H)
check_include_files("utime.h" HAVE_UTIME_H)
check_include_files("zlib.h" HAVE_ZLIB_H)

# Check for functions
check_function_exists("drand48" HAVE_DRAND48)
check_function_exists("gettimeofday" HAVE_GETTIMEOFDAY)
check_function_exists("malloc" HAVE_MALLOC)
check_function_exists("memchr" HAVE_MEMCHR)
check_function_exists("memset" HAVE_MEMSET)
check_function_exists("random_r" HAVE_RANDOM_R)
check_function_exists("socket" HAVE_SOCKET)
check_function_exists("strerror" HAVE_STRERROR)
check_function_exists("strerror_r" HAVE_STRERROR_R)

# Check for symbol declarations
check_symbol_exists("strerror_r" "string.h" HAVE_DECL_STRERROR_R)

# Set other standard defines
set(STDC_HEADERS 1)

# Generate config.h
configure_file(
    ${CMAKE_CURRENT_SOURCE_DIR}/config.h.in
    ${CMAKE_CURRENT_BINARY_DIR}/config.h
    @ONLY
)

# Include directories
include_directories(${CMAKE_CURRENT_BINARY_DIR})
include_directories(${CMAKE_CURRENT_SOURCE_DIR})
include_directories(deps/hdr_histogram)

# Source files
set(MEMTIER_SOURCES
    memtier_benchmark.cpp
    memtier_benchmark.h
    client.cpp
    client.h
    cluster_client.cpp
    cluster_client.h
    shard_connection.cpp
    shard_connection.h
    connections_manager.h
    run_stats_types.cpp
    run_stats_types.h
    run_stats.cpp
    run_stats.h
    JSON_handler.cpp
    JSON_handler.h
    protocol.cpp
    protocol.h
    obj_gen.cpp
    obj_gen.h
    item.cpp
    item.h
    file_io.cpp
    file_io.h
    config_types.cpp
    config_types.h
    # HDR histogram sources
    deps/hdr_histogram/hdr_histogram_log.c
    deps/hdr_histogram/hdr_histogram_log.h
    deps/hdr_histogram/byteorder.h
    deps/hdr_histogram/hdr_histogram.c
    deps/hdr_histogram/hdr_histogram.h
    deps/hdr_histogram/hdr_time.c
    deps/hdr_histogram/hdr_time.h
    deps/hdr_histogram/hdr_encoding.c
    deps/hdr_histogram/hdr_encoding.h
)

# Create executable
add_executable(${PROJECT_NAME} ${MEMTIER_SOURCES})

# Link libraries
target_link_libraries(${PROJECT_NAME}
    PRIVATE
    ${PCRE_LIBRARIES}
    ZLIB::ZLIB
    ${LIBEVENT_LIBRARIES}
    Threads::Threads
    evalsync
    m  # math library
)

# Add library paths
target_link_directories(${PROJECT_NAME} PRIVATE
    ${PCRE_LIBRARY_DIRS}
    ${LIBEVENT_LIBRARY_DIRS}
)

# Add include paths
target_include_directories(${PROJECT_NAME} PRIVATE
    ${PCRE_INCLUDE_DIRS}
    ${LIBEVENT_INCLUDE_DIRS}
)

# Compile flags
target_compile_options(${PROJECT_NAME} PRIVATE
    ${PCRE_CFLAGS_OTHER}
    ${LIBEVENT_CFLAGS_OTHER}
    -Wno-return-type
)

# TLS support
if(USE_TLS)
    target_link_libraries(${PROJECT_NAME} PRIVATE
        ${LIBEVENT_OPENSSL_LIBRARIES}
        OpenSSL::SSL
        OpenSSL::Crypto
    )
    target_link_directories(${PROJECT_NAME} PRIVATE
        ${LIBEVENT_OPENSSL_LIBRARY_DIRS}
    )
    target_include_directories(${PROJECT_NAME} PRIVATE
        ${LIBEVENT_OPENSSL_INCLUDE_DIRS}
    )
    target_compile_options(${PROJECT_NAME} PRIVATE
        ${LIBEVENT_OPENSSL_CFLAGS_OTHER}
    )
endif()

# Installation
install(TARGETS ${PROJECT_NAME} RUNTIME DESTINATION bin)
install(FILES memtier_benchmark.1 DESTINATION share/man/man1)

# Bash completion
if(NOT NIX_BUILD)
    # For non-Nix builds, try to find bash-completion
    pkg_check_modules(BASH_COMPLETION bash-completion>=2.0)
    if(BASH_COMPLETION_FOUND)
        pkg_get_variable(BASH_COMPLETION_DIR bash-completion completionsdir)
    else()
        set(BASH_COMPLETION_DIR "${CMAKE_INSTALL_PREFIX}/share/bash-completion/completions")
    endif()
    install(FILES bash-completion/memtier_benchmark DESTINATION ${BASH_COMPLETION_DIR})
endif()
