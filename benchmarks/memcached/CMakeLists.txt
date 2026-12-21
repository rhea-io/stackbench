cmake_minimum_required(VERSION 3.18)

project(memcached LANGUAGES C VERSION 1.6.39)

set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

if(NOT CMAKE_SYSTEM_NAME STREQUAL "Linux")
  message(FATAL_ERROR "This CMake build targets Linux only (stackbench).")
endif()

# cmake/stackbench-config.h.in holds what upstream's configure detects on x86-64
# with gcc or clang (little-endian, 8-byte pointers, GCC __sync atomics).
if(NOT CMAKE_SYSTEM_PROCESSOR STREQUAL "x86_64"
   OR NOT CMAKE_SIZEOF_VOID_P EQUAL 8
   OR NOT CMAKE_C_BYTE_ORDER STREQUAL "LITTLE_ENDIAN"
   OR NOT CMAKE_C_COMPILER_ID MATCHES "^(GNU|Clang)$")
  message(FATAL_ERROR "cmake/stackbench-config.h.in holds configure's results for x86-64 "
    "with gcc or clang, not ${CMAKE_SYSTEM_PROCESSOR} (${CMAKE_C_BYTE_ORDER}, "
    "${CMAKE_SIZEOF_VOID_P}-byte pointers) with ${CMAKE_C_COMPILER_ID}.")
endif()

if(NOT CMAKE_BUILD_TYPE)
  set(CMAKE_BUILD_TYPE "RelWithDebInfo")
endif()

set(USE_SANITIZER "" CACHE STRING "Sanitizer: address, thread, undefined, memory, or empty for off")
option(PROFILING "Enable profiling-friendly compile flags" OFF)

find_package(LibeventMux CONFIG REQUIRED)

find_package(Threads REQUIRED)
find_package(evalsync CONFIG REQUIRED)

set(MC_VERSION ${PROJECT_VERSION})
configure_file(
  ${CMAKE_CURRENT_SOURCE_DIR}/cmake/stackbench-config.h.in
  ${CMAKE_CURRENT_BINARY_DIR}/config.h
  @ONLY
)

# No -std: upstream's configure adds none on this compiler (AC_PROG_CC_C99 would
# ask for -std=gnu99 at most), so the compiler's GNU default, as in the stock build.
set(MC_CFLAGS
  -Wall
  -Wextra
  -Wno-unused-parameter
  -Wno-missing-field-initializers
  -D_GNU_SOURCE
  -DHAVE_CONFIG_H
)

# Stackbench's build types (deps/libs/build-type): Release -O3 without debug info,
# RelWithDebInfo -O2 with it.
if(CMAKE_BUILD_TYPE STREQUAL "Release")
  list(APPEND MC_CFLAGS -O3)
elseif(CMAKE_BUILD_TYPE STREQUAL "Debug")
  list(APPEND MC_CFLAGS -O0 -g)
else()
  list(APPEND MC_CFLAGS -O2 -g)
endif()

if(USE_SANITIZER)
  if(USE_SANITIZER STREQUAL "address")
    list(APPEND MC_CFLAGS -fsanitize=address -fno-sanitize-recover=all -fno-omit-frame-pointer)
    set(MC_SAN_LDFLAGS -fsanitize=address)
  elseif(USE_SANITIZER STREQUAL "thread")
    list(APPEND MC_CFLAGS -fsanitize=thread -fno-sanitize-recover=all -fno-omit-frame-pointer)
    set(MC_SAN_LDFLAGS -fsanitize=thread)
  elseif(USE_SANITIZER STREQUAL "undefined")
    list(APPEND MC_CFLAGS -fsanitize=undefined -fno-sanitize-recover=all -fno-omit-frame-pointer)
    set(MC_SAN_LDFLAGS -fsanitize=undefined)
  elseif(USE_SANITIZER STREQUAL "memory")
    if(CMAKE_C_COMPILER_ID MATCHES "Clang")
      list(APPEND MC_CFLAGS -fsanitize=memory -fsanitize-memory-track-origins=2 -fno-sanitize-recover=all -fno-omit-frame-pointer)
      set(MC_SAN_LDFLAGS -fsanitize=memory)
    else()
      message(FATAL_ERROR "MemorySanitizer requires Clang")
    endif()
  else()
    message(FATAL_ERROR "USE_SANITIZER must be one of: address, thread, undefined, memory")
  endif()
endif()

if(PROFILING)
  list(APPEND MC_CFLAGS
    -fno-omit-frame-pointer
    -fno-optimize-sibling-calls
    -fno-shrink-wrap
  )
endif()

set(MC_SOURCES
  memcached.c
  mux.c
  hash.c
  jenkins_hash.c
  murmur3_hash.c
  slabs.c
  items.c
  assoc.c
  thread.c
  daemon.c
  stats_prefix.c
  util.c
  cache.c
  bipbuffer.c
  base64.c
  logger.c
  crawler.c
  itoa_ljust.c
  slab_automove.c
  slabs_mover.c
  authfile.c
  restart.c
  proto_text.c
  proto_bin.c
)

add_library(memcached_objects OBJECT ${MC_SOURCES})
add_executable(memcached $<TARGET_OBJECTS:memcached_objects>)

target_compile_options(memcached_objects PRIVATE ${MC_CFLAGS})
target_include_directories(memcached_objects PRIVATE
  ${CMAKE_CURRENT_SOURCE_DIR}
  ${CMAKE_CURRENT_BINARY_DIR}
)
target_link_libraries(memcached_objects PUBLIC
  LibeventMux::event
  Threads::Threads
  evalsync
  m
)
target_link_libraries(memcached PRIVATE memcached_objects)
libevent_mux_configure_workers(memcached_objects)
libevent_mux_configure_workers(memcached)

if(MC_SAN_LDFLAGS)
  target_link_options(memcached PRIVATE ${MC_SAN_LDFLAGS})
endif()

install(TARGETS memcached RUNTIME DESTINATION bin)

include(CTest)
if(BUILD_TESTING AND STACK_EXECUTOR_BACKEND STREQUAL "ntcp")
  # ntcp's loopback-pair peer is an owner thread of the server's process: the
  # client is one more worker there (tests/ntcp_loopback.c).
  add_executable(memcached-ntcp-loopback $<TARGET_OBJECTS:memcached_objects> tests/ntcp_loopback.c)
  target_compile_options(memcached-ntcp-loopback PRIVATE -Wall -Wextra -Werror)
  target_link_libraries(memcached-ntcp-loopback PRIVATE memcached_objects Threads::Threads)
  target_link_options(memcached-ntcp-loopback PRIVATE
    "LINKER:--wrap=stack_workers_start,--wrap=lem_accept,--wrap=lem_read")
  libevent_mux_configure_workers(memcached-ntcp-loopback)
  set(MC_NTCP_RUN sh ${CMAKE_CURRENT_SOURCE_DIR}/tests/ntcp-loopback.sh)
  set(MC_NTCP_ARGS -U 0 -l 198.18.0.1 -p 11211 -m 64)
  # Two owners and two memcached threads: every flow is served by its owner.
  add_test(NAME memcached-ntcp-loopback COMMAND ${MC_NTCP_RUN} 0
    "memcached ntcp loopback: 8 connections served set/get with TCP_NODELAY"
    $<TARGET_FILE:memcached-ntcp-loopback> -t 2 ${MC_NTCP_ARGS})
  # One memcached thread for two owners: the group is refused.
  add_test(NAME memcached-ntcp-owners COMMAND ${MC_NTCP_RUN} 1
    "Can't create workers: Operation not supported"
    $<TARGET_FILE:memcached-ntcp-loopback> -t 1 ${MC_NTCP_ARGS})
  set_tests_properties(memcached-ntcp-loopback memcached-ntcp-owners PROPERTIES TIMEOUT 90
    ENVIRONMENT "NTCP_MUX_CONFIG=${CMAKE_CURRENT_SOURCE_DIR}/tests/ntcp-loopback.json")
elseif(BUILD_TESTING)
  find_package(Python3 COMPONENTS Interpreter REQUIRED)
  add_test(NAME memcached-native COMMAND ${Python3_EXECUTABLE}
    ${CMAKE_CURRENT_SOURCE_DIR}/tests/protocol.py $<TARGET_FILE:memcached>)
  set_tests_properties(memcached-native PROPERTIES TIMEOUT 90)
endif()
