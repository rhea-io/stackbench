cmake_minimum_required(VERSION 3.18)

project(memcached LANGUAGES C VERSION 1.6.39)

set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

if(NOT CMAKE_SYSTEM_NAME STREQUAL "Linux")
  message(FATAL_ERROR "This CMake build targets Linux only (stackbench).")
endif()

if(NOT CMAKE_BUILD_TYPE)
  set(CMAKE_BUILD_TYPE "RelWithDebInfo")
endif()

set(USE_SANITIZER "" CACHE STRING "Sanitizer: address, thread, undefined, memory, or empty for off")
option(PROFILING "Enable profiling-friendly compile flags" OFF)

find_package(PkgConfig REQUIRED)
pkg_check_modules(LIBEVENT REQUIRED IMPORTED_TARGET libevent)

find_package(Threads REQUIRED)
find_package(evalsync CONFIG REQUIRED)
find_package(SocketMux CONFIG REQUIRED)

set(MC_VERSION ${PROJECT_VERSION})
configure_file(
  ${CMAKE_CURRENT_SOURCE_DIR}/cmake/stackbench-config.h.in
  ${CMAKE_CURRENT_BINARY_DIR}/config.h
  @ONLY
)

set(MC_CFLAGS
  -std=c99
  -Wall
  -Wextra
  -Wno-unused-parameter
  -Wno-missing-field-initializers
  -D_GNU_SOURCE
  -DHAVE_CONFIG_H
)

if(CMAKE_BUILD_TYPE STREQUAL "Release")
  list(APPEND MC_CFLAGS -O2)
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
  PkgConfig::LIBEVENT
  Threads::Threads
  evalsync
  m
)
target_link_libraries(memcached PRIVATE memcached_objects)
socket_mux_configure_workers(memcached_objects)
socket_mux_configure_workers(memcached)

if(MC_SAN_LDFLAGS)
  target_link_options(memcached PRIVATE ${MC_SAN_LDFLAGS})
endif()

install(TARGETS memcached RUNTIME DESTINATION bin)

include(CTest)
if(BUILD_TESTING)
  find_package(Python3 COMPONENTS Interpreter REQUIRED)
  add_test(NAME memcached-native COMMAND ${Python3_EXECUTABLE}
    ${CMAKE_CURRENT_SOURCE_DIR}/tests/protocol.py $<TARGET_FILE:memcached>)
  set_tests_properties(memcached-native PROPERTIES TIMEOUT 90)
endif()
