CMAKE_MINIMUM_REQUIRED(VERSION 3.15)
PROJECT(vnf-benchmark C)

set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

if(NOT CMAKE_SYSTEM_NAME STREQUAL "Linux")
  message(FATAL_ERROR "This CMake build targets Linux only (stackbench).")
endif()

if(NOT CMAKE_BUILD_TYPE)
  set(CMAKE_BUILD_TYPE "RelWithDebInfo")
endif()

set(USE_SANITIZER "" CACHE STRING "Sanitizer: address, thread, undefined, memory, or empty for off")
option(PROFILING "Enable profiling-friendly compile flags" OFF)
option(SEND_BATCH "Buffer packets and transmit them in bursts" ON)

set(CMAKE_C_FLAGS "${CMAKE_C_FLAGS} -Wall -Wextra")
set(CMAKE_C_FLAGS_RELEASE "-O3")
set(CMAKE_C_FLAGS_RELWITHDEBINFO "-O2 -g")
set(CMAKE_C_FLAGS_DEBUG "-O0 -g")

set(VNF_EXTRA_COMPILE_OPTIONS)
set(VNF_EXTRA_LINK_OPTIONS)

if(USE_SANITIZER)
  if(USE_SANITIZER STREQUAL "address")
    list(APPEND VNF_EXTRA_COMPILE_OPTIONS -fsanitize=address -fno-sanitize-recover=all -fno-omit-frame-pointer)
    list(APPEND VNF_EXTRA_LINK_OPTIONS -fsanitize=address)
  elseif(USE_SANITIZER STREQUAL "thread")
    list(APPEND VNF_EXTRA_COMPILE_OPTIONS -fsanitize=thread -fno-sanitize-recover=all -fno-omit-frame-pointer)
    list(APPEND VNF_EXTRA_LINK_OPTIONS -fsanitize=thread)
  elseif(USE_SANITIZER STREQUAL "undefined")
    list(APPEND VNF_EXTRA_COMPILE_OPTIONS -fsanitize=undefined -fno-sanitize-recover=all -fno-omit-frame-pointer)
    list(APPEND VNF_EXTRA_LINK_OPTIONS -fsanitize=undefined)
  elseif(USE_SANITIZER STREQUAL "memory")
    if(CMAKE_C_COMPILER_ID MATCHES "Clang")
      list(APPEND VNF_EXTRA_COMPILE_OPTIONS -fsanitize=memory -fsanitize-memory-track-origins=2 -fno-sanitize-recover=all -fno-omit-frame-pointer)
      list(APPEND VNF_EXTRA_LINK_OPTIONS -fsanitize=memory)
    else()
      message(FATAL_ERROR "MemorySanitizer requires Clang")
    endif()
  else()
    message(FATAL_ERROR "USE_SANITIZER must be one of: address, thread, undefined, memory")
  endif()
  if(CMAKE_BUILD_TYPE STREQUAL "Debug")
    list(APPEND VNF_EXTRA_COMPILE_OPTIONS -U_FORTIFY_SOURCE)
  endif()
endif()

if(PROFILING)
  list(APPEND VNF_EXTRA_COMPILE_OPTIONS
    -fno-omit-frame-pointer
    -fno-optimize-sibling-calls
    -fno-shrink-wrap
  )
endif()

if(SEND_BATCH)
  list(APPEND VNF_EXTRA_COMPILE_OPTIONS -DSEND_BATCH)
endif()

option(MLX5 "enable mlx5 driver support" ON)

find_package(PkgConfig REQUIRED)
pkg_check_modules(DPDK REQUIRED libdpdk)
pkg_check_modules(DPDK_STATIC QUIET libdpdk STATIC)
if (NOT DPDK_STATIC_FOUND)
  set(DPDK_STATIC_INCLUDE_DIRS ${DPDK_INCLUDE_DIRS})
  set(DPDK_STATIC_CFLAGS_OTHER ${DPDK_CFLAGS_OTHER})
endif()

find_package(Threads REQUIRED)

add_subdirectory(nf)
