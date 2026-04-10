cmake_minimum_required(VERSION 3.18)

project(wrk2 LANGUAGES C)

set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

if(NOT CMAKE_BUILD_TYPE)
    set(CMAKE_BUILD_TYPE "RelWithDebInfo")
endif()

if(NOT CMAKE_SYSTEM_NAME STREQUAL "Linux")
    message(FATAL_ERROR "This CMake build is intended for Linux only (matches stackbench targets).")
endif()

set(USE_SANITIZER "" CACHE STRING "Sanitizer: address, thread, undefined, memory, or empty for off")
option(PROFILING "Enable profiling-friendly compile flags" OFF)

# --- Find dependencies ---
find_package(PkgConfig REQUIRED)
find_package(OpenSSL REQUIRED COMPONENTS SSL Crypto)
find_package(Threads REQUIRED)
find_package(evalsync CONFIG REQUIRED)

# LuaJIT via pkg-config (provided by Nix)
pkg_check_modules(LUAJIT REQUIRED luajit)

# --- Compile flags (from wrk2 Makefile) ---
set(WRK2_CFLAGS
    -std=c99
    -Wall
    -D_REENTRANT
    -D_POSIX_C_SOURCE=200112L
    -D_BSD_SOURCE
    -g
)

if(CMAKE_BUILD_TYPE STREQUAL "Release")
    list(APPEND WRK2_CFLAGS -O2)
elseif(CMAKE_BUILD_TYPE STREQUAL "Debug")
    list(APPEND WRK2_CFLAGS -O0)
else()
    list(APPEND WRK2_CFLAGS -O2)
endif()

# -Wl,-E exports all symbols — required for LuaJIT FFI.
set(WRK2_LDFLAGS -Wl,-E)

if(USE_SANITIZER)
    if(USE_SANITIZER STREQUAL "address")
        list(APPEND WRK2_CFLAGS -fsanitize=address -fno-sanitize-recover=all -fno-omit-frame-pointer)
        list(APPEND WRK2_LDFLAGS -fsanitize=address)
    elseif(USE_SANITIZER STREQUAL "thread")
        list(APPEND WRK2_CFLAGS -fsanitize=thread -fno-sanitize-recover=all -fno-omit-frame-pointer)
        list(APPEND WRK2_LDFLAGS -fsanitize=thread)
    elseif(USE_SANITIZER STREQUAL "undefined")
        list(APPEND WRK2_CFLAGS -fsanitize=undefined -fno-sanitize-recover=all -fno-omit-frame-pointer)
        list(APPEND WRK2_LDFLAGS -fsanitize=undefined)
    elseif(USE_SANITIZER STREQUAL "memory")
        if(CMAKE_C_COMPILER_ID MATCHES "Clang")
            list(APPEND WRK2_CFLAGS -fsanitize=memory -fsanitize-memory-track-origins=2 -fno-sanitize-recover=all -fno-omit-frame-pointer)
            list(APPEND WRK2_LDFLAGS -fsanitize=memory)
        else()
            message(FATAL_ERROR "MemorySanitizer requires Clang")
        endif()
    else()
        message(FATAL_ERROR "USE_SANITIZER must be one of: address, thread, undefined, memory")
    endif()
    if(CMAKE_BUILD_TYPE STREQUAL "Debug")
        list(APPEND WRK2_CFLAGS -U_FORTIFY_SOURCE)
    endif()
endif()

if(PROFILING)
    list(APPEND WRK2_CFLAGS
        -fno-omit-frame-pointer
        -fno-optimize-sibling-calls
        -fno-shrink-wrap
    )
endif()

# --- Lua bytecode compilation ---
# wrk.lua is compiled to a linkable object via luajit -b.
find_program(LUAJIT_BIN luajit REQUIRED)

add_custom_command(
    OUTPUT ${CMAKE_CURRENT_BINARY_DIR}/bytecode.o
    COMMAND ${LUAJIT_BIN} -b
            ${CMAKE_CURRENT_SOURCE_DIR}/src/wrk.lua
            ${CMAKE_CURRENT_BINARY_DIR}/bytecode.o
    DEPENDS ${CMAKE_CURRENT_SOURCE_DIR}/src/wrk.lua
    COMMENT "Compiling wrk.lua to bytecode object"
)

# --- Source files ---
set(WRK2_SOURCES
    src/wrk.c
    src/net.c
    src/ssl.c
    src/http_parser.c
    src/ae.c
    src/aprintf.c
    src/stats.c
    src/script.c
    src/units.c
    src/zmalloc.c
    src/tinymt64.c
    src/hdr_histogram.c
)

add_executable(wrk2
    ${WRK2_SOURCES}
    ${CMAKE_CURRENT_BINARY_DIR}/bytecode.o
)

target_compile_options(wrk2 PRIVATE ${WRK2_CFLAGS} ${LUAJIT_CFLAGS_OTHER})
target_link_options(wrk2 PRIVATE ${WRK2_LDFLAGS})

target_include_directories(wrk2 PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/src
    ${LUAJIT_INCLUDE_DIRS}
)

target_link_libraries(wrk2 PRIVATE
    ${LUAJIT_LIBRARIES}
    OpenSSL::SSL
    OpenSSL::Crypto
    Threads::Threads
    evalsync
    dl
    m
)

install(TARGETS wrk2 RUNTIME DESTINATION bin)
