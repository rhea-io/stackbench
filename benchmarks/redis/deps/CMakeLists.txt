# Redis Dependencies CMakeLists.txt

# Build hiredis using its Makefile (like the original build system)
include(ExternalProject)

# Determine hiredis make flags
set(HIREDIS_MAKE_FLAGS)
if(BUILD_TLS)
    list(APPEND HIREDIS_MAKE_FLAGS "USE_SSL=1")
endif()

get_target_property(HIREDIS_WORKER_OPTIONS socket_mux_workers INTERFACE_COMPILE_OPTIONS)
if(HIREDIS_WORKER_OPTIONS)
    string(JOIN " " HIREDIS_WORKER_FLAGS ${HIREDIS_WORKER_OPTIONS})
endif()

# Build hiredis static library using ExternalProject
ExternalProject_Add(hiredis_external
    SOURCE_DIR ${CMAKE_CURRENT_SOURCE_DIR}/hiredis
    CONFIGURE_COMMAND ""
    BUILD_COMMAND make static ${HIREDIS_MAKE_FLAGS} "HIREDIS_CFLAGS=${CMAKE_C_FLAGS} ${HIREDIS_WORKER_FLAGS}" "HIREDIS_LDFLAGS=${CMAKE_EXE_LINKER_FLAGS}"
    INSTALL_COMMAND ""
    BUILD_IN_SOURCE 1
    BUILD_BYPRODUCTS
        ${CMAKE_CURRENT_SOURCE_DIR}/hiredis/libhiredis.a
        ${CMAKE_CURRENT_SOURCE_DIR}/hiredis/libhiredis_ssl.a
)

# Create imported library for hiredis
add_library(hiredis STATIC IMPORTED GLOBAL)
set_target_properties(hiredis PROPERTIES
    IMPORTED_LOCATION ${CMAKE_CURRENT_SOURCE_DIR}/hiredis/libhiredis.a
    INTERFACE_INCLUDE_DIRECTORIES ${CMAKE_CURRENT_SOURCE_DIR}/hiredis
)
add_dependencies(hiredis hiredis_external)

# Create imported library for hiredis_ssl if TLS is enabled
if(BUILD_TLS)
    add_library(hiredis_ssl STATIC IMPORTED GLOBAL)
    set_target_properties(hiredis_ssl PROPERTIES
        IMPORTED_LOCATION ${CMAKE_CURRENT_SOURCE_DIR}/hiredis/libhiredis_ssl.a
        INTERFACE_INCLUDE_DIRECTORIES ${CMAKE_CURRENT_SOURCE_DIR}/hiredis
    )
    add_dependencies(hiredis_ssl hiredis_external)
endif()

# Build linenoise
add_library(linenoise STATIC linenoise/linenoise.c)
target_include_directories(linenoise PUBLIC linenoise)

# Build lua
set(LUA_SOURCE_DIR lua/src)
file(GLOB LUA_CORE_SOURCES
    ${LUA_SOURCE_DIR}/lapi.c
    ${LUA_SOURCE_DIR}/lcode.c
    ${LUA_SOURCE_DIR}/ldebug.c
    ${LUA_SOURCE_DIR}/ldo.c
    ${LUA_SOURCE_DIR}/ldump.c
    ${LUA_SOURCE_DIR}/lfunc.c
    ${LUA_SOURCE_DIR}/lgc.c
    ${LUA_SOURCE_DIR}/llex.c
    ${LUA_SOURCE_DIR}/lmem.c
    ${LUA_SOURCE_DIR}/lobject.c
    ${LUA_SOURCE_DIR}/lopcodes.c
    ${LUA_SOURCE_DIR}/lparser.c
    ${LUA_SOURCE_DIR}/lstate.c
    ${LUA_SOURCE_DIR}/lstring.c
    ${LUA_SOURCE_DIR}/ltable.c
    ${LUA_SOURCE_DIR}/ltm.c
    ${LUA_SOURCE_DIR}/lundump.c
    ${LUA_SOURCE_DIR}/lvm.c
    ${LUA_SOURCE_DIR}/lzio.c
    ${LUA_SOURCE_DIR}/strbuf.c
    ${LUA_SOURCE_DIR}/fpconv.c
)

file(GLOB LUA_LIB_SOURCES
    ${LUA_SOURCE_DIR}/lauxlib.c
    ${LUA_SOURCE_DIR}/lbaselib.c
    ${LUA_SOURCE_DIR}/ldblib.c
    ${LUA_SOURCE_DIR}/liolib.c
    ${LUA_SOURCE_DIR}/lmathlib.c
    ${LUA_SOURCE_DIR}/loslib.c
    ${LUA_SOURCE_DIR}/ltablib.c
    ${LUA_SOURCE_DIR}/lstrlib.c
    ${LUA_SOURCE_DIR}/loadlib.c
    ${LUA_SOURCE_DIR}/linit.c
    ${LUA_SOURCE_DIR}/lua_cjson.c
    ${LUA_SOURCE_DIR}/lua_struct.c
    ${LUA_SOURCE_DIR}/lua_cmsgpack.c
    ${LUA_SOURCE_DIR}/lua_bit.c
)

add_library(lua STATIC ${LUA_CORE_SOURCES} ${LUA_LIB_SOURCES})
target_include_directories(lua PUBLIC ${LUA_SOURCE_DIR})
target_compile_definitions(lua PRIVATE
    LUA_ANSI
    LUA_USE_LINUX
    "REDIS_STATIC="
)

# Build hdr_histogram
set(HDR_HISTOGRAM_SOURCE_DIR hdr_histogram)
file(GLOB HDR_HISTOGRAM_SOURCES
    ${HDR_HISTOGRAM_SOURCE_DIR}/*.c
)
add_library(hdr_histogram STATIC ${HDR_HISTOGRAM_SOURCES})
target_include_directories(hdr_histogram PUBLIC ${HDR_HISTOGRAM_SOURCE_DIR})
target_compile_definitions(hdr_histogram PRIVATE HDR_MALLOC_INCLUDE="hdr_redis_malloc.h")

# Build fpconv
set(FPCONV_SOURCE_DIR fpconv)
file(GLOB FPCONV_SOURCES
    ${FPCONV_SOURCE_DIR}/*.c
)
add_library(fpconv STATIC ${FPCONV_SOURCES})
target_include_directories(fpconv PUBLIC ${FPCONV_SOURCE_DIR})

# Build fast_float
set(FAST_FLOAT_SOURCE_DIR fast_float)
add_library(fast_float STATIC
    ${FAST_FLOAT_SOURCE_DIR}/fast_float_strtod.cpp
)
target_include_directories(fast_float PUBLIC ${FAST_FLOAT_SOURCE_DIR})

# Build xxhash
set(XXHASH_SOURCE_DIR xxhash)
add_library(xxhash STATIC ${XXHASH_SOURCE_DIR}/xxhash.c)
target_include_directories(xxhash PUBLIC ${XXHASH_SOURCE_DIR})

# Handle jemalloc if requested
if(MALLOC_TYPE STREQUAL "jemalloc")
    include(ExternalProject)

    # Pass CFLAGS and LDFLAGS like the original Makefile does
    set(JEMALLOC_CFLAGS "${CMAKE_C_FLAGS}")
    set(JEMALLOC_LDFLAGS "${CMAKE_EXE_LINKER_FLAGS}")

    # Build jemalloc using ExternalProject with the same configure flags as original Makefile
    ExternalProject_Add(jemalloc_external
        SOURCE_DIR ${CMAKE_CURRENT_SOURCE_DIR}/jemalloc
        CONFIGURE_COMMAND <SOURCE_DIR>/configure
            --disable-cxx
            --with-version=5.3.0-0-g0
            --with-lg-quantum=3
            --disable-cache-oblivious
            --with-jemalloc-prefix=je_
            "CFLAGS=${JEMALLOC_CFLAGS}"
            "LDFLAGS=${JEMALLOC_LDFLAGS}"
        BUILD_COMMAND make lib/libjemalloc.a
        INSTALL_COMMAND ""
        BUILD_IN_SOURCE 1
        BUILD_BYPRODUCTS ${CMAKE_CURRENT_SOURCE_DIR}/jemalloc/lib/libjemalloc.a
    )

    # Create imported library that matches the original Makefile approach
    add_library(jemalloc STATIC IMPORTED GLOBAL)
    set_target_properties(jemalloc PROPERTIES
        IMPORTED_LOCATION ${CMAKE_CURRENT_SOURCE_DIR}/jemalloc/lib/libjemalloc.a
        INTERFACE_INCLUDE_DIRECTORIES ${CMAKE_CURRENT_SOURCE_DIR}/jemalloc/include
    )
    add_dependencies(jemalloc jemalloc_external)
endif()
