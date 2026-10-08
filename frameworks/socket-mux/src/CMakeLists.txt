add_library(socket_mux
    caladan.c
    ix.c
    epoll_uring.c
    linux.c
    lyco.c
    mtcp.c
    backend_context.c
    socket_bench.c
    socket_mux.c
    socket_mux_worker.c
    socket_mux_tp.c
    tas.c
    latency_diag.c
)

if (PROFILING)
target_compile_options(socket_mux PUBLIC
    -g
    -gdwarf
    -fno-omit-frame-pointer
    -fno-optimize-sibling-calls
    "$<$<C_COMPILER_ID:GNU>:-fno-shrink-wrap>"
)

if (ENABLE_LIKWID)
    find_package(likwid REQUIRED)

    # For likwid marker API
    target_compile_definitions(socket_mux PUBLIC
        LIKWID_PERFMON
    )

    target_link_libraries(socket_mux PUBLIC
        likwid
    )
endif()

endif()

if (NOT SANITIZER STREQUAL "")
    set(SANITIZER_FLAGS
        -fsanitize=${SANITIZER}
        -fno-omit-frame-pointer
    )
    message(STATUS "Sanitizer enabled: ${SANITIZER}")
endif()

if (TRACEPOINT)
    find_package(LTTngUST REQUIRED)
    target_link_libraries(socket_mux PRIVATE
        LTTng::UST
    )

    target_compile_definitions(socket_mux PRIVATE
        TRACEPOINT_ENABLED
    )
endif()

target_compile_options(socket_mux PRIVATE -Werror=return-type)
target_compile_options(socket_mux PUBLIC ${SANITIZER_FLAGS})

target_link_options(socket_mux PUBLIC ${SANITIZER_FLAGS})

target_link_libraries(socket_mux PUBLIC
    PkgConfig::DPDK
    Threads::Threads
)

target_include_directories(socket_mux PUBLIC
    $<BUILD_INTERFACE:${CMAKE_CURRENT_LIST_DIR}/include>
    $<INSTALL_INTERFACE:${CMAKE_INSTALL_FULL_INCLUDEDIR}>
)

if (BACKEND STREQUAL "caladan")
    target_compile_definitions(socket_mux PUBLIC USE_CALADAN SOCKET_MUX_USE_NOTIFICATION)
    target_link_libraries(socket_mux PUBLIC Caladan::runtime)
elseif (BACKEND STREQUAL "mtcp")
    target_compile_definitions(socket_mux PUBLIC
        USE_MTCP
        SOCKET_MUX_USE_NOTIFICATION
    )
    target_link_libraries(socket_mux PUBLIC
        mtcp
    )
    get_target_property(MTCP_INCLUDE_DIR mtcp INTERFACE_INCLUDE_DIRECTORIES)
    target_include_directories(socket_mux PUBLIC
        $<INSTALL_INTERFACE:${MTCP_INCLUDE_DIR}>
    )

elseif (BACKEND STREQUAL "ix")
    target_compile_definitions(socket_mux PUBLIC
        USE_IX
        SOCKET_MUX_USE_NOTIFICATION
    )
    target_link_libraries(socket_mux PUBLIC
        ix_socket
    )
elseif (BACKEND STREQUAL "tas")
    target_compile_definitions(socket_mux PUBLIC
        USE_TAS
        SOCKET_MUX_USE_NOTIFICATION
    )
    target_link_libraries(socket_mux PUBLIC
        tas_sockets
    )
elseif (BACKEND STREQUAL "linux")
    target_compile_definitions(socket_mux PUBLIC
        USE_LINUX
        SOCKET_MUX_USE_NOTIFICATION
    )
elseif (BACKEND STREQUAL "lyco")
    target_compile_definitions(socket_mux PUBLIC
        USE_LYCO
        SOCKET_MUX_USE_NOTIFICATION
    )
elseif (BACKEND STREQUAL "epoll_uring")
    find_package(PkgConfig REQUIRED)
    pkg_check_modules(URING REQUIRED liburing)

    target_compile_definitions(socket_mux PUBLIC
        USE_EPOLL_URING
        SOCKET_MUX_USE_COMPLETION
    )

    target_link_libraries(socket_mux PUBLIC
        ${URING_LINK_LIBRARIES}
    )

    target_link_directories(socket_mux PUBLIC
        ${URING_LIBRARY_DIRS}
    )

    target_include_directories(socket_mux PUBLIC
        ${URING_INCLUDE_DIRS}
    )
endif()

set_target_properties(socket_mux PROPERTIES PUBLIC_HEADER "${CMAKE_CURRENT_LIST_DIR}/include/socket_mux_worker.h;${CMAKE_CURRENT_LIST_DIR}/include/socket_mux.h;${CMAKE_CURRENT_LIST_DIR}/include/caladan.h;${CMAKE_CURRENT_LIST_DIR}/include/backend.h;${CMAKE_CURRENT_LIST_DIR}/include/ix.h;${CMAKE_CURRENT_LIST_DIR}/include/mtcp.h;${CMAKE_CURRENT_LIST_DIR}/include/tas.h;${CMAKE_CURRENT_LIST_DIR}/include/linux.h;${CMAKE_CURRENT_LIST_DIR}/include/lyco.h;${CMAKE_CURRENT_LIST_DIR}/include/epoll_uring.h")

install(TARGETS socket_mux
    EXPORT SocketMuxTargets
    INCLUDES DESTINATION
)

# Opt-in executable safety: low-level socket_mux consumers remain unchanged.
add_library(socket_mux_workers INTERFACE)
target_link_libraries(socket_mux_workers INTERFACE socket_mux)
add_library(socket_mux_workers_errno INTERFACE)
target_link_libraries(socket_mux_workers_errno INTERFACE socket_mux)
# Refuse accidental transitive linkage of both wrapper variants.
set_property(TARGET socket_mux_workers PROPERTY INTERFACE_MUX_WORKER_LIBC_VARIANT ordinary)
set_property(TARGET socket_mux_workers_errno PROPERTY INTERFACE_MUX_WORKER_LIBC_VARIANT errno)
set_property(TARGET socket_mux_workers socket_mux_workers_errno APPEND PROPERTY
    COMPATIBLE_INTERFACE_STRING MUX_WORKER_LIBC_VARIANT)
if(BACKEND STREQUAL "caladan")
    enable_language(CXX)
    add_library(socket_mux_worker_libc STATIC worker_libc.cc)
    target_link_libraries(socket_mux_worker_libc PUBLIC socket_mux stdc++)
    target_compile_options(socket_mux_worker_libc PRIVATE -fno-builtin)
    target_link_libraries(socket_mux_workers INTERFACE socket_mux_worker_libc)
    target_compile_options(socket_mux_workers INTERFACE -fno-builtin)
    add_library(socket_mux_worker_libc_errno STATIC worker_libc.cc)
    target_link_libraries(socket_mux_worker_libc_errno PUBLIC socket_mux stdc++)
    target_compile_definitions(socket_mux_worker_libc_errno PRIVATE SOCKET_MUX_WORKER_ERRNO)
    target_compile_options(socket_mux_worker_libc_errno PRIVATE -fno-builtin)
    target_link_libraries(socket_mux_workers_errno INTERFACE socket_mux_worker_libc_errno)
    target_compile_options(socket_mux_workers_errno INTERFACE -fno-builtin)
    foreach(symbol malloc calloc realloc free posix_memalign
            strdup fopen fclose getaddrinfo freeaddrinfo
            _Znwm _Znam _ZdlPv _ZdaPv _ZdlPvm _ZdaPvm
            fflush puts fputs fwrite fputc putchar perror
            strtod strtol strtoll strtoul strtoull
            printf fprintf sprintf snprintf vsnprintf vsprintf vfprintf vprintf
            __isoc23_strtol __isoc23_strtoll __isoc23_strtoul __isoc23_strtoull
            __printf_chk __fprintf_chk __sprintf_chk __snprintf_chk
            __vfprintf_chk __vsprintf_chk __vsnprintf_chk)
        target_link_options(socket_mux_workers INTERFACE "LINKER:--wrap=${symbol}")
        target_link_options(socket_mux_workers_errno INTERFACE "LINKER:--wrap=${symbol}")
    endforeach()
    foreach(symbol __errno_location
            read write readv writev recv send recvmsg sendmsg accept accept4
            socket socketpair bind connect listen getpeername getsockname getsockopt setsockopt
            close fcntl ioctl epoll_create epoll_create1 epoll_ctl epoll_wait
            open __open_2 access opendir readdir closedir readlink unlink flock ftruncate lseek stat fstat mmap munmap
            fread fgets __read_chk __fread_chk aligned_alloc reallocarray strndup)
        target_link_options(socket_mux_workers_errno INTERFACE "LINKER:--wrap=${symbol}")
    endforeach()
    install(TARGETS socket_mux_worker_libc socket_mux_worker_libc_errno EXPORT SocketMuxTargets)
endif()
install(TARGETS socket_mux_workers socket_mux_workers_errno EXPORT SocketMuxTargets)

install(EXPORT SocketMuxTargets DESTINATION ${CMAKE_INSTALL_LIBDIR}/socketmux)

add_executable(pdump pdump.c)

target_link_libraries(pdump
    PkgConfig::DPDK
)

target_compile_options(pdump PUBLIC ${SANITIZER_FLAGS})
target_link_options(pdump PUBLIC ${SANITIZER_FLAGS})

if (PROFILING)
    target_compile_options(pdump PUBLIC
        -g
        -gdwarf
        -fno-omit-frame-pointer
        -fno-optimize-sibling-calls
        "$<$<C_COMPILER_ID:GNU>:-fno-shrink-wrap>"
    )
endif()

set_target_properties(pdump PROPERTIES LINKER_LANGUAGE C)

install(TARGETS pdump)

add_executable(dumpcap dumpcap.c)

target_link_libraries(dumpcap
    PkgConfig::DPDK
    pcap
)

target_compile_options(dumpcap PUBLIC ${SANITIZER_FLAGS})
target_link_options(dumpcap PUBLIC ${SANITIZER_FLAGS})

if (PROFILING)
    target_compile_options(dumpcap PUBLIC
        -g
        -gdwarf
        -fno-omit-frame-pointer
        -fno-optimize-sibling-calls
        "$<$<C_COMPILER_ID:GNU>:-fno-shrink-wrap>"
    )
endif()

set_target_properties(dumpcap PROPERTIES LINKER_LANGUAGE C)

install(TARGETS dumpcap)
