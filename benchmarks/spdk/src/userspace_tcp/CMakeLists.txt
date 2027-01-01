add_library(sock_userspace_tcp
    userspace_tcp.c
)

target_compile_definitions(sock_userspace_tcp PUBLIC "$<$<CONFIG:Debug>:DEBUG>")

if (PROFILING)
    target_compile_options(sock_userspace_tcp PUBLIC ${PROFILING_FLAGS})
endif()

if(SPDK_SOCKET_MARKS)
    target_compile_definitions(sock_userspace_tcp PRIVATE SPDK_SOCKET_MARKS)
    target_include_directories(sock_userspace_tcp PRIVATE ${SPDK_SOCKET_MARKS})
endif()

target_link_libraries(sock_userspace_tcp PUBLIC
    PkgConfig::SPDK_SOCK_POSIX
    socket_mux
)