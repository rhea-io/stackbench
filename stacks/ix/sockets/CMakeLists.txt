# Copyright (c) 2025-2026 Minhu Wang
# SPDX-License-Identifier: MIT

add_library(ix_socket
    epoll.c
    fd.c
    log.c
    mem.c
    mempool.c
    kern.c
    events.c
    sock.c
    socket.c
)

set_target_properties(ix_socket PROPERTIES
    POSITION_INDEPENDENT_CODE ON
)

target_link_libraries(ix_socket PUBLIC
    ix_kernel
)

target_include_directories(ix_socket PRIVATE
    ${CMAKE_CURRENT_LIST_DIR}
    ${CMAKE_CURRENT_SOURCE_DIR}/../inc
    ${CMAKE_CURRENT_SOURCE_DIR}/../inc/lwip
)

target_include_directories(ix_socket PUBLIC
    $<BUILD_INTERFACE:${CMAKE_CURRENT_LIST_DIR}/include>
    $<INSTALL_INTERFACE:${CMAKE_INSTALL_FULL_INCLUDEDIR}>
)

target_compile_definitions(ix_socket PRIVATE
    NO_DUNE
)

set_target_properties(ix_socket PROPERTIES PUBLIC_HEADER "${CMAKE_CURRENT_LIST_DIR}/include/ix_socket.h")
install(TARGETS ix_socket EXPORT IXTargets)
install(EXPORT IXTargets DESTINATION ${CMAKE_INSTALL_LIBDIR}/ix)
