add_library(tas_sockets
    context.c
    control.c
    transfer.c
    manage_fd.c
    epoll.c
    poll.c
    libc.c
)

set_target_properties(tas_sockets PROPERTIES PUBLIC_HEADER "${CMAKE_CURRENT_LIST_DIR}/include/tas_sockets.h")

install(TARGETS tas_sockets EXPORT TASTargets)
install(EXPORT TASTargets DESTINATION ${CMAKE_INSTALL_LIBDIR}/tas)

target_compile_options(tas_sockets PUBLIC
    ${PROFILING_FLAGS}
    ${SANITIZER_FLAGS}
)

target_link_options(tas_sockets PUBLIC
    ${SANITIZER_FLAGS}
)

target_compile_definitions(tas_sockets PUBLIC
    PROFILING
)

target_link_libraries(tas_sockets PRIVATE
    tas_utils
    tas
    dl
)

target_include_directories(tas_sockets PUBLIC
    $<BUILD_INTERFACE:${CMAKE_CURRENT_LIST_DIR}/include>
    $<INSTALL_INTERFACE:${CMAKE_INSTALL_FULL_INCLUDEDIR}>
)

add_library(tas_interpose
    context.c
    control.c
    transfer.c
    manage_fd.c
    epoll.c
    poll.c
    libc.c
    interpose.c
)

install(TARGETS tas_interpose EXPORT)

target_compile_options(tas_interpose PUBLIC
    ${PROFILING_FLAGS}
    ${SANITIZER_FLAGS}
)

target_link_options(tas_interpose PUBLIC
    ${SANITIZER_FLAGS}
)

target_link_libraries(tas_interpose PUBLIC
    tas_utils
    tas
    dl
)

target_include_directories(tas_interpose PUBLIC
    $<BUILD_INTERFACE:${CMAKE_CURRENT_LIST_DIR}/include>
    $<INSTALL_INTERFACE:${CMAKE_INSTALL_FULL_INCLUDEDIR}>
)
