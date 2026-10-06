cmake_minimum_required(VERSION 3.15)
project(iperf VERSION 3.9 LANGUAGES C)

include(cmake/configure.cmake)

set(BACKEND "linux" CACHE STRING "stack backend to use")
option(PROFILING "compile binary for profiling" OFF)


if (PROFILING)
    set(PROFILING_FLAGS
        -g
        -fno-omit-frame-pointer
        -fno-optimize-sibling-calls
        -fno-shrink-wrap
    )
endif()

set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

find_package(OpenSSL REQUIRED)
find_package(SocketMux REQUIRED)
find_package(ZLIB REQUIRED)
find_package(evalsync CONFIG REQUIRED)

if (TRACEPOINT)
    find_package(LTTngUST REQUIRED)
endif()

configure_file(${CMAKE_CURRENT_SOURCE_DIR}/config/iperf_config.cmake.in
               ${CMAKE_CURRENT_BINARY_DIR}/iperf_config.h @ONLY)
configure_file(${CMAKE_CURRENT_SOURCE_DIR}/config/version.cmake.in
               ${CMAKE_CURRENT_BINARY_DIR}/version.h @ONLY)
include_directories(${CMAKE_CURRENT_BINARY_DIR}/)

list(APPEND LIBIPERF_SRCS
    src/cjson.c src/dscp.c src/iperf_api.c src/iperf_auth.c
    src/iperf_client_api.c src/iperf_error.c src/iperf_locale.c
    src/iperf_sctp.c src/iperf_server_api.c src/iperf_tcp.c
    src/iperf_time.c src/iperf_udp.c src/iperf_util.c src/net.c
    src/t_api.c src/t_timer.c src/t_units.c src/t_uuid.c
    src/tcp_info.c src/timer.c src/units.c src/iperf_worker.c
)
list(APPEND LIBIPERF_HDRS src/iperf_api.h)

add_library(${PROJECT_NAME} STATIC ${LIBIPERF_SRCS})
set_target_properties(${PROJECT_NAME} PROPERTIES PUBLIC_HEADER ${LIBIPERF_HDRS})
target_link_libraries(${PROJECT_NAME} PUBLIC OpenSSL::Crypto m socket_mux evalsync ZLIB::ZLIB)

if (TRACEPOINT)
    target_link_libraries(${PROJECT_NAME} PUBLIC
        LTTng::UST
    )

    target_compile_definitions(${PROJECT_NAME} PUBLIC
        TRACEPOINT_ENABLED
    )
endif ()

add_executable(iperf3 src/main.c)
target_link_libraries(iperf3 PRIVATE ${PROJECT_NAME})
socket_mux_configure_workers(iperf3 ${PROJECT_NAME})

install(TARGETS ${PROJECT_NAME}
        ARCHIVE DESTINATION lib
        PUBLIC_HEADER DESTINATION include)

install(TARGETS iperf3 RUNTIME DESTINATION bin)
