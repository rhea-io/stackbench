# Final link of HAProxy running as socket-mux network owners. HAProxy's own
# Makefile compiles every object; this links them with the selected backend
# exactly as the socket-mux package describes it (backend libraries, link
# options and executor), and with the evalsync coordinator of the controller.
cmake_minimum_required(VERSION 3.24)
project(haproxy_socket_mux LANGUAGES C CXX)

find_package(SocketMux CONFIG REQUIRED)
if(NOT BACKEND STREQUAL HAPROXY_BACKEND)
  message(FATAL_ERROR "SocketMux backend ${BACKEND} does not match the HAProxy backend ${HAPROXY_BACKEND}")
endif()
find_package(evalsync CONFIG REQUIRED)

# Objects and link options as reported by HAProxy's "make opts".
separate_arguments(haproxy_objects UNIX_COMMAND "${HAPROXY_OBJS}")
list(TRANSFORM haproxy_objects PREPEND "${HAPROXY_SOURCE_DIR}/")
separate_arguments(haproxy_ldopts UNIX_COMMAND "${HAPROXY_LDOPTS}")

add_executable(haproxy ${haproxy_objects})
set_target_properties(haproxy PROPERTIES LINKER_LANGUAGE CXX)
socket_mux_configure_workers(haproxy)
target_link_libraries(haproxy PRIVATE evalsync::evalsync ${haproxy_ldopts})
