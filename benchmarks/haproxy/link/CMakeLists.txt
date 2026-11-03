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

# Objects, compiler and link options as reported by HAProxy's "make opts".
separate_arguments(haproxy_objects UNIX_COMMAND "${HAPROXY_OBJS}")
list(TRANSFORM haproxy_objects PREPEND "${HAPROXY_SOURCE_DIR}/")
separate_arguments(haproxy_ldopts UNIX_COMMAND "${HAPROXY_LDOPTS}")
separate_arguments(haproxy_copts UNIX_COMMAND "${HAPROXY_COPTS}")

# Managed workers (Seastar) need the executor's compiler options on every
# object their libc wrappers apply to: socket_mux_configure_workers() cannot
# set them on objects HAProxy's Makefile already compiled.
get_target_property(worker_options StackExecutor::workers INTERFACE_COMPILE_OPTIONS)
if(worker_options)
  foreach(option IN LISTS worker_options)
    if(NOT option IN_LIST haproxy_copts)
      message(FATAL_ERROR "HAProxy's objects were compiled without the worker option ${option}")
    endif()
  endforeach()
endif()

add_executable(haproxy ${haproxy_objects})
set_target_properties(haproxy PROPERTIES LINKER_LANGUAGE CXX)
socket_mux_configure_workers(haproxy)
target_link_libraries(haproxy PRIVATE evalsync::evalsync ${haproxy_ldopts})
