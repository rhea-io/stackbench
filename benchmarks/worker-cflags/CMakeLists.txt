# Writes the compile options of the executor's managed workers (Caladan,
# Seastar), as StackExecutor::workers has them, to worker-cflags in the build
# directory: for applications whose own build compiles the objects that run
# there, where socket_mux_configure_workers() can't set them.
cmake_minimum_required(VERSION 3.24)
project(worker_cflags LANGUAGES C CXX)

find_package(StackExecutor CONFIG REQUIRED)
get_target_property(worker_options StackExecutor::workers INTERFACE_COMPILE_OPTIONS)
if(NOT worker_options)
  message(FATAL_ERROR "the ${STACK_EXECUTOR_BACKEND} executor has no worker compile options")
endif()
list(JOIN worker_options " " worker_cflags)
file(WRITE "${CMAKE_BINARY_DIR}/worker-cflags" "${worker_cflags}")
