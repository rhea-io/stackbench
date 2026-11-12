cmake_minimum_required(VERSION 3.16)
project(lem_ntcp_checks C)
find_package(LibeventMux CONFIG REQUIRED)
if(NOT STACK_EXECUTOR_BACKEND STREQUAL "ntcp")
  message(FATAL_ERROR "ntcp package required")
endif()
find_package(Threads REQUIRED)
enable_testing()
# Two owner threads of this process over the shim's in-process datagram link;
# no DPDK initialization, no NIC.
add_executable(ntcp_loopback ../ntcp-loopback.c)
target_compile_options(ntcp_loopback PRIVATE -UNDEBUG -Wall -Wextra -Werror)
target_link_libraries(ntcp_loopback PRIVATE LibeventMux::event Threads::Threads)
add_test(NAME ntcp_loopback COMMAND ntcp_loopback)
# The program's own watchdog fails a hang after 60 seconds.
set_tests_properties(ntcp_loopback PROPERTIES TIMEOUT 90
  PASS_REGULAR_EXPRESSION "libevent-mux ntcp loopback: every case passed")
