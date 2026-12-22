cmake_minimum_required(VERSION 3.13)
project(seastar_dpdk_mtu_test LANGUAGES C CXX)

# DPDK_SOURCE: the DPDK tree Seastar's DPDK was built from, for the driver
# headers DPDK doesn't install.
find_package(Seastar CONFIG REQUIRED)
find_package(PkgConfig REQUIRED)
pkg_check_modules(DPDK REQUIRED IMPORTED_TARGET libdpdk)

add_library(fake_port STATIC fake_port.c)
target_compile_options(fake_port PRIVATE -Wall -Wextra -Werror
  "SHELL:-idirafter ${DPDK_SOURCE}/lib/ethdev" "SHELL:-idirafter ${DPDK_SOURCE}/lib/eal/include")
target_compile_definitions(fake_port PRIVATE ALLOW_INTERNAL_API)
target_link_libraries(fake_port PRIVATE PkgConfig::DPDK)

add_executable(dpdk_mtu_test dpdk_mtu_test.cc fake_mlx5.c)
target_compile_options(dpdk_mtu_test PRIVATE -Wall -Wextra -Werror)
# rte_eal_init and, with --hugepages, fake_mlx5.c's device calls are interposed
# for libseastar.
set_target_properties(dpdk_mtu_test PROPERTIES ENABLE_EXPORTS ON)
target_link_libraries(dpdk_mtu_test PRIVATE fake_port Seastar::seastar PkgConfig::DPDK ${CMAKE_DL_LIBS})

add_executable(dpdk_rx_memory_test dpdk_rx_memory_test.cc fake_mlx5.c)
target_compile_options(dpdk_rx_memory_test PRIVATE -Wall -Wextra -Werror)
# rte_eal_init and fake_mlx5.c's device calls are interposed for libseastar.
set_target_properties(dpdk_rx_memory_test PROPERTIES ENABLE_EXPORTS ON)
target_link_libraries(dpdk_rx_memory_test PRIVATE fake_port Seastar::seastar PkgConfig::DPDK ${CMAKE_DL_LIBS})

add_executable(dpdk_tcp_buffers_test dpdk_tcp_buffers_test.cc)
target_compile_options(dpdk_tcp_buffers_test PRIVATE -Wall -Wextra -Werror)
# rte_eal_init is interposed for libseastar.
set_target_properties(dpdk_tcp_buffers_test PROPERTIES ENABLE_EXPORTS ON)
target_link_libraries(dpdk_tcp_buffers_test PRIVATE fake_port Seastar::seastar PkgConfig::DPDK ${CMAKE_DL_LIBS})

add_executable(dpdk_tcp_loss_test dpdk_tcp_loss_test.cc)
target_compile_options(dpdk_tcp_loss_test PRIVATE -Wall -Wextra -Werror)
# rte_eal_init is interposed for libseastar.
set_target_properties(dpdk_tcp_loss_test PROPERTIES ENABLE_EXPORTS ON)
target_link_libraries(dpdk_tcp_loss_test PRIVATE fake_port Seastar::seastar PkgConfig::DPDK ${CMAKE_DL_LIBS})
install(TARGETS dpdk_mtu_test dpdk_rx_memory_test dpdk_tcp_buffers_test dpdk_tcp_loss_test)
