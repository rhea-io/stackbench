add_library(common
    "port.c"
    "parser.c"
    "stats.c"
    "loop.c"
    "cat.c"
)

find_package(evalsync CONFIG REQUIRED)

find_path(PROM_CLIENT_INCLUDE_DIR NAMES prom.h REQUIRED)
find_library(PROM_LIB NAMES prom REQUIRED)
find_library(PROMHTTP_LIB NAMES promhttp REQUIRED)
find_library(MICROHTTPD_LIB NAMES microhttpd REQUIRED)
find_library(PQOS_LIB NAMES pqos REQUIRED)

target_include_directories(common PUBLIC
    ${DPDK_STATIC_INCLUDE_DIRS}
    ${PROM_CLIENT_INCLUDE_DIR}
)

target_compile_options(common PUBLIC
    ${DPDK_CFLAGS}
    -DALLOW_EXPERIMENTAL_API
    -D_GNU_SOURCE
    ${VNF_EXTRA_COMPILE_OPTIONS}
)

target_link_directories(common PUBLIC
    ${DPDK_LIBRARY_DIRS}
)

target_link_options(common PUBLIC
    ${VNF_EXTRA_LINK_OPTIONS}
)

if (MLX5)
    set(NET_DRIVER_LIB rte_common_mlx5 rte_net_mlx5)
else ()
    set(NET_DRIVER_LIB rte_net_i40e)
endif ()

SET(DPDK_LIB
	"-Wl,--no-as-needed"
	${DPDK_LIBRARIES}
	rte_mempool_ring
	rte_mempool_stack
	${NET_DRIVER_LIB}
	rte_bus_pci
	rte_bus_vdev
    rte_telemetry
)

target_link_libraries(common PUBLIC
    ${DPDK_LIB}
    Threads::Threads
    evalsync
    ${PQOS_LIB}
    ${PROM_LIB}
    ${PROMHTTP_LIB}
    ${MICROHTTPD_LIB}
)
