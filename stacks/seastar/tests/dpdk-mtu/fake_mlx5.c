/*
 * The device calls of Seastar's mlx5 receive path (dpdk.cc, mlx5 cold arena),
 * for the fake port under a driver name containing "mlx5": the arena "maps"
 * at its virtual addresses and nothing reaches a device. Link this file into
 * the executable, whose exported symbols take precedence over DPDK's.
 */
#include <stddef.h>
#include <stdint.h>

struct rte_device;
struct rte_mempool;

int rte_dev_dma_map(struct rte_device* dev, void* addr, uint64_t iova, size_t len)
{
    (void)dev;
    (void)addr;
    (void)iova;
    (void)len;
    return 0;
}

int rte_dev_dma_unmap(struct rte_device* dev, void* addr, uint64_t iova, size_t len)
{
    (void)dev;
    (void)addr;
    (void)iova;
    (void)len;
    return 0;
}

/* Without hugepages EAL has no physical addresses: use the virtual ones. */
uint64_t rte_mem_virt2phy(const void* virt)
{
    return (uint64_t)(uintptr_t)virt;
}

int rte_pmd_mlx5_rx_mempool_register_range(uint16_t port, struct rte_mempool* pool, void* start, size_t len)
{
    (void)port;
    (void)pool;
    (void)start;
    (void)len;
    return 0;
}
