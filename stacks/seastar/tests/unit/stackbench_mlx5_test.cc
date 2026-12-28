// Copyright (c) 2025-2026 Minhu Wang
// SPDX-License-Identifier: MIT
// Link with -rdynamic and shared Seastar and DPDK. Run where /sys/bus/pci is
// empty or missing, with --reactor-backend linux-aio --network-stack native
// --dpdk-pmd --smp 1 --memory 512M --hugepages <empty directory> --lro off
// --mtu 1500. Stops after the queues are set up, before a device would start.
#include <seastar/core/app-template.hh>
#include <rte_ethdev.h>
#include <rte_vfio.h>
#include <dlfcn.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <cstdio>
#include <cstdlib>
#include <string_view>
#include <vector>

static void* registered;
static void* arena;
static size_t arena_size;
static rte_mempool* registered_pool;
static unsigned rx_descriptors;

// Nix builds without /sys, where Seastar looks for RAID disks, and DPDK for
// its CPU and for VFIO's module.
extern "C" int openat(int dir, const char* name, int flags, ...) {
    static const auto real = reinterpret_cast<int (*)(int, const char*, int, ...)>(dlsym(RTLD_NEXT, "openat"));
    return real(dir, std::string_view(name) == "/sys/block" ? "/dev" : name, flags, 0600);
}
extern "C" int access(const char* name, int mode) noexcept {
    static const auto real = reinterpret_cast<int (*)(const char*, int)>(dlsym(RTLD_NEXT, "access"));
    return std::string_view(name).starts_with("/sys/devices/system/cpu/") ? 0 : real(name, mode);
}
extern "C" int stat64(const char* name, struct stat64* result) noexcept {
    static const auto real = reinterpret_cast<int (*)(const char*, struct stat64*)>(dlsym(RTLD_NEXT, "stat64"));
    return real(std::string_view(name) == "/sys/module" ? "/dev" : name, result);
}

extern "C" int rte_eal_init(int argc, char** argv) {
    auto init = reinterpret_cast<decltype(&rte_eal_init)>(dlsym(RTLD_NEXT, "rte_eal_init"));
    std::vector<char*> args;
    for (int i = 0; i < argc; ++i) {
        if (std::string_view(argv[i]) == "--huge-dir" || std::string_view(argv[i]) == "-m") {
            ++i;
        } else {
            args.push_back(argv[i]);
        }
    }
    char no_pci[] = "--no-pci", no_huge[] = "--no-huge", no_shconf[] = "--no-shconf";
    char no_telemetry[] = "--no-telemetry", memory[] = "-m", size[] = "256";
    args.insert(args.end(), {no_pci, no_huge, no_shconf, no_telemetry, memory, size, nullptr});
    return init(args.size() - 1, args.data());
}

extern "C" uint16_t rte_eth_dev_count_avail() { return 1; }
extern "C" int rte_eth_dev_info_get(uint16_t, rte_eth_dev_info* info) {
    info->driver_name = "net_mlx5";
    info->max_rx_queues = info->max_tx_queues = 1;
    info->rx_offload_capa = RTE_ETH_RX_OFFLOAD_CHECKSUM;
    return 0;
}
extern "C" int rte_eth_dev_configure(uint16_t, uint16_t, uint16_t, const rte_eth_conf*) { return 0; }
extern "C" int rte_eth_dev_socket_id(uint16_t) { return 0; }
extern "C" phys_addr_t rte_mem_virt2phy(const void* p) { return uintptr_t(p); }

extern "C" int rte_vfio_container_dma_map(int, uint64_t, uint64_t, uint64_t) {
    std::fprintf(stderr, "FAIL: mlx5 startup tried VFIO, 0 receive pools registered\n");
    return -ENOTSUP;
}
extern "C" int rte_extmem_register(void* addr, size_t, rte_iova_t*, unsigned, size_t) {
    registered = addr;
    return 0;
}
extern "C" int rte_dev_dma_map(rte_device*, void* addr, uint64_t, size_t len) {
    if (!addr || addr != registered) {
        return -EINVAL;
    }
    arena = addr;
    arena_size = len;
    return 0;
}
extern "C" int rte_pmd_mlx5_rx_mempool_register_range(uint16_t, rte_mempool* pool, void* addr, size_t len) {
    if (!arena || addr != arena || len != arena_size || registered_pool || !pool) {
        return -EINVAL;
    }
    registered_pool = pool;
    return 0;
}
extern "C" int rte_eth_rx_queue_setup(uint16_t, uint16_t, uint16_t count, unsigned,
                                       const rte_eth_rxconf*, rte_mempool* pool) {
    if (pool != registered_pool || !registered_pool || pool->size != 2u * count) {
        std::fprintf(stderr, "FAIL: receive pool missing or not registered before queue setup\n");
        std::_Exit(1);
    }
    rx_descriptors = count;
    return 0;
}
extern "C" int rte_eth_tx_queue_setup(uint16_t, uint16_t, uint16_t count, unsigned, const rte_eth_txconf*) {
    // Without a copy a frame takes two descriptors and two buffers: its headers and its data.
    const rte_mempool* pool = rte_mempool_lookup("dpdk_pktmbuf_pool0_tx");
    const unsigned buffers = pool ? pool->size : 0;
    const bool sized = rx_descriptors == 1024 && count == 2048 && buffers == 4096;
    std::fprintf(stderr, "%s: MTU 1500: 1 receive pool registered, RX %u (want 1024) TX %u (want 2048) descriptors, "
                 "%u (want 4096) TX buffers\n", sized ? "PASS" : "FAIL", rx_descriptors, count, buffers);
    std::_Exit(sized ? 0 : 1);
}

int main(int argc, char** argv) {
    seastar::app_template app;
    return app.run(argc, argv, [] { return seastar::make_ready_future<int>(2); });
}
