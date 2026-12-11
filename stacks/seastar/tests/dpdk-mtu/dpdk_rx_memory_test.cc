/*
 * Seastar's native stack with --dpdk-pmd --hugepages on fake_port.c named as
 * an mlx5 port, with no NIC and no hugepages: --hugepages names an ordinary
 * directory, which Seastar maps its shards' memory from, and fake_mlx5.c stubs
 * the device calls. Each queue allocates its receive data buffers from its
 * shard's memory (the zero-copy receive path, dpdk_qp<true>). Prints one line
 * per started shard; a shard whose memory can't hold its buffers ends the
 * process in queue setup.
 *
 *   dpdk_rx_memory_test <seastar native options, --hugepages <dir>>
 */
#include <dlfcn.h>

#include <cstdio>
#include <string>
#include <vector>

#include <fmt/format.h>
#include <seastar/core/app-template.hh>
#include <seastar/core/smp.hh>

#include "fake_port.h"

using namespace seastar;

// EAL gets Seastar's arguments but --huge-dir and -m, and those of a run
// without NIC and hugepages; then the fake port becomes port 0.
extern "C" int rte_eal_init(int argc, char** argv) {
    auto real = reinterpret_cast<int (*)(int, char**)>(dlsym(RTLD_NEXT, "rte_eal_init"));
    if (!real) {
        std::fprintf(stderr, "rte_eal_init: %s\n", dlerror());
        return -1;
    }
    static std::string extra[] = {"--no-huge", "-m", "256", "--no-pci", "--no-shconf", "--no-telemetry"};
    std::vector<char*> args;
    for (int i = 0; i < argc; i++) {
        std::string a = argv[i];
        if (a == "--huge-dir" || a == "-m") {
            i++;
            continue;
        }
        args.push_back(argv[i]);
    }
    for (auto& a : extra) {
        args.push_back(a.data());
    }
    int ret = real(int(args.size()), args.data());
    if (ret >= 0 && fake_port_create("net_mlx5_fake") != 0) {
        std::fprintf(stderr, "the fake port is not port 0\n");
        return -1;
    }
    return ret;
}

int main(int argc, char** argv) {
    app_template app;
    return app.run(argc, argv, [] {
        return smp::invoke_on_all([] {
            fmt::print("shard {} of {} started\n", this_shard_id(), this_smp_shard_count());
        });
    });
}
