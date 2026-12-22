/*
 * Seastar's native stack with --dpdk-pmd --hugepages on fake_port.c named as
 * an mlx5 port, with no NIC and no hugepages: --hugepages names an ordinary
 * directory, which Seastar maps its shards' memory from, and fake_mlx5.c stubs
 * the device calls. Each queue allocates its receive data buffers from its
 * shard's memory (the zero-copy receive path, dpdk_qp<true>). Prints one line
 * per started shard; a shard whose memory can't hold its buffers ends the
 * process in queue setup.
 *
 * With --exhaust, shard 0 then takes all memory it has left and receives frames
 * of one and of several buffers. It must drop and count those it has no memory
 * for, get their buffers back and serve a connection once it has memory again.
 *
 *   dpdk_rx_memory_test [--exhaust] <seastar native options, --hugepages <dir>>
 */
#include <dlfcn.h>

#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <stdexcept>
#include <string>
#include <vector>

#include <fmt/format.h>
#include <seastar/core/app-template.hh>
#include <seastar/core/memory.hh>
#include <seastar/core/metrics_api.hh>
#include <seastar/core/seastar.hh>
#include <seastar/core/sleep.hh>
#include <seastar/core/smp.hh>
#include <seastar/core/thread.hh>
#include <seastar/net/api.hh>

#include "fake_port.h"

using namespace seastar;
using namespace std::chrono_literals;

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

static uint64_t rx_no_memory_errors() {
    uint64_t errors = 0;
    for (auto& [labels, metric] : metrics::impl::get_value_map().at("network_rx_no_memory_errors_total")) {
        errors += metric->get_function()().ui();
    }
    return errors;
}

// Every block the shard's allocator still has, each holding the next's address.
// Its small pools have sizes between the powers of two, with free blocks each.
static void* take_all_memory() {
    void* taken = nullptr;
    for (size_t size = 1 << 20; size >= sizeof(void*); size -= size > 16384 ? size / 2 : sizeof(void*)) {
        while (void* block = std::malloc(size)) {
            *static_cast<void**>(block) = taken;
            taken = block;
        }
    }
    return taken;
}

// Receives <count> frames of <len> bytes with no memory left. Nothing listens to
// their EtherType, so only the driver's receive path handles them.
static void receive_without_memory(const char* what, unsigned count, uint32_t len) {
    static uint8_t frame[9000];
    frame[12] = 0x88; // local experimental EtherType
    frame[13] = 0xb5;
    sleep(100ms).get();
    const uint64_t errors = rx_no_memory_errors();
    const size_t free_before = memory::free_memory();
    auto received = sleep(200ms);
    void* taken = take_all_memory();
    for (unsigned i = 0; i < count; i++) {
        fake_port_receive(frame, len);
    }
    received.get();
    while (taken) {
        std::free(std::exchange(taken, *static_cast<void**>(taken)));
    }
    sleep(100ms).get();
    const uint64_t dropped = rx_no_memory_errors() - errors;
    const int64_t lost = int64_t(free_before) - int64_t(memory::free_memory());
    fmt::print("{}: {} of {} frames dropped and counted, {} bytes of memory fewer\n", what, dropped, count, lost);
    if (!dropped || dropped > count) {
        throw std::runtime_error("frames without memory were not counted");
    }
    // The queue refills its buffers 64 at a time, so some can be missing: that
    // is more free memory, not less.
    if (lost > 64 * 4096) {
        throw std::runtime_error("the dropped frames' buffers were not freed");
    }
}

static void serve_connection() {
    const socket_address address(ipv4_addr("10.0.0.1", 5001));
    listen_options lo;
    lo.reuse_address = true;
    auto server = seastar::listen(address, lo);
    auto accepted = server.accept();
    auto client = seastar::connect(address).get();
    auto conn = accepted.get().connection;
    auto out = client.output();
    out.write("still here").get();
    out.close().get();
    auto in = conn.input();
    auto buf = in.read_exactly(10).get();
    if (std::string(buf.get(), buf.size()) != "still here") {
        throw std::runtime_error("the connection did not receive what was sent");
    }
    in.close().get();
    server.abort_accept();
}

int main(int argc, char** argv) {
    app_template app;
    app.add_options()("exhaust", "receive frames without memory");
    return app.run(argc, argv, [&app] {
        return smp::invoke_on_all([] {
            fmt::print("shard {} of {} started\n", this_shard_id(), this_smp_shard_count());
        }).then([&app] {
            if (!app.configuration().count("exhaust")) {
                return make_ready_future<>();
            }
            return seastar::async([] {
                receive_without_memory("frames of one buffer", 500, 1000);
                receive_without_memory("frames of 5 buffers", 500, 9000);
                serve_connection();
                fmt::print("a connection is served\n");
            });
        });
    });
}
