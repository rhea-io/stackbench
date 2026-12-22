/*
 * The native TCP connection's buffers on fake_port.c (copy path, no NIC, no
 * hugepages): a client writes 1 MiB buffers to a server that doesn't read
 * until both stall. The server must have taken 32 MiB (its receive buffer,
 * advertised as window 32768 at window scale 10) and the client must hold
 * 32 MiB more (its send queue) before a write waits. Then the server reads one
 * segment, which must open the window by that segment alone, waits for the
 * stall again and reads everything on this seastar::thread, whose stack is
 * 128 KiB: the queue it empties holds one buffer per received segment.
 *
 *   dpdk_tcp_buffers_test <seastar native options>
 */
#include <dlfcn.h>

#include <chrono>
#include <cstdio>
#include <stdexcept>
#include <string>
#include <vector>

#include <fmt/format.h>
#include <seastar/core/app-template.hh>
#include <seastar/core/loop.hh>
#include <seastar/core/seastar.hh>
#include <seastar/core/sleep.hh>
#include <seastar/core/thread.hh>
#include <seastar/net/api.hh>
#include <seastar/net/inet_address.hh>

#include "fake_port.h"

using namespace seastar;
using namespace std::chrono_literals;

// EAL gets Seastar's arguments and those of a run without NIC and hugepages;
// then the fake port becomes port 0.
extern "C" int rte_eal_init(int argc, char** argv) {
    auto real = reinterpret_cast<int (*)(int, char**)>(dlsym(RTLD_NEXT, "rte_eal_init"));
    if (!real) {
        std::fprintf(stderr, "rte_eal_init: %s\n", dlerror());
        return -1;
    }
    static std::string extra[] = {"--no-huge", "-m", "256", "--no-pci", "--no-shconf", "--no-telemetry"};
    std::vector<char*> args(argv, argv + argc);
    for (auto& a : extra) {
        args.push_back(a.data());
    }
    int ret = real(int(args.size()), args.data());
    if (ret >= 0 && fake_port_create("net_fake_mtu") != 0) {
        std::fprintf(stderr, "the fake port is not port 0\n");
        return -1;
    }
    return ret;
}

// Every check prints; the run fails at its end if any failed.
static unsigned failures = 0;

template <typename Got, typename Want>
static void expect_eq(const char* what, Got got, Want want) {
    if (got != want) {
        fmt::print("FAIL: {}: got {}, want {}\n", what, got, want);
        ++failures;
        return;
    }
    fmt::print("ok: {} = {}\n", what, got);
}

static void expect_range(const char* what, int64_t got, int64_t lo, int64_t hi) {
    if (got < lo || got > hi) {
        fmt::print("FAIL: {}: got {}, want {}..{}\n", what, got, lo, hi);
        ++failures;
        return;
    }
    fmt::print("ok: {} = {} (in {}..{})\n", what, got, lo, hi);
}

int main(int argc, char** argv) {
    app_template app;
    return app.run(argc, argv, [] {
        return seastar::async([] {
            constexpr int64_t buffer = 32 << 20; // each connection's receive and send buffer
            constexpr int64_t wscale = 10;
            constexpr int64_t chunk = 1 << 20;
            constexpr int64_t total = 80 * chunk; // more than both buffers and a write
            // Window probes the stalled server rejects add a byte each to the
            // payload sent but not to what it took.
            constexpr int64_t probes = 64;
            const auto& rec = *fake_port_record();

            const socket_address address(ipv4_addr("10.0.0.1", 5001));
            listen_options lo;
            lo.reuse_address = true;
            auto server = seastar::listen(address, lo);
            auto accepted = server.accept();
            auto client = seastar::connect(address).get();
            auto conn = accepted.get();

            temporary_buffer<char> data(chunk);
            for (size_t i = 0; i < chunk; i++) {
                data.get_write()[i] = char(i % 251);
            }
            // A buffer of the stream's size goes to the connection whole: each
            // write waits until the connection's send queue has room.
            auto out = client.output(chunk);
            int64_t written = 0;
            auto writer = do_until([&written] { return written == total; }, [&out, &data, &written] {
                return out.write(data.share()).then([&written] { written += chunk; });
            }).then([&out] { return out.close(); });

            // Stalled: the server advertised a zero window and, but for window
            // probes, neither the writes nor the payload sent moved for 1.2 s,
            // longer than the first probe's second.
            auto wait_for_stall = [&] {
                const auto deadline = std::chrono::steady_clock::now() + 60s;
                int64_t last_written = -1;
                uint64_t last_payload = 0;
                for (unsigned still = 0; still < 24;) {
                    if (std::chrono::steady_clock::now() > deadline) {
                        throw std::runtime_error(fmt::format("no stall in 60 s: written {}, payload sent {}, zero windows {}",
                                                             written, rec.new_payload, rec.zero_windows));
                    }
                    sleep(50ms).get();
                    const bool moved = written != last_written || rec.new_payload > last_payload + probes;
                    still = rec.zero_windows && !moved ? still + 1 : 0;
                    if (moved) {
                        last_written = written;
                        last_payload = rec.new_payload;
                    }
                }
            };
            wait_for_stall();
            const int64_t taken = rec.new_payload;
            const int64_t queued = written + chunk - taken;
            fmt::print("stalled: written {}, payload sent {}, zero windows {}, TX segments {}, loopback overflows {}\n",
                       written, taken, rec.zero_windows, rec.tx_segment_count, rec.loop_full);

            expect_eq("SYNs with a window scale option", rec.syn_wscale_count, 2u);
            expect_eq("smallest SYN window scale", int64_t(rec.syn_wscale_min), wscale);
            expect_eq("largest SYN window scale", int64_t(rec.syn_wscale_max), wscale);
            // The window field carries the default window without wrapping.
            expect_eq("largest window field", int64_t(rec.max_window), buffer >> wscale);
            expect_eq("largest advertised window", int64_t(rec.max_window) << rec.syn_wscale_max, buffer);
            // The server takes up to its buffer, less a part of the window's
            // 1 KiB granularity.
            expect_range("bytes the server took", taken, buffer - (1 << wscale), buffer + probes);
            // The waiting write is in the send queue: the queue reached its
            // limit with it and not before.
            expect_range("bytes queued with the waiting write", queued, buffer - probes,
                         buffer + chunk - 1);

            auto in = conn.connection.input().detach();
            int64_t received = 0;
            auto check = [&received] (const temporary_buffer<char>& buf) {
                for (size_t i = 0; i < buf.size(); i++) {
                    if (buf[i] != char((received + i) % chunk % 251)) {
                        throw std::runtime_error(fmt::format("received byte {} differs", received + i));
                    }
                }
                received += buf.size();
            };
            auto buf = in.get().get();
            check(buf);
            const int64_t first = buf.size();
            wait_for_stall();
            expect_range("bytes the server took after one read", int64_t(rec.new_payload), taken,
                         buffer + first + 2 * probes);
            while (!buf.empty()) {
                buf = in.get().get();
                check(buf);
            }
            writer.get();
            in.close().get();
            server.abort_accept();
            expect_eq("bytes received", received, total);
            expect_eq("TX frames over the MTU", rec.tx_over_mtu, 0u);
            expect_eq("RX frames without mbufs", rec.rx_no_mbuf, 0u);
            if (failures) {
                throw std::runtime_error(fmt::format("{} checks failed", failures));
            }
            fmt::print("PASS: window scale 10, window field 32768, the server took {} and the client queued {} "
                       "before a write waited\n", taken, queued);
        });
    });
}
