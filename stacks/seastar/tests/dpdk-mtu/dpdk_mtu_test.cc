/*
 * Seastar's native stack with --dpdk-pmd on fake_port.c, an in-process ethdev
 * port, with no NIC and no hugepages. A connection to the stack's own address
 * crosses the port. Without --hugepages the queue copies (dpdk_qp<false>).
 * With --hugepages <dir> (an ordinary directory, which Seastar maps its
 * shards' memory from) the port is named as an mlx5 port and fake_mlx5.c stubs
 * its device calls: the queue takes the mlx5 zero-copy path (dpdk_qp<true>).
 *
 *   dpdk_mtu_test --expect-mtu <mtu> --expect-rx-desc <n> --expect-tx-desc <n>
 *       --expect-tx-mbufs <n> [--mtu <mtu>] <seastar native options>
 */
#include <dlfcn.h>

#include <algorithm>
#include <cstdio>
#include <stdexcept>
#include <string>
#include <vector>

#include <rte_ethdev.h>

#include <fmt/format.h>
#include <seastar/core/app-template.hh>
#include <seastar/core/reactor.hh>
#include <seastar/core/seastar.hh>
#include <seastar/core/thread.hh>
#include <seastar/net/api.hh>
#include <seastar/net/inet_address.hh>
#include <seastar/net/stack.hh>

#include "fake_port.h"

namespace bpo = boost::program_options;
using namespace seastar;

// Seastar calls EAL with its own arguments; add those of a run without NIC and
// hugepages, then allocate the fake port, which becomes port 0. Seastar passes
// --huge-dir and -m for --hugepages: drop them and name the port mlx5.
extern "C" int rte_eal_init(int argc, char** argv) {
    auto real = reinterpret_cast<int (*)(int, char**)>(dlsym(RTLD_NEXT, "rte_eal_init"));
    if (!real) {
        std::fprintf(stderr, "rte_eal_init: %s\n", dlerror());
        return -1;
    }
    static std::string extra[] = {"--no-huge", "-m", "256", "--no-pci", "--no-shconf", "--no-telemetry"};
    std::vector<char*> args;
    bool hugepages = false;
    for (int i = 0; i < argc; i++) {
        std::string a = argv[i];
        if (a == "--huge-dir" || a == "-m") {
            hugepages |= a == "--huge-dir";
            i++;
            continue;
        }
        args.push_back(argv[i]);
    }
    for (auto& a : extra) {
        args.push_back(a.data());
    }
    int ret = real(int(args.size()), args.data());
    if (ret >= 0 && fake_port_create(hugepages ? "net_mlx5_fake" : "net_fake_mtu") != 0) {
        std::fprintf(stderr, "the fake port is not port 0\n");
        return -1;
    }
    return ret;
}

template <typename Got, typename Want>
static void expect_eq(const char* what, Got got, Want want) {
    if (got != want) {
        throw std::runtime_error(fmt::format("{}: got {}, want {}", what, got, want));
    }
    fmt::print("ok: {} = {}\n", what, got);
}

int main(int argc, char** argv) {
    app_template app;
    app.add_options()
        ("expect-mtu", bpo::value<unsigned>()->required(), "the MTU the port must have")
        ("expect-rx-desc", bpo::value<unsigned>()->required(), "the RX queue's descriptors")
        ("expect-tx-desc", bpo::value<unsigned>()->required(), "the TX queue's descriptors")
        ("expect-tx-mbufs", bpo::value<unsigned>()->required(), "mbufs of the largest MSS-sized TCP segment sent");
    return app.run(argc, argv, [&app] {
        return seastar::async([&app] {
            const auto& config = app.configuration();
            const unsigned mtu = config["expect-mtu"].as<unsigned>();
            // IPv4 and TCP headers without options: native TCP sends no timestamps.
            const unsigned mss = mtu - 40;
            const bool scatter = mtu + RTE_ETHER_HDR_LEN + RTE_VLAN_HLEN + RTE_ETHER_CRC_LEN > 2048;
            const auto& rec = *fake_port_record();

            uint16_t port_mtu = 0;
            expect_eq("rte_eth_dev_get_mtu() return", rte_eth_dev_get_mtu(0, &port_mtu), 0);
            expect_eq("port MTU", port_mtu, mtu);
            expect_eq("configured rxmode.mtu", rec.configured_mtu, mtu);
            expect_eq("RX scatter", bool(rec.scatter), scatter);
            // The receive buffers are those of MTU 1500 at any MTU.
            expect_eq("RX mbuf data room", rec.rx_data_room, 2048 + RTE_PKTMBUF_HEADROOM);
            expect_eq("RX descriptors", rec.rx_desc, config["expect-rx-desc"].as<unsigned>());
            expect_eq("TX descriptors", rec.tx_desc, config["expect-tx-desc"].as<unsigned>());
            auto interfaces = engine().net().network_interfaces();
            expect_eq("interfaces", interfaces.size(), 1u);
            expect_eq("native stack hardware MTU", interfaces[0].mtu(), mtu);

            const socket_address address(ipv4_addr("10.0.0.1", 5001));
            listen_options lo;
            lo.reuse_address = true;
            auto server = seastar::listen(address, lo);
            auto accepted = server.accept();
            auto client = seastar::connect(address).get();
            auto conn = accepted.get();
            std::string sent(4 * mss + 123, '\0');
            for (size_t i = 0; i < sent.size(); i++) {
                sent[i] = char(i % 251);
            }
            auto out = client.output();
            auto writer = out.write(sent).then([&out] { return out.flush(); }).then([&out] { return out.close(); });
            auto in = conn.connection.input();
            std::string received;
            for (auto buf = in.read().get(); !buf.empty(); buf = in.read().get()) {
                received.append(buf.get(), buf.size());
            }
            writer.get();
            in.close().get();
            server.abort_accept();
            expect_eq("bytes received", received.size(), sent.size());
            if (received != sent) {
                throw std::runtime_error("received bytes differ from sent bytes");
            }

            expect_eq("SYNs sent", rec.syn_count, 2u);
            expect_eq("smallest SYN MSS", rec.syn_mss_min, mss);
            expect_eq("largest SYN MSS", rec.syn_mss_max, mss);
            expect_eq("largest TCP payload", rec.max_tcp_payload, mss);
            if (mtu > 1500 && rec.max_tcp_payload <= 1448) {
                throw std::runtime_error("no TCP segment carried more than 1448 bytes");
            }
            unsigned tx_mbufs = 0;
            for (uint32_t i = 0; i < std::min<uint32_t>(rec.tx_segment_count, FAKE_PORT_TX_SEGMENTS); i++) {
                if (rec.tx_segments[i].payload == mss) {
                    fmt::print("MSS-sized TCP segment {}: {} mbufs\n", i, rec.tx_segments[i].mbufs);
                    tx_mbufs = std::max<unsigned>(tx_mbufs, rec.tx_segments[i].mbufs);
                }
            }
            expect_eq("mbufs of the largest MSS-sized TCP segment", tx_mbufs, config["expect-tx-mbufs"].as<unsigned>());
            expect_eq("longest RX mbuf chain", rec.max_rx_segs,
                      scatter ? (mtu + RTE_ETHER_HDR_LEN + 2047) / 2048 : 1u);
            expect_eq("TX frames over the MTU", rec.tx_over_mtu, 0u);
            expect_eq("RX frames over one buffer", rec.rx_over_buffer, 0u);
            expect_eq("RX frames without mbufs", rec.rx_no_mbuf, 0u);
            expect_eq("loopback overflows", rec.loop_full, 0u);
            fmt::print("PASS: MTU {}: MSS {}, RX scatter {}\n", mtu, mss, scatter ? "on" : "off");
        });
    });
}
