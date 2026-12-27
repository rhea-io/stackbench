/*
 * One NVMe/TCP PDU through the seastar adapter onto Seastar's native TCP on an
 * in-process port (seastar_fake_port.c: no NIC, no hugepages, no TSO),
 * as SPDK's target writes them: a 24-byte header and 128 KiB of data in one
 * writev, read back by the peer connection on the same shard, 8 times. One
 * writev must hand Seastar each whole PDU, and the wire must carry the first
 * in MSS-sized TCP segments with one shorter tail: no small segment inside it.
 *
 *   seastar_pdu_wire --mss <mss> -- <seastar native options, --smp 1 --mtu <mss + 40>>
 */
#include "socket_mux.h"
#include "socket_mux_worker.h"

#include <arpa/inet.h>
#include <dlfcn.h>
#include <sys/uio.h>

#include <algorithm>
#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>

#include "seastar_fake_port.h"

// Seastar calls EAL with its own arguments; add those of a run without NIC and
// hugepages, then allocate the fake port, which becomes port 0.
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
    if (ret >= 0 && fake_port_create() != 0) {
        std::fprintf(stderr, "the fake port is not port 0\n");
        return -1;
    }
    return ret;
}

namespace {

constexpr uint16_t port = 5001;
constexpr size_t header = 24, data = 128 * 1024, pdu_size = header + data;
constexpr unsigned pdus = 8;

struct test {
    unsigned mss = 0;
    int status = 1;
};

int fail(const char* what) {
    std::fprintf(stderr, "FAIL: %s (errno %d)\n", what, mux_errno());
    return 1;
}

bool retry() {
    int e = mux_errno();
    if (e != EAGAIN && e != EINPROGRESS && e != ENOTCONN) {
        return false;
    }
    mux_sync();
    return true;
}

int one_pdu(unsigned mss) {
    sockaddr_in address{};
    address.sin_family = AF_INET;
    address.sin_port = htons(port);
    address.sin_addr.s_addr = inet_addr("10.0.0.1");
    auto sa = reinterpret_cast<sockaddr*>(&address);
    int listener = mux_socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0);
    if (listener < 0 || mux_bind(listener, sa, sizeof(address)) || mux_listen(listener, 16)) {
        return fail("listen");
    }
    int client = mux_socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0);
    if (client < 0 || (mux_connect(client, sa, sizeof(address)) && mux_errno() != EINPROGRESS)) {
        return fail("connect");
    }
    int server;
    while ((server = mux_accept(listener, nullptr, nullptr)) < 0) {
        if (!retry()) {
            return fail("accept");
        }
    }

    std::vector<char> pdu(pdu_size), received(pdu_size);
    const uint32_t first_segment = fake_port_record()->tx_segment_count;
    std::vector<ssize_t> firsts;
    // Each PDU is read whole before the next is written, as a target answers
    // one command at a time: later PDUs go out with the window the earlier
    // ones opened, so a part of a PDU can leave before the rest is written.
    for (unsigned k = 0; k < pdus; k++) {
        for (size_t i = 0; i < pdu.size(); i++) {
            pdu[i] = char((i + k) % 251);
        }
        ssize_t first = -1;
        size_t sent = 0, got = 0;
        while (got < pdu_size) {
            if (sent < pdu_size) {
                iovec iov[2];
                int count = 0;
                if (sent < header) {
                    iov[count++] = {pdu.data() + sent, header - sent};
                }
                size_t at = std::max(sent, header);
                iov[count++] = {pdu.data() + at, pdu_size - at};
                ssize_t n = mux_writev(client, iov, count);
                if (n < 0) {
                    if (!retry()) {
                        return fail("writev");
                    }
                } else {
                    if (first < 0) {
                        first = n;
                    }
                    sent += size_t(n);
                }
            }
            ssize_t n = mux_read(server, received.data() + got, pdu_size - got);
            if (n == 0) {
                return fail("read: EOF");
            }
            if (n < 0) {
                if (!retry()) {
                    return fail("read");
                }
            } else {
                got += size_t(n);
            }
        }
        if (received != pdu) {
            std::fprintf(stderr, "FAIL: PDU %u: received bytes differ from sent bytes\n", k);
            return 1;
        }
        firsts.push_back(first);
    }

    const auto& rec = *fake_port_record();
    if (rec.tx_segment_count > FAKE_PORT_TX_SEGMENTS) {
        std::fprintf(stderr, "FAIL: %u segments overflow the port's log\n", rec.tx_segment_count);
        return 1;
    }
    std::vector<uint32_t> segments;
    for (uint32_t i = first_segment; i < rec.tx_segment_count; i++) {
        if (rec.tx_segments[i].dst_port == port) {
            segments.push_back(rec.tx_segments[i].payload);
        }
    }
    int status = 0;
    for (unsigned k = 0; k < pdus; k++) {
        if (firsts[k] != ssize_t(pdu_size)) {
            std::fprintf(stderr, "FAIL: MSS %u: PDU %u: the first writev took %zd of the PDU's %zu bytes\n",
                         mss, k, firsts[k], pdu_size);
            status = 1;
        }
    }
    // The first PDU leaves a fresh connection: Seastar sends it in MSS-sized
    // segments and a shorter tail when it has it whole. Later PDUs are
    // printed, not checked: Seastar sends what is left of its send window,
    // less than an MSS too (tcp.hh can_send(), get_transmit_packet()), so a
    // window that ends inside a PDU cuts a short segment there whatever the
    // adapter does.
    const size_t tail = pdu_size - (pdu_size - 1) / mss * mss;
    size_t offset = 0, short_inside = 0;
    std::string wire;
    for (size_t i = 0; i < segments.size(); i++) {
        offset += segments[i];
        wire += (i ? " " : "") + std::to_string(segments[i]);
        if (offset % pdu_size == 0) {
            wire += " |";
        }
        if (offset <= pdu_size && segments[i] != (offset == pdu_size ? tail : size_t(mss))) {
            std::fprintf(stderr, "FAIL: MSS %u: segment %zu carries %u bytes and ends at byte %zu of the first PDU\n",
                         mss, i + 1, segments[i], offset);
            ++short_inside;
            status = 1;
        }
    }
    std::printf("MSS %u: %u PDUs of %zu bytes, first writevs %zd..%zd; wire: %zu segments: %s\n",
                mss, pdus, pdu_size, *std::min_element(firsts.begin(), firsts.end()),
                *std::max_element(firsts.begin(), firsts.end()), segments.size(), wire.c_str());
    if (rec.dropped) {
        std::fprintf(stderr, "FAIL: MSS %u: the port dropped %llu frames\n", mss, (unsigned long long)rec.dropped);
        status = 1;
    }
    if (offset != pdus * pdu_size) {
        std::fprintf(stderr, "FAIL: MSS %u: the wire carried %zu payload bytes, want %zu\n", mss, offset, pdus * pdu_size);
        status = 1;
    }
    if (mux_close(client) || mux_close(server) || mux_close(listener)) {
        return fail("close");
    }
    if (!status) {
        std::printf("PASS: MSS %u: each of %u PDUs in one writev; the first PDU in %zu segments of %u "
                    "and a tail of %zu\n", mss, pdus, (pdu_size - 1) / mss, mss, tail);
    } else if (short_inside) {
        std::fprintf(stderr, "FAIL: MSS %u: %zu segments of the first PDU aren't MSS-sized or its tail\n",
                     mss, short_inside);
    }
    return status;
}

void run(mux_worker* worker, void* arg) {
    auto& t = *static_cast<test*>(arg);
    mux_worker_ready(worker);
    t.status = one_pdu(t.mss);
}

int entry(int argc, char** argv) {
    test t;
    if (argc != 3 || std::strcmp(argv[1], "--mss") || !(t.mss = unsigned(std::atoi(argv[2])))) {
        std::fprintf(stderr, "usage: seastar_pdu_wire --mss <mss> -- <seastar options>\n");
        return 2;
    }
    mux_worker_config config{};
    config.index = 0;
    config.cpu = -1;
    config.arg = &t;
    mux_worker_group* group = nullptr;
    int ret = mux_workers_start(&group, 1, &config, run);
    if (group) {
        int joined = mux_workers_join(group);
        if (!ret) {
            ret = joined;
        }
    }
    if (ret) {
        std::fprintf(stderr, "FAIL: worker: %s\n", std::strerror(-ret));
        return 1;
    }
    return t.status;
}

} // namespace

int main(int argc, char** argv) {
    int ret = mux_controller_run(argc, argv, entry);
    return ret < 0 ? 1 : ret;
}
