/* Copyright (c) 2025-2026 Minhu Wang. SPDX-License-Identifier: MIT */
// SPDK's NVMe/TCP commands, a part of latency.cc, which includes this in its unnamed namespace. The marks tell neither
// where a PDU ends nor whose it is. The target's own records do (benchmarks/spdk/upstream/include/spdk/pdu_record.h):
// their lengths place each PDU in its connection's bytes, where the capture has the times of its last byte at the NIC.
//
// A read is one turn of the server, from its command to the last byte of its reply. That is the C2HData that stands for
// the response too, or else the response after it. A write with R2T is two: from its command to the R2T, and from its
// last data byte to the response. The client's turn between them is no server time and has a row of its own.
namespace spdk {
enum : uint8_t { IC_REQ = 0, IC_RESP = 1, COMMAND = 4, RESPONSE = 5, H2C_DATA = 6, C2H_DATA = 7, R2T = 9, CONNECTION = 0xff };
enum : uint8_t { OP_WRITE = 1, OP_READ = 2 }; // Of an I/O queue
struct Header { char magic[8]; uint64_t records; };
struct Pdu {
    int64_t tsc;
    uint32_t bytes;
    uint16_t cid, connection;
    uint8_t type, io, detail, unused[5];
};
static_assert(sizeof(Header) == 16 && sizeof(Pdu) == 24);

// Of a PDU's last byte, in NIC ticks: at the NIC, the start of the receive burst that took it, and where SPDK had read
// it or began the write that sent it.
struct Point { double nic, service, call; };
enum { REPEATED_RX, MISSING_RX, REPEATED_TX, MISSING_TX, LOSSES };
struct Command {
    bool write, scored;
    enum { ASKED, GRANTED, MOVED } stage = ASKED; // MOVED: all its data has been sent or received.
    bool hit[LOSSES] = {};
    Point command{}, granted{}, data{};
};

struct Kind {
    const char* name;
    bool write;
    enum { POLL, QUEUE, SPDK, SEND, PARTS };
    Phase turns[2][PARTS]{}, preemption{}, server{}, client{};
    Band bands[2] = {{"p50", 495'000, 505'000}, {"p99", 989'000, 991'000}};
    size_t requests = 0, failed = 0, losses[LOSSES] = {}; // Failed ones are no requests. One can have several losses.
    double residual = 0;

    template<class Visit> void phases(Visit visit) {
        for (size_t turn = 0; turn < (write ? 2 : 1); ++turn)
            for (Phase& p : turns[turn]) visit(p);
        visit(preemption);
        visit(server);
        if (write) visit(client);
    }
    void score(const Command& c, const Point& reply, Report& report) {
        ++requests;
        for (size_t i = 0; i < LOSSES; ++i) losses[i] += c.hit[i];
        if (std::ranges::count(c.hit, true)) return;
        double total = 0, stopped = 0, sum = 0;
        auto turn = [&](Phase (&parts)[PARTS], const Point& rx, const Point& tx) {
            const double taken = report.taken.within(rx.call, tx.call);
            const double values[PARTS] = {report.running(rx.nic, rx.service), report.running(rx.service, rx.call),
                                          report.running(rx.call, tx.call) - taken, report.running(tx.call, tx.nic)};
            for (size_t i = 0; i < PARTS; ++i) {
                parts[i].add(values[i] * report.ns);
                sum += values[i] * report.ns;
            }
            stopped += (report.stops.within(rx.nic, tx.nic) + taken) * report.ns;
            total += (tx.nic - rx.nic) * report.ns;
        };
        turn(turns[0], c.command, write ? c.granted : reply);
        if (write) {
            turn(turns[1], c.data, reply);
            client.add((c.data.nic - c.granted.nic) * report.ns);
        }
        preemption.add(stopped);
        server.add(total);
        residual = std::max(residual, std::abs(sum + stopped - total));
    }
    // As Report::fill_bands(): the phases of a band are of the same commands, so their means add up to its server time.
    void fill_bands() {
        const auto& totals = server.samples;
        auto ranked = totals;
        auto at = [&](size_t per_million) {
            auto pos = ranked.begin() + ((ranked.size() * per_million + 999'999) / 1'000'000 - 1);
            std::nth_element(ranked.begin(), pos, ranked.end());
            return *pos;
        };
        for (size_t j = 0; j < std::size(bands); ++j) {
            Band& band = bands[j];
            band.low = at(band.from);
            band.high = at(band.to);
            for (size_t i = 0; i < totals.size(); ++i) {
                if (totals[i] < band.low || totals[i] > band.high) continue;
                ++band.requests;
                phases([&](Phase& p) { p.around[j] += p.samples[i]; });
            }
        }
    }
    void print(const Report& report, const std::string& cause) {
        const size_t matched = server.samples.size(), missing = requests - matched;
        fprintf(stderr, "%s: requests=%zu matched=%zu unmatched=%zu failed=%zu max_abs_residual_ns=%.9g\n",
                name, requests, matched, missing, failed, residual);
        if (residual > 1e-6) errx(1, "phase sum differs from NIC latency");
        if (matched) fill_bands();
        auto row = [&](const std::string& phase, Phase& p, const std::string& note, bool available = true) {
            auto& values = p.samples;
            const bool known = available && matched;
            if (known) fprintf(stderr, "%s_%s_negative=%zu ", name, phase.c_str(), p.negative);
            auto cell = [&](bool present, double value) {
                if (present) printf("%.6f,", value);
                else printf("NA,");
            };
            printf("%s,%s,", name, phase.c_str());
            cell(known, known ? double(p.sum / matched) : 0);
            // Put all missing requests first or last at each nearest rank.
            for (size_t k : {requests - requests / 2, requests - requests / 100})
                for (size_t rank : {k > missing ? k - missing : 0, k}) {
                    const bool present = known && rank && rank <= matched;
                    if (present) std::nth_element(values.begin(), values.begin() + (rank - 1), values.end());
                    cell(present, present ? values[rank - 1] : 0);
                }
            printf("%zu,%zu,%zu,", requests, matched, missing);
            cell(requests, requests ? double(missing) / requests : 0);
            printf("%zu,%zu,%zu,%zu,%zu,", losses[MISSING_RX], losses[MISSING_TX], losses[REPEATED_RX],
                   losses[REPEATED_TX], failed);
            for (size_t j = 0; j < std::size(bands); ++j) cell(known, known ? double(p.around[j] / bands[j].requests) : 0);
            printf("%zu,%zu,%s\n", bands[0].requests, bands[1].requests, note.c_str());
        };
        for (size_t turn = 0; turn < (write ? 2 : 1); ++turn) {
            auto& parts = turns[turn];
            const std::string prefix = !write ? "" : turn ? "data_" : "command_";
            const std::string from = turn ? "last data byte" : "command", to = !write ? "last reply byte" : turn ? "response" : "R2T";
            if (report.split) row(prefix + "poll", parts[POLL], "NIC arrival of the " + from + " to the start of its receive burst");
            row(prefix + (report.split ? "queue" : "poll+queue"), parts[QUEUE],
                (report.split ? "Burst start" : cause + ". NIC arrival") + " to SPDK having read the " + from + "'s PDU");
            row(prefix + "spdk", parts[SPDK], "From there to the start of the socket write that took the " + to
                + ". Wall time. It includes the work for other commands and the wait in SPDK's send queue");
            row(prefix + "send", parts[SEND], "Write start to NIC departure of the " + to
                + ". It includes waits for the client's ACKs or window");
        }
        row("preemption", preemption, report.gapped
            ? std::string("Inferred overlap with stops and taken out of every phase above")
              + (report.recorded ? ". Also the recorded time in the spdk phases when the application did not have its CPU" : "")
            : "Unavailable. The capture has no sniffer poll gaps so the phases above include any stop", report.gapped);
        row("server", server, write ? "Command arrival to R2T departure plus last data byte's arrival to response departure"
                                    : "Command arrival to last reply byte's departure");
        if (write) row("client", client, "No server time. R2T departure to last data byte's arrival. It includes the "
                                         "data's time on the wire and any wait for the server's ACKs or window");
        fputc('\n', stderr);
    }
};

// Scores the reads and writes whose command SPDK had read in the window. T ends at `last`.
int split(const char* path, const Marks& m, std::span<const Endpoint> peers, std::span<const uint64_t> calls,
          std::span<Slot> slots, Report& report, const std::string& cause, int64_t begin, int64_t end, int64_t last) {
    Input in(path);
    const auto& h = in.take<Header>(1).front();
    if (memcmp(h.magic, "SBPDUS\0", 8)) errx(1, "invalid header of %s", path);
    const auto pdus = in.take<Pdu>(h.records);
    if (in.left) errx(1, "unexpected size of %s", path);
    if (report.clocks.back().tsc < end) errx(1, "the capture ends before the measurement window");
    for (auto& s : slots) { // Keep only what the frames gave.
        s.rx.bytes = s.tx.bytes = 0;
        s.rx.cursor = s.tx.cursor = 0;
    }

    Kind kinds[] = {{"read", false}, {"write", true}};
    std::vector<Slot*> connections;
    std::unordered_map<uint32_t, Command> open; // By connection and CID, which the client may use again after its reply
    size_t others = 0;
    int64_t previous = INT64_MIN;
    for (const Pdu& p : pdus) {
        if (p.tsc < previous) errx(1, "PDU records out of order");
        previous = p.tsc;
        if (p.type == CONNECTION) {
            auto peer = std::ranges::find_if(peers, [&](const Endpoint& e) {
                return !memcmp(e.ip, &p.bytes, sizeof e.ip) && ntohs(e.port) == p.cid;
            });
            if (peer == peers.end() || p.connection != connections.size())
                errx(1, "connection %u from port %u is not the marks' next one", p.connection, p.cid);
            connections.push_back(&slots[peer - peers.begin()]);
            continue;
        }
        auto wrong = [&](const char* what) {
            errx(1, "connection %u CID %u: PDU type %u %s", p.connection, p.cid, p.type, what);
        };
        if (p.connection >= connections.size()) wrong("before its connection");
        const bool sent = p.type == IC_RESP || p.type == RESPONSE || p.type == C2H_DATA || p.type == R2T;
        if (!sent && p.type != IC_REQ && p.type != COMMAND && p.type != H2C_DATA) wrong("ends the connection or is unknown");
        Slot& s = *connections[p.connection];
        Stream& stream = sent ? s.tx : s.rx;
        const Range bytes{stream.bytes, stream.bytes + p.bytes};
        stream.bytes = bytes.end;
        if (p.type == IC_REQ || p.type == IC_RESP) continue;

        const uint32_t key = uint32_t(p.connection) << 16 | p.cid;
        if (p.type == COMMAND) {
            const bool inside = p.io && begin <= p.tsc && p.tsc < end;
            const bool moves = p.detail == OP_READ || p.detail == OP_WRITE;
            others += inside && !moves;
            if (!open.emplace(key, Command{p.detail == OP_WRITE, inside && moves}).second)
                wrong("uses the CID of a command without a reply");
        }
        const auto found = open.find(key);
        if (found == open.end()) wrong("without a command");
        Command& c = found->second;
        Point at{};
        if (c.scored) {
            const unsigned seen = cover(stream.seen, bytes);
            c.hit[sent ? REPEATED_TX : REPEATED_RX] |= cover(stream.repeated, bytes) > 0;
            c.hit[sent ? MISSING_TX : MISSING_RX] |= seen < 2;
            if (seen == 2) {
                const Edge& edge = stream.through(bytes.end);
                at = {double(edge.nic), !sent && report.split ? report.ticks(edge.poll) : double(edge.nic), report.ticks(p.tsc)};
            }
        }
        bool done = false;
        switch (p.type) {
        case COMMAND:
            c.command = at;
            break;
        case R2T:
            if (c.stage != Command::ASKED || (c.scored && !c.write)) wrong("out of turn");
            c.stage = Command::GRANTED;
            c.granted = at;
            break;
        case H2C_DATA:
            if (c.stage != Command::GRANTED) wrong("out of turn");
            if (p.detail) {
                c.stage = Command::MOVED;
                c.data = at;
            }
            break;
        case C2H_DATA:
            if (c.stage == Command::GRANTED || (c.scored && c.write)) wrong("out of turn");
            c.stage = Command::MOVED;
            done = p.detail;
            break;
        case RESPONSE:
            if (c.scored && !p.detail && c.stage != Command::MOVED)
                wrong("reports success before the data's PDUs (a write with its data in the capsule has none)");
            done = true;
        }
        if (!done) continue;
        if (c.scored) {
            if (p.tsc > last) errx(1, "T ends before the last measured write");
            Kind& kind = kinds[c.write];
            if (p.type == RESPONSE && p.detail) ++kind.failed;
            else kind.score(c, at, report);
        }
        open.erase(found);
    }
    for (const auto& [key, c] : open)
        if (c.scored) errx(1, "connection %u CID %u: a command of the window has no reply", key >> 16, key & 0xffff);

    // Every byte of the sockets is in one PDU, and the NIC had no others.
    std::vector<int64_t> moved[2] = {std::vector<int64_t>(slots.size()), std::vector<int64_t>(slots.size())};
    for (uint64_t word : calls)
        if (unsigned kind = word >> 32 & 3; kind != ROUND)
            moved[kind == WRITE][((word >> 34 & 1023) - m.first_fd) & 1023] += word >> 44;
    for (size_t i = 0; i < slots.size(); ++i)
        for (const Stream* d : {&slots[i].rx, &slots[i].tx}) {
            const bool tx = d == &slots[i].tx;
            if (d->bytes != moved[tx][i])
                errx(1, "slot %zu %s: PDUs of %ld bytes in %ld socket bytes", i, tx ? "TX" : "RX", d->bytes, moved[tx][i]);
            if (!d->seen.empty() && d->seen.back().end > d->bytes) errx(1, "slot %zu: wire bytes exceed successful I/O", i);
            int64_t missing = d->bytes, repeated = 0;
            for (const Range& r : d->seen) missing -= r.end - r.first;
            for (const Range& r : d->repeated) repeated += r.end - r.first;
            if (missing || repeated)
                fprintf(stderr, "slot=%zu %s expected=%ld missing=%ld repeated=%ld\n", i, tx ? "TX" : "RX", d->bytes,
                        missing, repeated);
        }
    fprintf(stderr, "pdus=%zu connections=%zu other_io_commands=%zu\n", pdus.size(), connections.size(), others);
    puts("class,phase,mean_ns,p50_lower_ns,p50_upper_ns,p99_lower_ns,p99_upper_ns,"
         "requests,matched,unmatched,unmatched_fraction,missing_rx,missing_tx,repeated_rx,repeated_tx,failed,"
         "around_p50_mean_ns,around_p99_mean_ns,around_p50_requests,around_p99_requests,note");
    for (Kind& kind : kinds) kind.print(report, cause);
    return 0;
}
} // namespace spdk
