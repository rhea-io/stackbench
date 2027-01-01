/* Copyright (c) 2025-2026 Minhu Wang. SPDX-License-Identifier: MIT */
// SPDK's NVMe/TCP commands, a part of latency.cc, which includes this in its unnamed namespace. The marks tell neither
// where a PDU ends nor whose it is. The target's own records do (benchmarks/spdk/upstream/include/spdk/pdu_record.h):
// their lengths place each PDU in its connection's bytes, where the marks have the read that returned its last byte and
// the capture has that byte at the NIC. A sent one has the clock of the first write that offered its last byte.
//
// A read is one turn of the server, from its command to the last byte of its reply. That is the C2HData that stands for
// the response too, or else the response after it. A write with R2T is two: from its command to the R2T, and from its
// last data byte to the response. The client's turn between them is no server time and has a row of its own.
//
// Commands overlap, so as with Masstree a turn executes only in the gaps next to its own calls. The gap after a read
// is of the command or the last data that the read completed. Any other gap before a write is of the PDUs that the
// write is the first to offer, in equal shares. No gap counts twice. The rest of the turn up to that write is batch.
namespace spdk {
enum : uint8_t { IC_REQ = 0, IC_RESP = 1, COMMAND = 4, RESPONSE = 5, H2C_DATA = 6, C2H_DATA = 7, R2T = 9, CONNECTION = 0xff };
enum : uint8_t { OP_WRITE = 1, OP_READ = 2 }; // Of an I/O queue
struct Header { char magic[8]; uint64_t records; };
struct Pdu {
    int64_t tsc; // Of a sent one
    uint32_t bytes;
    uint16_t cid, connection;
    uint8_t type, io, detail, unused[5];
};
static_assert(sizeof(Header) == 16 && sizeof(Pdu) == 24);

bool sent(const Pdu& p) { return p.type == IC_RESP || p.type == RESPONSE || p.type == C2H_DATA || p.type == R2T; }

// From the last byte of a received PDU to that of a sent one, in NIC ticks.
struct Turn {
    double arrival, service, begin; // At the NIC, the start of the receive burst that took it, the return of its read
    double execution, taken;        // Shares of the gaps. Execution is without taken.
    double write, departure;        // Entry of the first write that offered the sent byte, and that byte at the NIC
};
enum { REPEATED_RX, MISSING_RX, REPEATED_TX, MISSING_TX, LOSSES };
struct Command {
    bool write, scored;
    enum { ASKED, GRANTED, MOVED } stage = ASKED; // MOVED: all its data has been sent or received.
    bool hit[LOSSES] = {};
    Turn turns[2] = {}; // A write's second is from its last data byte.
    Turn& turn() { return turns[write && stage == MOVED]; }
};
struct Connection {
    std::vector<const Pdu*> received{}; // The first `next` of them have been read.
    size_t next = 0;
    const Pdu* latest = nullptr;       // Of the sent ones
    int64_t read = 0, written = 0;     // By the marks
};

struct Kind {
    const char* name;
    bool write;
    enum { POLL, QUEUE, BATCH, EXECUTION, SEND, PARTS };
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
    void score(const Command& c, Report& report) {
        ++requests;
        for (size_t i = 0; i < LOSSES; ++i) losses[i] += c.hit[i];
        if (c.hit[MISSING_RX] || c.hit[MISSING_TX]) return; // Repeated bytes are just counted. Their first time holds.
        double total = 0, stopped = 0, sum = 0;
        for (size_t turn = 0; turn < (write ? 2 : 1); ++turn) {
            const Turn& t = c.turns[turn];
            const double values[PARTS] = {report.running(t.arrival, t.service), report.running(t.service, t.begin),
                                          report.running(t.begin, t.write) - t.execution - t.taken, t.execution,
                                          report.running(t.write, t.departure)};
            for (size_t i = 0; i < PARTS; ++i) {
                turns[turn][i].add(values[i] * report.ns);
                sum += values[i] * report.ns;
            }
            stopped += (report.stops.within(t.arrival, t.departure) + t.taken) * report.ns;
            total += (t.departure - t.arrival) * report.ns;
        }
        if (write) client.add((c.turns[1].arrival - c.turns[0].departure) * report.ns);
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
                (report.split ? "Burst start" : cause + ". NIC arrival")
                    + " to the return of the socket read with the " + from);
            row(prefix + "batch", parts[BATCH], "Estimate. Time from there to the start of the send outside the "
                "execution share. It includes the work for other commands and the wait in SPDK's queues");
            row(prefix + "execution", parts[EXECUTION], "Estimate. The gap after that read and the one before the "
                "write that starts the send. Each gap counts once and PDUs that start with the same write share it "
                "equally. It can include calls without a mark such as a failed read or write and other threads' work "
                "on this CPU");
            row(prefix + "send", parts[SEND], "Entry of the first write that offered the " + to + " to its NIC "
                "departure even if that write did not take it. It includes waits for room in the socket and for the "
                "client's ACKs or window");
        }
        row("preemption", preemption, report.gapped
            ? std::string("Inferred overlap with stops and taken out of every phase above")
              + (report.recorded ? ". Also the recorded time in the gaps of execution when the application did not have "
                                   "its CPU. Such time elsewhere stays in the phases above" : "")
            : "Unavailable. The capture has no sniffer poll gaps so the phases above include any stop", report.gapped);
        row("server", server, write ? "Command arrival to R2T departure plus last data byte's arrival to response departure"
                                    : "Command arrival to last reply byte's departure");
        if (write) row("client", client, "No server time. R2T departure to last data byte's arrival. It includes the "
                                         "data's time on the wire and any wait for the server's ACKs or window");
        fputc('\n', stderr);
    }
};

// Scores the reads and writes whose command a read returned in the window. T ends at `last`.
int split(const char* path, const Marks& m, std::span<const Endpoint> peers, std::span<const uint64_t> calls,
          int64_t first, std::span<Slot> slots, Report& report, const std::string& cause, int64_t begin, int64_t end,
          int64_t last) {
    Input in(path);
    const auto& h = in.take<Header>(1).front();
    if (memcmp(h.magic, "SBPDUS2", 8)) errx(1, "invalid header of %s", path);
    const auto pdus = in.take<Pdu>(h.records);
    if (in.left) errx(1, "unexpected size of %s", path);
    if (!m.server.reserved) errx(1, "SPDK's commands need the clock of the return of reads");
    if (report.clocks.back().tsc < end) errx(1, "the capture ends before the measurement window");
    for (auto& s : slots) { // Keep only what the frames gave.
        s.rx.bytes = s.tx.bytes = 0;
        s.rx.cursor = s.tx.cursor = 0;
    }

    auto wrong = [](const Pdu& p, const char* what) {
        errx(1, "connection %u CID %u: PDU type %u %s", p.connection, p.cid, p.type, what);
    };
    std::vector<Connection> connections(slots.size()); // By slot
    std::vector<size_t> slot_of;                       // By the number of the connection
    std::vector<const Pdu*> offers;                    // The sent ones by time
    for (const Pdu& p : pdus) {
        if (p.type == CONNECTION) {
            auto peer = std::ranges::find_if(peers, [&](const Endpoint& e) {
                return !memcmp(e.ip, &p.bytes, sizeof e.ip) && ntohs(e.port) == p.cid;
            });
            if (peer == peers.end() || p.connection != slot_of.size())
                errx(1, "connection %u from port %u is not the marks' next one", p.connection, p.cid);
            slot_of.push_back(peer - peers.begin());
            continue;
        }
        if (p.connection >= slot_of.size()) wrong(p, "before its connection");
        if (!sent(p) && p.type != IC_REQ && p.type != COMMAND && p.type != H2C_DATA)
            wrong(p, "ends the connection or is unknown");
        (sent(p) ? offers : connections[slot_of[p.connection]].received).push_back(&p);
    }
    std::ranges::stable_sort(offers, {}, [](const Pdu* p) { return p->tsc; });

    Kind kinds[] = {{"read", false}, {"write", true}};
    std::unordered_map<uint32_t, Command> open; // By connection and CID, which the client may use again after its reply
    auto key = [](const Pdu& p) { return uint32_t(p.connection) << 16 | p.cid; };
    size_t others = 0;
    // The PDUs of a connection in the order of its bytes, each way: received ones at the return of their read, sent
    // ones at their first write. Returns the turn that begins with it.
    auto take = [&](const Pdu& p, int64_t time, double now) -> Turn* {
        Slot& s = slots[slot_of[p.connection]];
        Stream& stream = sent(p) ? s.tx : s.rx;
        const Range bytes{stream.bytes, stream.bytes + p.bytes};
        stream.bytes = bytes.end;
        if (p.type == IC_REQ || p.type == IC_RESP) return nullptr;

        if (p.type == COMMAND) {
            const bool inside = p.io && begin <= time && time < end;
            const bool moves = p.detail == OP_READ || p.detail == OP_WRITE;
            others += inside && !moves;
            if (!open.emplace(key(p), Command{p.detail == OP_WRITE, inside && moves}).second)
                wrong(p, "uses the CID of a command without a reply");
        }
        const auto found = open.find(key(p));
        if (found == open.end()) wrong(p, "without a command");
        Command& c = found->second;
        Edge at{};
        if (c.scored) {
            const unsigned seen = cover(stream.seen, bytes);
            c.hit[sent(p) ? REPEATED_TX : REPEATED_RX] |= cover(stream.repeated, bytes) > 0;
            c.hit[sent(p) ? MISSING_TX : MISSING_RX] |= seen < 2;
            if (seen == 2) at = stream.through(bytes.end);
        }
        if (sent(p)) { // The last one of the turn stays.
            c.turn().write = now;
            c.turn().departure = at.nic;
        }
        bool begins = false, done = false;
        switch (p.type) {
        case COMMAND:
            begins = true;
            break;
        case R2T:
            if (c.stage != Command::ASKED || (c.scored && !c.write)) wrong(p, "out of turn");
            c.stage = Command::GRANTED;
            break;
        case H2C_DATA:
            if (c.stage != Command::GRANTED) wrong(p, "out of turn");
            if (p.detail) {
                c.stage = Command::MOVED;
                begins = true;
            }
            break;
        case C2H_DATA:
            if (c.stage == Command::GRANTED || (c.scored && c.write)) wrong(p, "out of turn");
            c.stage = Command::MOVED;
            done = p.detail;
            break;
        case RESPONSE:
            if (c.scored && !p.detail && c.stage != Command::MOVED)
                wrong(p, "reports success before the data's PDUs (a write with its data in the capsule has none)");
            done = true;
        }
        if (begins) {
            c.turn().arrival = at.nic;
            c.turn().service = c.scored && report.split ? report.ticks(at.poll) : at.nic;
            c.turn().begin = now;
            return &c.turn();
        }
        if (!done) return nullptr;
        if (c.scored) {
            if (time > last) errx(1, "T ends before the last measured write");
            Kind& kind = kinds[c.write];
            if (p.type == RESPONSE && p.detail) ++kind.failed;
            else kind.score(c, report);
        }
        open.erase(found);
        return nullptr;
    };

    Turn* fresh = nullptr; // Begun by the read just before
    double previous = 0;
    // The gap up to this event is of the turn that the read before it began, or else of the PDUs offered now.
    auto pass = [&](int64_t time, std::span<Turn* const> offered) {
        const double now = report.ticks(time), taken = report.taken.within(previous, now);
        const double gap = report.running(previous, now) - taken;
        const auto owners = fresh ? std::span<Turn* const>(&fresh, 1) : offered;
        for (Turn* turn : owners) {
            if (!turn) continue; // The reply to a connection's first PDU
            turn->execution += gap / owners.size();
            turn->taken += taken / owners.size();
        }
        fresh = nullptr;
        previous = now;
        return now;
    };
    auto offer = offers.begin();
    std::vector<Turn*> offered;
    events(m, calls, first, [&](unsigned kind, unsigned slot, unsigned count, int64_t time) {
        // An offer is at or just before its write's mark. A write that took nothing has no mark.
        while (offer != offers.end() && (*offer)->tsc <= time) {
            const int64_t entry = (*offer)->tsc;
            const auto stop = std::find_if(offer, offers.end(), [&](const Pdu* p) { return p->tsc != entry; });
            offered.clear();
            for (auto p = offer; p != stop; ++p) {
                const auto found = open.find(key(**p));
                offered.push_back(found == open.end() ? nullptr : &found->second.turn());
            }
            const double now = pass(entry, offered);
            for (; offer != stop; ++offer) {
                auto& latest = connections[slot_of[(*offer)->connection]].latest;
                if (*offer < latest) wrong(**offer, "offered before an earlier one of its connection");
                latest = *offer;
                take(**offer, entry, now);
            }
        }
        const double now = pass(time, {});
        auto& c = connections[slot];
        if (kind == WRITE) c.written += count;
        if (kind != READ) return;
        c.read += count;
        while (c.next < c.received.size() && slots[slot].rx.bytes + c.received[c.next]->bytes <= c.read) {
            // Only SPDK's receive pipe, which is off, reads beyond a PDU.
            if (fresh) errx(1, "slot %u: one read completed several PDUs", slot);
            fresh = take(*c.received[c.next++], time, now);
        }
    });
    if (offer != offers.end()) wrong(**offer, "offered after the last call");
    for (const auto& [id, c] : open)
        if (c.scored) errx(1, "connection %u CID %u: a command of the window has no reply", id >> 16, id & 0xffff);

    // Every byte of the sockets is in one PDU, and the NIC had no others.
    for (size_t i = 0; i < slots.size(); ++i) {
        const auto& c = connections[i];
        if (c.next < c.received.size()) wrong(*c.received[c.next], "ends after the bytes of the reads");
        for (const Stream* d : {&slots[i].rx, &slots[i].tx}) {
            const bool tx = d == &slots[i].tx;
            const int64_t moved = tx ? c.written : c.read;
            if (d->bytes != moved)
                errx(1, "slot %zu %s: PDUs of %ld bytes in %ld socket bytes", i, tx ? "TX" : "RX", d->bytes, moved);
            if (!d->seen.empty() && d->seen.back().end > d->bytes)
                errx(1, "slot %zu: wire bytes exceed successful I/O", i);
            int64_t missing = d->bytes, repeated = 0;
            for (const Range& r : d->seen) missing -= r.end - r.first;
            for (const Range& r : d->repeated) repeated += r.end - r.first;
            if (missing || repeated)
                fprintf(stderr, "slot=%zu %s expected=%ld missing=%ld repeated=%ld\n", i, tx ? "TX" : "RX", d->bytes,
                        missing, repeated);
        }
    }
    fprintf(stderr, "pdus=%zu connections=%zu other_io_commands=%zu\n", pdus.size(), slot_of.size(), others);
    puts("class,phase,mean_ns,p50_lower_ns,p50_upper_ns,p99_lower_ns,p99_upper_ns,"
         "requests,matched,unmatched,unmatched_fraction,missing_rx,missing_tx,repeated_rx,repeated_tx,failed,"
         "around_p50_mean_ns,around_p99_mean_ns,around_p50_requests,around_p99_requests,note");
    for (Kind& kind : kinds) kind.print(report, cause);
    return 0;
}
} // namespace spdk
