/* Copyright (c) 2025-2026 Minhu Wang. SPDX-License-Identifier: MIT */
// stackbench-pack pack PATH...: compress the files of a recording, each PATH to a new PATH.pack, and remove them once
// all are packed. stackbench-pack unpack PATH.pack...: write each PATH again, byte for byte, and keep PATH.pack.
//
// PATH is a sniff.bin (launch/sniffer/nic_sniffer.c), marks.bin (frameworks/record/sb_marks.c), pdus.bin (SPDK's
// pdu_record.h) or taken.bin (linux_record.h). A .pack is one zstd frame with a checksum. It has the file's bytes in
// their order, but each BLOCK records, and the rest of them at the end, column after column as in move(). The file's
// own header tells their number. taken.bin has no columns, as its entries are in many small blocks.
#include <algorithm>
#include <cerrno>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <memory>
#include <string>
#include <unistd.h>
#include <vector>
#include <zstd.h>

namespace {
constexpr size_t BLOCK = 1 << 18; // Records
constexpr size_t CHUNK = 1 << 20; // Bytes
std::vector<std::string> made;    // The files a failure removes

[[noreturn]] void fail(const std::string& path, const std::string& why) {
    fprintf(stderr, "stackbench-pack: %s: %s\n", path.c_str(), why.c_str());
    for (const auto& file : made)
        if (unlink(file.c_str())) perror(file.c_str());
    exit(1);
}

using Buffer = std::unique_ptr<char[]>;
Buffer allocate(size_t bytes) { return std::make_unique_for_overwrite<char[]>(bytes); }

struct Input {
    std::string path;
    FILE* file;
    ZSTD_DCtx* zstd = nullptr; // Only of a .pack
    Buffer buffer = allocate(CHUNK);
    ZSTD_inBuffer in{buffer.get(), 0, 0};
    size_t left = 1; // 0 once the frame is complete

    Input(const std::string& name, bool packed) : path(name), file(fopen(name.c_str(), "rb")) {
        if (!file) fail(path, strerror(errno));
        if (packed && !(zstd = ZSTD_createDCtx())) fail(path, "ZSTD_createDCtx failed");
    }
    ~Input() {
        ZSTD_freeDCtx(zstd);
        fclose(file);
    }
    size_t load(char* to, size_t n) {
        n = fread(to, 1, n, file);
        if (ferror(file)) fail(path, strerror(errno));
        return n;
    }
    // Returns less than n only at the end.
    size_t read(char* to, size_t n) {
        if (!zstd) return load(to, n);
        ZSTD_outBuffer out{to, n, 0};
        while (out.pos < n) {
            if (in.pos == in.size) in = {buffer.get(), load(buffer.get(), CHUNK), 0};
            if (!in.size && !left) break;
            const size_t before = out.pos;
            left = ZSTD_decompressStream(zstd, &out, &in);
            if (ZSTD_isError(left)) fail(path, ZSTD_getErrorName(left));
            if (!in.size && left && out.pos == before) fail(path, "truncated"); // Nor was any output still held.
        }
        return out.pos;
    }
    void take(void* to, size_t n) {
        if (read(static_cast<char*>(to), n) != n) fail(path, "truncated");
    }
};

struct Output {
    std::string path;
    FILE* file;
    ZSTD_CCtx* zstd = nullptr; // Only of a .pack
    Buffer buffer = allocate(CHUNK);

    Output(const std::string& name, bool packed) : path(name), file(fopen(name.c_str(), "wbx")) { // x: a new file
        if (!file) fail(path, strerror(errno));
        made.push_back(path);
        if (packed && (!(zstd = ZSTD_createCCtx())
                       || ZSTD_isError(ZSTD_CCtx_setParameter(zstd, ZSTD_c_compressionLevel, 1))
                       || ZSTD_isError(ZSTD_CCtx_setParameter(zstd, ZSTD_c_checksumFlag, 1))))
            fail(path, "cannot set up zstd");
    }
    void store(const void* from, size_t n) {
        if (fwrite(from, 1, n, file) != n) fail(path, strerror(errno));
    }
    void write(const void* from, size_t n, ZSTD_EndDirective end = ZSTD_e_continue) {
        if (!zstd) return store(from, n);
        ZSTD_inBuffer in{from, n, 0};
        size_t left;
        do {
            ZSTD_outBuffer out{buffer.get(), CHUNK, 0};
            left = ZSTD_compressStream2(zstd, &out, &in, end);
            if (ZSTD_isError(left)) fail(path, ZSTD_getErrorName(left));
            store(buffer.get(), out.pos);
        } while (end == ZSTD_e_end ? left > 0 : in.pos < n);
    }
    void finish() {
        if (zstd) write(nullptr, 0, ZSTD_e_end);
        ZSTD_freeCCtx(zstd);
        if (fclose(file)) fail(path, strerror(errno));
    }
};

template<class T> T* column(char*& at, size_t n) {
    T* first = reinterpret_cast<T*>(at);
    at += n * sizeof(T);
    return first;
}

// Each move() fills a block's columns from its n records to pack, or the records from the columns. What it predicts
// from starts at 0 in every block. The columns take BASE bytes and WIDTH per record. False: a difference didn't fit.
struct Frame {
    uint64_t stamp : 48, length : 16;
    uint32_t sequence;
    uint16_t port;
    uint8_t client, flags; // Flag 1: sent
    static constexpr size_t BASE = 8, WIDTH = 14;

    static bool move(bool pack, Frame* records, size_t n, char* at) {
        auto base = column<uint64_t>(at, 1); // The first stamp
        auto stamp = column<uint32_t>(at, n); // From the previous one, modulo 2^48
        auto sequence = column<uint32_t>(at, n); // From the end of the port's previous frame in this direction
        auto length = column<uint16_t>(at, n), port = column<uint16_t>(at, n);
        auto client = column<uint8_t>(at, n), flags = column<uint8_t>(at, n);
        std::vector<uint32_t> ends(2 << 16);
        if (pack) *base = records->stamp;
        uint64_t last = *base;
        for (size_t i = 0; i < n; ++i) {
            Frame& f = records[i];
            if (pack) {
                const uint64_t step = (f.stamp - last) & ((uint64_t(1) << 48) - 1);
                if (step > UINT32_MAX) return false;
                stamp[i] = step;
                length[i] = f.length;
                port[i] = f.port;
                client[i] = f.client;
                flags[i] = f.flags;
            } else {
                f.stamp = last + stamp[i];
                f.length = length[i];
                f.port = port[i];
                f.client = client[i];
                f.flags = flags[i];
            }
            last = f.stamp;
            uint32_t& end = ends[f.port * 2 + (f.flags & 1)];
            if (pack) sequence[i] = f.sequence - end;
            else f.sequence = end + sequence[i];
            end = f.sequence + f.length;
        }
        return true;
    }
};

struct Event {
    uint64_t word;
    static constexpr size_t BASE = 0, WIDTH = 10;

    static bool move(bool pack, Event* records, size_t n, char* at) {
        auto tsc = column<uint32_t>(at, n); // Bits 0 to 31, from the previous word's, modulo 2^32
        auto count = column<uint32_t>(at, n); // Bits 44 to 63
        auto slot = column<uint16_t>(at, n); // Bits 32 to 43: kind and slot, or more of a burst's TSC
        uint32_t last = 0;
        for (size_t i = 0; i < n; ++i) {
            uint64_t& word = records[i].word;
            if (pack) {
                tsc[i] = uint32_t(word) - last;
                count[i] = word >> 44;
                slot[i] = word >> 32 & 0xfff;
            } else word = uint64_t(count[i]) << 44 | uint64_t(slot[i]) << 32 | uint32_t(last + tsc[i]);
            last = word;
        }
        return true;
    }
};

struct Pdu {
    struct Unused { uint8_t bytes[5]; };
    uint64_t tsc; // 0 for a received one
    uint32_t bytes;
    uint16_t cid, connection;
    uint8_t type, io, detail;
    Unused unused;
    static constexpr size_t BASE = 0, WIDTH = 24;

    static bool move(bool pack, Pdu* records, size_t n, char* at) {
        // From the TSC of the type's previous PDU, modulo 2^64, in two halves
        auto low = column<uint32_t>(at, n), high = column<uint32_t>(at, n);
        auto bytes = column<uint32_t>(at, n);
        auto cid = column<uint16_t>(at, n), connection = column<uint16_t>(at, n);
        auto type = column<uint8_t>(at, n), io = column<uint8_t>(at, n), detail = column<uint8_t>(at, n);
        auto unused = column<Unused>(at, n);
        uint64_t tscs[256] = {};
        for (size_t i = 0; i < n; ++i) {
            Pdu& p = records[i];
            if (pack) {
                const uint64_t step = p.tsc - tscs[p.type];
                low[i] = step;
                high[i] = step >> 32;
                bytes[i] = p.bytes;
                cid[i] = p.cid;
                connection[i] = p.connection;
                type[i] = p.type;
                io[i] = p.io;
                detail[i] = p.detail;
                unused[i] = p.unused;
            } else p = {tscs[type[i]] + (uint64_t(high[i]) << 32 | low[i]), bytes[i], cid[i], connection[i],
                        type[i], io[i], detail[i], unused[i]};
            tscs[p.type] = p.tsc;
        }
        return true;
    }
};

struct Sniff { char magic[8]; uint64_t pairs, records, others[4]; };
struct Marks {
    char magic[8];
    uint32_t version, round_kind;
    uint64_t clocks[6], rounds, words;
    uint32_t slots, first_fd;
    uint64_t server;
};
struct Pdus { char magic[8]; uint64_t records; };
static_assert(sizeof(Frame) == 16 && sizeof(Event) == 8 && sizeof(Pdu) == 24 && sizeof(Sniff) == 56
              && sizeof(Marks) == 96 && sizeof(Pdus) == 16 && __BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__);

template<class T> T header(Input& in, Output& out, const char* magic) {
    T h;
    in.take(&h, sizeof h);
    if (memcmp(h.magic, magic, sizeof h.magic)) fail(in.path, std::string("no ") + magic + " header");
    out.write(&h, sizeof h);
    return h;
}

template<class Record> void blocks(bool pack, Input& in, Output& out, uint64_t left) {
    const Buffer records = allocate(BLOCK * sizeof(Record)), columns = allocate(Record::BASE + BLOCK * Record::WIDTH);
    while (left) {
        const size_t n = std::min<uint64_t>(left, BLOCK);
        const size_t whole = n * sizeof(Record), split = Record::BASE + n * Record::WIDTH;
        if (pack) in.take(records.get(), whole);
        else in.take(columns.get(), split);
        if (!Record::move(pack, reinterpret_cast<Record*>(records.get()), n, columns.get()))
            fail(in.path, "a record's stamp is before the previous one's or 2^32 ticks or more after it");
        if (pack) out.write(columns.get(), split);
        else out.write(records.get(), whole);
        left -= n;
    }
}

void convert(bool pack, const std::string& path) {
    const std::string name = path.substr(path.rfind('/') + 1), packed = path + ".pack";
    if (name != "sniff.bin" && name != "marks.bin" && name != "pdus.bin" && name != "taken.bin")
        fail(path, "not a sniff.bin, marks.bin, pdus.bin or taken.bin");
    Input in(pack ? path : packed, !pack);
    Output out(pack ? packed : path, pack);
    const Buffer buffer = allocate(CHUNK);
    auto copy = [&](uint64_t left) {
        while (left) {
            const size_t n = std::min<uint64_t>(left, CHUNK);
            in.take(buffer.get(), n);
            out.write(buffer.get(), n);
            left -= n;
        }
    };
    if (name == "sniff.bin") {
        const auto h = header<Sniff>(in, out, "SBSNIFF");
        copy(h.pairs * 24);
        blocks<Frame>(pack, in, out, h.records);
    } else if (name == "marks.bin") {
        const auto h = header<Marks>(in, out, "SBMARKS");
        if (h.version != 3 || !h.round_kind || h.round_kind > 4) fail(in.path, "unknown SBMARKS version or round kind");
        // The peers, then the full TSCs of the first burst and the first call, or of the call alone
        copy((uint64_t(h.slots) + (h.round_kind == 3 ? 2 : h.round_kind == 4)) * 8);
        blocks<Event>(pack, in, out, h.words);
    } else if (name == "pdus.bin") blocks<Pdu>(pack, in, out, header<Pdus>(in, out, "SBPDUS2").records);
    while (const size_t n = in.read(buffer.get(), CHUNK)) out.write(buffer.get(), n); // The gaps, or all of taken.bin
    out.finish();
}
} // namespace

int main(int argc, char** argv) {
    const std::string mode = argc > 2 ? argv[1] : "";
    const bool pack = mode == "pack";
    if (!pack && mode != "unpack") {
        fputs("usage: stackbench-pack pack PATH... | unpack PATH.pack...\n", stderr);
        return 1;
    }
    for (int i = 2; i < argc; ++i) {
        std::string path = argv[i];
        if (!pack) {
            if (!path.ends_with(".pack")) fail(path, "not a .pack");
            path.resize(path.size() - 5);
        }
        convert(pack, path);
    }
    if (!pack) return 0;
    made.clear(); // Now the .pack files must stay: they are all there is of an original once it is removed.
    for (int i = 2; i < argc; ++i)
        if (unlink(argv[i])) fail(argv[i], std::string("packed but not removed: ") + strerror(errno));
}
