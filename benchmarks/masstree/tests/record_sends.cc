// SPDX-License-Identifier: MIT
// Copyright (c) 2025-2026 Minhu Wang
// Script socket admissions under the real kvflush. Include the Linux writer
// here so the test can read its rings without a listener or a loader.
#include "record_linux.cc"
#include "record.hh"
#include "msgpack.hh"
#include <socket_mux.h>
#include <socket_mux_worker.h>
#include <string_view>

#define CHECK(x) do { if (!(x)) errx(1, "line %d: %s", __LINE__, #x); } while (0)

static_assert(SBL_LINUX_VERSION == 7);
static unsigned calls, yields;
// With eight bytes buffered, reserving up to five bytes of string header
// plus this payload forces growth in mtd's 20 KiB output buffer.
static const std::string large(20470, 'J');
static const std::string tail = "\xda\x4f\xf6" + large;

extern "C" int __real_mux_listen(int, int) { abort(); }
extern "C" ssize_t __real_mux_recv(int, void*, size_t, int) { abort(); }
extern "C" int __real_mux_epoll_wait(int, epoll_event*, int, int) { abort(); }
extern "C" int masstree_worker_stopping() { return 0; }
void mux_worker_yield() { ++yields; }

ssize_t mux_send(int fd, const void* buf, size_t len, int flags) {
    CHECK(fd == 5 && !flags);
    std::string_view bytes(static_cast<const char*>(buf), len);
    switch (++calls) {
    case 1:
        CHECK(bytes == "\x93\x01\x03\xa1G\x93\x02\x03\xa1H" && r.s_at == 2 && !r.r_at);
        return 5;
    case 2:
        CHECK(bytes == "\x93\x02\x03\xa1H" && r.r_at == 1);
        errno = EAGAIN;
        return -1;
    case 3:
        CHECK(bytes == "\x93\x02\x03\xa1H" && r.r_at == 1 && yields == 1);
        return 5;
    case 4:
        CHECK(bytes == "\x93\x03\x03\xa1I\x93\x04\x03" && r.s_at == 4 && r.r_at == 2);
        return 8; // I and J's header, while the serializer reserves J's string
    case 5:
        CHECK(bytes == tail);
        return 1; // crosses no end
    case 6:
        CHECK(bytes == std::string_view(tail).substr(1) && r.r_at == 4);
        return len;
    case 7:
        CHECK(bytes == "\x93\x05\x03\xa1K");
        return 5;
    default: abort();
    }
}

struct client {
    int fd = 5, seq = 0;
    struct kvout* kvout = new_kvout(fd, 20 * 1024);
    int check(int) const { return seq % 2; } // read G/H and I/J in pairs
    uint64_t xposition() const { return 5 * seq; }
    void reply(lcdf::Str value) {
        ++seq;
        RECORD_REQUEST(this);
        msgpack::unparser<struct kvout>(*kvout) << msgpack::array(3) << seq << 3 << value;
        RECORD_REPLY(this)
    }
};

static void check_send(unsigned i, unsigned count, bool more) {
    CHECK(i < r.r_at);
    uint64_t word = marks.rounds[i];
    CHECK(word >> 62 == 3 && ((word >> 32) & 0x3fff) == 5);
    CHECK(((word >> 46) & 0x7fff) == count && ((word >> 61) & 1) == more);
}

int main() {
    r.s = marks.s;
    __atomic_store_n(&r.wanted, 1, __ATOMIC_RELEASE);
    RECORD_WINDOW(nullptr, 0);
    client c;
    c.reply("G");
    c.reply("H");
    CHECK(kvflush(c.kvout) == 10 && r.r_at == 2);
    check_send(0, 1, true);
    check_send(1, 1, false);

    c.reply("I");
    c.reply(large);
    CHECK(r.r_at == 3 && c.kvout->capacity > 20 * 1024);
    check_send(2, 1, true);
    CHECK(kvflush(c.kvout) == int(tail.size()) && r.r_at == 5);
    check_send(3, 0, true);
    check_send(4, 1, false);

    CHECK(r.s_at == 4);
    for (unsigned i = 0; i < 4; ++i) {
        CHECK((marks.s[i] >> 32 & 0x3fff) == 5 && (marks.s[i] >> 48) == 5 * (i + 1));
        CHECK((marks.s[i] >> 46 & 1) == (i % 2 == 0)); // G and I kept
    }
    __atomic_store_n(&r.wanted, 0, __ATOMIC_RELEASE);
    RECORD_WINDOW(nullptr, 4);
    CHECK(!r.on && r.requests == 4 && !marks.invalid_admission);
    c.reply("K");
    CHECK(kvflush(c.kvout) == 5 && calls == 7);
    RECORD_WINDOW(nullptr, 5);
    free_kvout(c.kvout);
    CHECK(r.requests == 4 && r.s_at == 4 && r.r_at == 5 && !marks.invalid_admission);
    puts("record_sends: short send, EAGAIN, growth and window close passed");
}
