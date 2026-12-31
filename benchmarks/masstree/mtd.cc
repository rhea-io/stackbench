/* Masstree
 * Eddie Kohler, Yandong Mao, Robert Morris
 * Copyright (c) 2012-2014 President and Fellows of Harvard College
 * Copyright (c) 2012-2014 Massachusetts Institute of Technology
 *
 * Permission is hereby granted, free of charge, to any person obtaining a
 * copy of this software and associated documentation files (the "Software"),
 * to deal in the Software without restriction, subject to the conditions
 * listed in the Masstree LICENSE file. These conditions include: you must
 * preserve this copyright notice, and you cannot mention the copyright
 * holders in advertising related to the Software without their permission.
 * The Software is provided WITHOUT ANY WARRANTY, EXPRESS OR IMPLIED. This
 * notice is a summary of the Masstree LICENSE file; the license in that file
 * is legally binding.
 */
// -*- mode: c++ -*-
// mtd: key/value server
//

#include <cstdlib>
#include <stdio.h>
#include <stdarg.h>
#include <ctype.h>
#include <stdlib.h>
#include <unistd.h>
#include <sys/socket.h>
#include <immintrin.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <sys/select.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <limits.h>
#if HAVE_SYS_EPOLL_H
#include <sys/epoll.h>
#endif
#if __linux__
#include <asm-generic/mman.h>
#endif
#include <fcntl.h>
#include <assert.h>
#include <string.h>
#include <pthread.h>
#include <math.h>
#include <signal.h>
#include <errno.h>
#include <inttypes.h>
#include <string>
#ifdef __linux__
#include <malloc.h>
#endif
#include "nodeversion.hh"
#include "kvstats.hh"
#include "json.hh"
#include "kvtest.hh"
#include "kvrandom.hh"
#include "clp.h"
#include "log.hh"
#include "checkpoint.hh"
#include "file.hh"
#include "kvproto.hh"
#include "query_masstree.hh"
#include "masstree_tcursor.hh"
#include "masstree_insert.hh"
#include "masstree_remove.hh"
#include "masstree_scan.hh"
#include "msgpack.hh"
#include "masstree_tp.h"
#include "record.hh"

#include <algorithm>
#include <deque>
#include <socket_mux.h>
#include <evalsync.h>
#include <atomic>
#include <map>
#include <socket_mux_worker.h>

template< class T, class M >
static inline constexpr ptrdiff_t offset_of( const M T::*member ) {
    return reinterpret_cast< ptrdiff_t >( &( reinterpret_cast< T* >( 0 )->*member ) );
}

template< class T, class M >
static inline constexpr T* owner_of( M *ptr, const M T::*member ) {
    return reinterpret_cast< T* >( reinterpret_cast< intptr_t >( ptr ) - offset_of( member ) );
}

#if defined(SOCKET_MUX_USE_COMPLETION)
    constexpr int RING_SIZE = 1024;
    // Fixed-file slots per owner: the most connections one owner can hold open at once.
    constexpr int FIXED_FILES = 8192;
#else
// always_assert's __LINE__ and IX's debug info carry line numbers into the binary. Shared code
// keeps each build's numbering, including bd68defc's for backends without completions.
#line 91
#endif

using lcdf::StringAccum;

enum { CKState_Quit, CKState_Uninit, CKState_Ready, CKState_Go };

volatile bool timeout[2] = {false, false};
double duration[2] = {10, 0};

Masstree::default_table *tree;

// all default to the number of cores
static int udpthreads = 0;
static int tcpthreads = 0;
static int nckthreads = 0;
static int testthreads = 0;
static int nlogger = 0;
static std::vector<int> cores;

static bool logging = true;
static bool pinthreads = false;
static bool recovery_only = false;
volatile uint64_t globalepoch = 1;     // global epoch, updated by main thread regularly
volatile uint64_t active_epoch = 1;
static int port = 2117;
static uint64_t test_limit = ~uint64_t(0);
static int doprint = 0;
int kvtest_first_seed = 31949;

static volatile sig_atomic_t go_quit = 0;
static int quit_pipe[2];

static std::vector<const char*> logdirs;
static std::vector<const char*> ckpdirs;

static logset* logs;
volatile bool recovering = false; // so don't add log entries, and free old value immediately

static double checkpoint_interval = 1000000;
static kvepoch_t ckp_gen = 0; // recover from checkpoint
static ckstate *cks = NULL; // checkpoint status of all checkpointing threads
static pthread_cond_t rec_cond;
pthread_mutex_t rec_mu;
static int rec_nactive;
static int rec_state = REC_NONE;

kvtimestamp_t initial_timestamp;

static pthread_cond_t checkpoint_cond;
static pthread_mutex_t checkpoint_mu;

static void tcp_threadfunc(mux_worker* worker, void* arg);
static std::atomic<bool> workers_stopping{false};
extern "C" int masstree_worker_stopping() {
    return workers_stopping.load(std::memory_order_acquire);
}

static void prepare_thread(threadinfo *ti);
static void* udp_threadfunc(void* ti);

static void log_init();
static void recover(threadinfo*);
static kvepoch_t read_checkpoint(threadinfo*, const char *path);

static void* conc_checkpointer(void* ti);
static void recovercheckpoint(threadinfo* ti);

static void *canceling(void *);
static void catchint(int);
static void epochinc(int);

// The owners' statistics: where MASSTREE_MUX_STATS names a file, a thread of
// its own rewrites it every OWNER_STATS_PERIOD_MS, and once more after the
// workers joined, with each TCP worker's accepted connections so far:
// {"owners": [{"accepted": N}, ...]}, in worker order. A rename replaces it
// whole.
static constexpr long OWNER_STATS_PERIOD_MS = 500;
struct alignas(64) owner_count {
    std::atomic<uint64_t> accepted{0}; // written by its worker only (relaxed)
};
static owner_count* owner_accepted;
static struct {
    const char* path;
    pthread_t thread;
    pthread_mutex_t mutex = PTHREAD_MUTEX_INITIALIZER;
    pthread_cond_t cond = PTHREAD_COND_INITIALIZER;
    bool running, stop, warned;
} owner_stats;
static int owner_stats_start();
static int owner_stats_finish();

/* running local tests */
void test_timeout(int) {
    size_t n;
    for (n = 0; n < arraysize(timeout) && timeout[n]; ++n)
        /* do nothing */;
    if (n < arraysize(timeout)) {
        timeout[n] = true;
        if (n + 1 < arraysize(timeout) && duration[n + 1])
            xalarm(duration[n + 1]);
    }
}

struct kvtest_client {
    kvtest_client()
        : checks_(0), kvo_() {
    }
    kvtest_client(const char *testname)
        : testname_(testname), checks_(0), kvo_() {
    }

    int id() const {
        return ti_->index();
    }
    int nthreads() const {
        return testthreads;
    }
    void set_thread(threadinfo *ti) {
        ti_ = ti;
    }
    void register_timeouts(int n) {
        always_assert(n <= (int) arraysize(::timeout));
        for (int i = 1; i < n; ++i)
            if (duration[i] == 0)
                duration[i] = 0;//duration[i - 1];
    }
    bool timeout(int which) const {
        return ::timeout[which];
    }
    uint64_t limit() const {
        return test_limit;
    }
    Json param(const String&) const {
        return Json();
    }
    double now() const {
        return ::now();
    }

    void get(long ikey, Str *value);
    void get(const Str &key);
    void get(long ikey) {
        quick_istr key(ikey);
        get(key.string());
    }
    void get_check(const Str &key, const Str &expected);
    void get_check(const char *key, const char *expected) {
        get_check(Str(key, strlen(key)), Str(expected, strlen(expected)));
    }
    void get_check(long ikey, long iexpected) {
        quick_istr key(ikey), expected(iexpected);
        get_check(key.string(), expected.string());
    }
    void get_check_key8(long ikey, long iexpected) {
        quick_istr key(ikey, 8), expected(iexpected);
        get_check(key.string(), expected.string());
    }
    void get_check_key10(long ikey, long iexpected) {
        quick_istr key(ikey, 10), expected(iexpected);
        get_check(key.string(), expected.string());
    }
    void get_col_check(const Str &key, int col, const Str &expected);
    void get_col_check_key10(long ikey, int col, long iexpected) {
        quick_istr key(ikey, 10), expected(iexpected);
        get_col_check(key.string(), col, expected.string());
    }
    bool get_sync(long ikey);

    void put(const Str &key, const Str &value);
    void put(const char *key, const char *val) {
        put(Str(key, strlen(key)), Str(val, strlen(val)));
    }
    void put(long ikey, long ivalue) {
        quick_istr key(ikey), value(ivalue);
        put(key.string(), value.string());
    }
    void put_key8(long ikey, long ivalue) {
        quick_istr key(ikey, 8), value(ivalue);
        put(key.string(), value.string());
    }
    void put_key10(long ikey, long ivalue) {
        quick_istr key(ikey, 10), value(ivalue);
        put(key.string(), value.string());
    }
    void put_col(const Str &key, int col, const Str &value);
    void put_col_key10(long ikey, int col, long ivalue) {
        quick_istr key(ikey, 10), value(ivalue);
        put_col(key.string(), col, value.string());
    }

    bool remove_sync(long ikey);

    void puts_done() {
    }
    void wait_all() {
    }
    void rcu_quiesce() {
    }
    String make_message(StringAccum &sa) const;
    void notice(const char *fmt, ...);
    void fail(const char *fmt, ...);
    const Json& report(const Json& x) {
        return report_.merge(x);
    }
    void finish() {
        fprintf(stderr, "%d: %s\n", ti_->index(), report_.unparse().c_str());
    }
    threadinfo *ti_;
    query<row_type> q_[10];
    const char *testname_;
    kvrandom_lcg_nr rand;
    int checks_;
    Json report_;
    struct kvout *kvo_;
    static volatile int failing;
};

volatile int kvtest_client::failing;

void kvtest_client::get(long ikey, Str *value)
{
    quick_istr key(ikey);
    if (!q_[0].run_get1(tree->table(), key.string(), 0, *value, *ti_))
        *value = Str();
}

void kvtest_client::get(const Str &key)
{
    Str val;
    (void) q_[0].run_get1(tree->table(), key, 0, val, *ti_);
}

void kvtest_client::get_check(const Str &key, const Str &expected)
{
    Str val;
    if (!q_[0].run_get1(tree->table(), key, 0, val, *ti_)) {
        fail("get(%.*s) failed (expected %.*s)\n", key.len, key.s, expected.len, expected.s);
        return;
    }
    if (val.len != expected.len || memcmp(val.s, expected.s, val.len) != 0)
        fail("get(%.*s) returned unexpected value %.*s (expected %.*s)\n", key.len, key.s,
             std::min(val.len, 40), val.s, std::min(expected.len, 40), expected.s);
    else
        ++checks_;
}

void kvtest_client::get_col_check(const Str &key, int col, const Str &expected)
{
    Str val;
    if (!q_[0].run_get1(tree->table(), key, col, val, *ti_)) {
        fail("get.%d(%.*s) failed (expected %.*s)\n", col, key.len, key.s,
             expected.len, expected.s);
        return;
    }
    if (val.len != expected.len || memcmp(val.s, expected.s, val.len) != 0)
        fail("get.%d(%.*s) returned unexpected value %.*s (expected %.*s)\n",
             col, key.len, key.s, std::min(val.len, 40), val.s,
             std::min(expected.len, 40), expected.s);
    else
        ++checks_;
}

bool kvtest_client::get_sync(long ikey) {
    quick_istr key(ikey);
    Str val;
    return q_[0].run_get1(tree->table(), key.string(), 0, val, *ti_);
}

void kvtest_client::put(const Str &key, const Str &value) {
    while (failing)
        /* do nothing */;
    q_[0].run_replace(tree->table(), key, value, *ti_);
    if (ti_->logger()) // NB may block
        ti_->logger()->record(logcmd_replace, q_[0].query_times(), key, value);
}

void kvtest_client::put_col(const Str &key, int col, const Str &value) {
    while (failing)
        /* do nothing */;
#if !MASSTREE_ROW_TYPE_STR
    if (!kvo_)
        kvo_ = new_kvout(-1, 2048);
    Json req[2] = {Json(col), Json(String::make_stable(value))};
    (void) q_[0].run_put(tree->table(), key, &req[0], &req[2], *ti_);
    if (ti_->logger()) // NB may block
        ti_->logger()->record(logcmd_put, q_[0].query_times(), key,
                              &req[0], &req[2]);
#else
    (void) key, (void) col, (void) value;
    assert(0);
#endif
}

bool kvtest_client::remove_sync(long ikey) {
    quick_istr key(ikey);
    bool removed = q_[0].run_remove(tree->table(), key.string(), *ti_);
    if (removed && ti_->logger()) // NB may block
        ti_->logger()->record(logcmd_remove, q_[0].query_times(), key.string(), Str());
    return removed;
}

String kvtest_client::make_message(StringAccum &sa) const {
    const char *begin = sa.begin();
    while (begin != sa.end() && isspace((unsigned char) *begin))
        ++begin;
    String s = String(begin, sa.end());
    if (!s.empty() && s.back() != '\n')
        s += '\n';
    return s;
}

void kvtest_client::notice(const char *fmt, ...) {
    va_list val;
    va_start(val, fmt);
    String m = make_message(StringAccum().vsnprintf(500, fmt, val));
    va_end(val);
    if (m)
        fprintf(stderr, "%d: %s", ti_->index(), m.c_str());
}

void kvtest_client::fail(const char *fmt, ...) {
    static nodeversion32 failing_lock(false);
    static nodeversion32 fail_message_lock(false);
    static String fail_message;
    failing = 1;

    va_list val;
    va_start(val, fmt);
    String m = make_message(StringAccum().vsnprintf(500, fmt, val));
    va_end(val);
    if (!m)
        m = "unknown failure";

    fail_message_lock.lock();
    if (fail_message != m) {
        fail_message = m;
        fprintf(stderr, "%d: %s", ti_->index(), m.c_str());
    }
    fail_message_lock.unlock();

    if (doprint) {
        failing_lock.lock();
        fprintf(stdout, "%d: %s", ti_->index(), m.c_str());
        tree->print(stdout);
        fflush(stdout);
    }

    always_assert(0);
}

static void* testgo(void* x) {
    kvtest_client *kc = reinterpret_cast<kvtest_client*>(x);
    kc->ti_->pthread() = pthread_self();
    prepare_thread(kc->ti_);

    if (strcmp(kc->testname_, "rw1") == 0)
        kvtest_rw1(*kc);
    else if (strcmp(kc->testname_, "rw2") == 0)
        kvtest_rw2(*kc);
    else if (strcmp(kc->testname_, "rw3") == 0)
        kvtest_rw3(*kc);
    else if (strcmp(kc->testname_, "rw4") == 0)
        kvtest_rw4(*kc);
    else if (strcmp(kc->testname_, "rwsmall24") == 0)
        kvtest_rwsmall24(*kc);
    else if (strcmp(kc->testname_, "rwsep24") == 0)
        kvtest_rwsep24(*kc);
    else if (strcmp(kc->testname_, "palma") == 0)
        kvtest_palma(*kc);
    else if (strcmp(kc->testname_, "palmb") == 0)
        kvtest_palmb(*kc);
    else if (strcmp(kc->testname_, "rw16") == 0)
        kvtest_rw16(*kc);
    else if (strcmp(kc->testname_, "rw5") == 0
             || strcmp(kc->testname_, "rw1fixed") == 0)
        kvtest_rw1fixed(*kc);
    else if (strcmp(kc->testname_, "ycsbk") == 0)
        kvtest_ycsbk(*kc);
    else if (strcmp(kc->testname_, "wd1") == 0)
        kvtest_wd1(10000000, 1, *kc);
    else if (strcmp(kc->testname_, "wd1check") == 0)
        kvtest_wd1_check(10000000, 1, *kc);
    else if (strcmp(kc->testname_, "w1") == 0)
        kvtest_w1_seed(*kc, kvtest_first_seed + kc->id());
    else if (strcmp(kc->testname_, "r1") == 0)
        kvtest_r1_seed(*kc, kvtest_first_seed + kc->id());
    else if (strcmp(kc->testname_, "wcol1") == 0)
        kvtest_wcol1at(*kc, kc->id() % 24, kvtest_first_seed + kc->id() % 48, 5000000);
    else if (strcmp(kc->testname_, "rcol1") == 0)
        kvtest_rcol1at(*kc, kc->id() % 24, kvtest_first_seed + kc->id() % 48, 5000000);
    else
        kc->fail("unknown test '%s'", kc->testname_);
    return 0;
}

static const char * const kvstats_name[] = {
    "ops", "ops_per_sec", "puts", "gets", "scans", "puts_per_sec", "gets_per_sec", "scans_per_sec"
};

void runtest(const char *testname, int nthreads) {
    std::vector<kvtest_client> clients(nthreads, kvtest_client(testname));
    ::testthreads = nthreads;
    for (int i = 0; i < nthreads; ++i)
        clients[i].set_thread(threadinfo::make(threadinfo::TI_PROCESS, i));
    bzero((void *)timeout, sizeof(timeout));
    signal(SIGALRM, test_timeout);
    if (duration[0])
        xalarm(duration[0]);
    for (int i = 0; i < nthreads; ++i) {
        int r = pthread_create(&clients[i].ti_->pthread(), 0, testgo, &clients[i]);
        always_assert(r == 0);
    }
    for (int i = 0; i < nthreads; ++i)
        pthread_join(clients[i].ti_->pthread(), 0);

    kvstats kvs[arraysize(kvstats_name)];
    for (int i = 0; i < nthreads; ++i)
        for (int j = 0; j < (int) arraysize(kvstats_name); ++j)
            if (double x = clients[i].report_.get_d(kvstats_name[j]))
                kvs[j].add(x);
    for (int j = 0; j < (int) arraysize(kvstats_name); ++j)
        kvs[j].print_report(kvstats_name[j]);
}

static inline char* utils_datetime(char* full, size_t len)
{
    mux_worker_guard guard;
    struct tm tm;
    struct tm * timeinfo;
    char buffer[100];

    struct timespec ts;
    clock_gettime(CLOCK_REALTIME, &ts);

    timeinfo = gmtime_r(&ts.tv_sec, &tm);
    strftime(buffer, sizeof(buffer), "%FT%T", timeinfo);
    snprintf(full, len, "%s.%09ldZ", buffer, ts.tv_nsec);

    return full;
}

static void network_error(const char* operation) {
    int error = mux_errno();
    mux_worker_guard guard;
    fprintf(stderr, "%s: %s (%d)\n", operation, strerror(error), error);
}

struct conn {
    int fd;
#if defined(SOCKET_MUX_USE_COMPLETION)
    struct mux_ring *ring;
    int ring_offset;
    int opc;
    FLOW_URING_STATE state;
    // Off the event loop, waiting for its operations in flight to complete before its delete.
    bool closing;
#else
    bool queued = false; // on the ready list
    bool event = false;  // an event came, and no receive has followed it
#line 545
#endif
    enum { inbufsz = 20 * 1024, inbufrefill = 16 * 1024 };

#if defined(SOCKET_MUX_USE_COMPLETION)
    conn(int s, struct mux_ring *ring, int offset)
        : fd(s), ring(ring), ring_offset(offset), inbuf_(new char[inbufsz]), opc(MUX_OP_RECV),
          state(FLOW_URING_STATE::FLOW_URING_STATE_NONE), closing(false),
          inbufpos_(0), inbuflen_(0), kvout(new_kvout(s, 20 * 1024, ring, ring_offset)),
          inbuftotal_(0), handshake_done(false), peer_closed_(false) {
    }
#else
    conn(int s)
        : fd(s), inbuf_(new char[inbufsz]),
          inbufpos_(0), inbuflen_(0), kvout(new_kvout(s, 20 * 1024)),
          inbuftotal_(0), handshake_done(false) {
    }
#endif
    ~conn() { RECORD_CLOSED(this);
        if (mux_close(fd)) { network_error("close"); _Exit(EXIT_FAILURE); }
        free_kvout(kvout);
        delete[] inbuf_;
        for (char* x : oldinbuf_)
            delete[] x;
    }

    Json& receive() {
        while (!parser_.done()) {
            int available = check(2);
            if (available <= 0)
                break;
            inbufpos_ += parser_.consume(inbuf_ + inbufpos_, available,
                                         String::make_stable(inbuf_, inbufsz));
        }
        if (parser_.success() && parser_.result().is_a())
            parser_.reset();
        else
            parser_.result() = Json();
        return parser_.result();
    }

    // One complete request, zero for would-block, or -1 for a terminal receive.
    int try_receive() {
        while (!parser_.done()) {
            int available = check(2);
            if (available <= 0)
                return available;
            inbufpos_ += parser_.consume(inbuf_ + inbufpos_, available,
                                         String::make_stable(inbuf_, inbufsz));
        }
#if defined(SOCKET_MUX_USE_COMPLETION)
        // A completed invalid request also reaches fetch(), and begin_close waits out its completions.
        return 1;
#else
        // A completed invalid request also reaches fetch() and connection cleanup.
        return 1;
#endif
    }

    Json& fetch() {
        if (parser_.success() && parser_.result().is_a())
            parser_.reset();
        else
            parser_.result() = Json();
        return parser_.result();
    }

    int check(int tryhard) {
        // printf("[fd %d]: check inbufpos: %d, inbuflen: %d\n", fd, inbufpos_, inbuflen_);
        if (inbufpos_ == inbuflen_ && tryhard)
            return hard_check(tryhard);
        return inbuflen_ - inbufpos_;
    }

    uint64_t xposition() const {
        return inbuftotal_ + inbufpos_;
    }
    Str recent_string(uint64_t xposition) const {
        if (xposition - inbuftotal_ <= unsigned(inbufpos_))
            return Str(inbuf_ + (xposition - inbuftotal_),
                       inbuf_ + inbufpos_);
        else
            return Str();
    }

    bool is_handshake_done() const {
        return handshake_done;
    }

    void set_handshake_done() {
        handshake_done = true;
    }

#if defined(SOCKET_MUX_USE_COMPLETION)
    void handle_recv(struct mux_cqe* cqe);
    void issue_recv();
    void begin_close();
    // No receive or send of this connection is in flight.
    bool idle() const {
        return state == FLOW_URING_STATE_NONE && kvout->state == FLOW_URING_STATE_NONE;
    }
#else
#line 640
#endif

  private:
    char* inbuf_;
    int inbufpos_;
    int inbuflen_;
    bool handshake_done;
    std::vector<char*> oldinbuf_;
    msgpack::streaming_parser parser_;
  public:
    struct kvout *kvout; RECORD_FIELD
  private:
    uint64_t inbuftotal_;
#if defined(SOCKET_MUX_USE_COMPLETION)
    // A receive saw the end of the stream or an error: no receive follows.
    bool peer_closed_;
#else
#line 652
#endif

    // Positive bytes, zero for would-block, or -1 for a terminal receive.
    int hard_check(int tryhard);
};

int conn::hard_check(int tryhard) {
    masstree_precondition(inbufpos_ == inbuflen_);

#if defined(SOCKET_MUX_USE_COMPLETION)
    if (this->state != FLOW_URING_STATE_NONE)
        return 0;
    if (peer_closed_)
        return -1;
#else
    event = false;
#line 664
#endif

    if (parser_.empty()) {
        inbuftotal_ += inbufpos_;
        inbufpos_ = inbuflen_ = 0;
        for (auto x : oldinbuf_)
            delete[] x;
        oldinbuf_.clear();
    } else if (inbufpos_ == inbufsz) {
        oldinbuf_.push_back(inbuf_);
        inbuf_ = new char[inbufsz];
        inbuftotal_ += inbufpos_;
        inbufpos_ = inbuflen_ = 0;
    }

    if (tryhard == 1) {
        fd_set rfds;
        FD_ZERO(&rfds);
        FD_SET(fd, &rfds);
        struct timeval tv = {0, 0};
        if (select(fd + 1, &rfds, NULL, NULL, &tv) <= 0)
            return 0;
    } else if (RECORD_BEFORE_FLUSH(this) kvflush(kvout) < 0)
        return -1;

    ssize_t r = mux_recv(fd, inbuf_ + inbufpos_, inbufsz - inbufpos_, 0);
    if (r > 0) {
        inbuflen_ += r;
        return r;
    }
    if (r == 0 || (mux_errno() != EAGAIN && mux_errno() != EWOULDBLOCK
                   && mux_errno() != EINTR)) {
#if defined(SOCKET_MUX_USE_COMPLETION)
        // The close waits for completions that still own the connection (begin_close).
        peer_closed_ = true;
        return -1;
#else
#line 700
        return -1;
#endif
    }
    return 0;
}

#if defined(SOCKET_MUX_USE_COMPLETION)
void conn::issue_recv() {
    if (closing || peer_closed_)
        return;
    if (this->state == FLOW_URING_STATE_SUBMIT || this->state == FLOW_URING_STATE_PENDING) {
        this->state = FLOW_URING_STATE_PENDING;
        return;
    }
    // Unparsed bytes: the ready queue parses them first.
    if (inbufpos_ != inbuflen_)
        return;

    if (parser_.empty()) {
        inbuftotal_ += inbufpos_;
        inbufpos_ = inbuflen_ = 0;
        for (auto x : oldinbuf_)
            delete[] x;
        oldinbuf_.clear();
    } else if (inbufpos_ == inbufsz) {
        // A request split across receives continues in a new buffer; the parser keeps the old one.
        oldinbuf_.push_back(inbuf_);
        inbuf_ = new char[inbufsz];
        inbuftotal_ += inbufpos_;
        inbufpos_ = inbuflen_ = 0;
    }

    // printf("[tid %d] [fd %d] issue recv, pos: %d, len: %d\n", gettid(), this->fd, inbufpos_, inbuflen_);
    int r;
    while ((r = mux_submit_recv(ring, ring_offset, inbuf_ + inbuflen_, inbufsz - inbuflen_, 0, &this->opc, 1))
           == -EAGAIN)
        make_sq_room(ring, fd);
    if (r != 0) {
        mux_worker_guard guard;
        fprintf(stderr, "[fd %d] mux_submit_recv: %s (%d)\n", fd, strerror(-r), -r);
        _Exit(EXIT_FAILURE);
    }
    this->state = FLOW_URING_STATE_SUBMIT;
}

void conn::handle_recv(struct mux_cqe* cqe) {
    if (cqe->res <= 0) {
        if (cqe->res < 0)
            printf("[fd %d] recv error!\n", fd);
        peer_closed_ = true;
        this->state = FLOW_URING_STATE_NONE;
        return;
    }
    inbuflen_ += cqe->res;
    // printf("[tid %d] [fd %d] recv done, pos: %d, len: %d\n", gettid(), this->fd, inbufpos_, inbuflen_);
    bool again = this->state == FLOW_URING_STATE_PENDING;
    this->state = FLOW_URING_STATE_NONE;
    if (again)
        this->issue_recv();
}

void conn::begin_close() {
    closing = true;
    // A receive or send in flight still owns this connection's buffers: the shutdown completes it.
    if (!idle() && mux_shutdown(fd, SHUT_RDWR) && mux_errno() != ENOTCONN) {
        network_error("shutdown");
        _Exit(EXIT_FAILURE);
    }
}

typedef std::deque<conn*> readylist;
#else
// The connections waiting for a turn, each once at most, and the listener's marker. The loop asks for
// events while connections wait here, so one that waits can get another.
struct readylist : std::deque<conn*> {
    void push_back(conn* c) {
        if (c != (conn *) 1) {
            if (c->queued)
                return;
            c->queued = true;
        }
        std::deque<conn*>::push_back(c);
    }
    void pop_front() {
        if (front() != (conn *) 1)
            front()->queued = false;
        std::deque<conn*>::pop_front();
    }
    void remove(conn* c) {
        if (c->queued)
            erase(std::find(begin(), end(), c));
    }
};
#line 742
#endif

struct conninfo {
    int s;
    Json handshake;
};


/* main loop */

enum { clp_val_suffixdouble = Clp_ValFirstUser };
enum { opt_nolog = 1, opt_pin, opt_logdir, opt_port, opt_ckpdir, opt_duration,
       opt_test, opt_test_name, opt_threads, opt_cores,
       opt_print, opt_norun, opt_checkpoint, opt_limit, opt_epoch_interval };
static const Clp_Option options[] = {
    { "no-log", 0, opt_nolog, 0, 0 },
    { 0, 'n', opt_nolog, 0, 0 },
    { "no-run", 0, opt_norun, 0, 0 },
    { "pin", 'p', opt_pin, 0, Clp_Negate },
    { "logdir", 0, opt_logdir, Clp_ValString, 0 },
    { "ld", 0, opt_logdir, Clp_ValString, 0 },
    { "checkpoint", 'c', opt_checkpoint, Clp_ValDouble, Clp_Optional | Clp_Negate },
    { "ckp", 0, opt_checkpoint, Clp_ValDouble, Clp_Optional | Clp_Negate },
    { "ckpdir", 0, opt_ckpdir, Clp_ValString, 0 },
    { "ckdir", 0, opt_ckpdir, Clp_ValString, 0 },
    { "cd", 0, opt_ckpdir, Clp_ValString, 0 },
    { "port", 0, opt_port, Clp_ValInt, 0 },
    { "duration", 'd', opt_duration, Clp_ValDouble, 0 },
    { "limit", 'l', opt_limit, clp_val_suffixdouble, 0 },
    { "test", 0, opt_test, Clp_ValString, 0 },
    { "test-rw1", 0, opt_test_name, 0, 0 },
    { "test-rw2", 0, opt_test_name, 0, 0 },
    { "test-rw3", 0, opt_test_name, 0, 0 },
    { "test-rw4", 0, opt_test_name, 0, 0 },
    { "test-rw5", 0, opt_test_name, 0, 0 },
    { "test-rw16", 0, opt_test_name, 0, 0 },
    { "test-palm", 0, opt_test_name, 0, 0 },
    { "test-ycsbk", 0, opt_test_name, 0, 0 },
    { "test-rw1fixed", 0, opt_test_name, 0, 0 },
    { "threads", 'j', opt_threads, Clp_ValInt, 0 },
    { "cores", 0, opt_cores, Clp_ValString, 0 },
    { "print", 0, opt_print, 0, Clp_Negate },
    { "epoch-interval", 0, opt_epoch_interval, Clp_ValDouble, 0 }
};

static sigset_t controller_signal_mask;
static int run_server(int argc, char **argv);

int
main(int argc, char *argv[])
{
  using std::swap;
  int s, ret, yes = 1, i = 1, firstcore = -1, corestride = 1, remain = 0;
  const char *dotest = 0;
  nlogger = tcpthreads = udpthreads = nckthreads = sysconf(_SC_NPROCESSORS_ONLN);
  Clp_Parser *clp = Clp_NewParser(argc, argv, (int) arraysize(options), options);
  Clp_AddType(clp, clp_val_suffixdouble, Clp_DisallowOptions, clp_parse_suffixdouble, 0);
  int opt;
  const unsigned capabilities = mux_worker_capabilities();
  double epoch_interval_ms = 1000;
  while ((opt = Clp_Next(clp)) >= 0) {
      if (!(capabilities & MUX_WORKER_THREAD_AFFINITY)
          && (opt == opt_pin || opt == opt_cores)) {
          fprintf(stderr, "selected socket-mux execution backend does not support pin/cores options\n");
          return EXIT_FAILURE;
      }
      if (!(capabilities & MUX_WORKER_BLOCKING_CALLS)
          && (opt == opt_logdir || opt == opt_ckpdir || opt == opt_checkpoint
              || opt == opt_norun || opt == opt_test || opt == opt_test_name)) {
          fprintf(stderr, "selected socket-mux execution backend does not support logging paths, recovery, checkpoint or test options\n");
          return EXIT_FAILURE;
      }
      switch (opt) {
      case opt_nolog:
          logging = false;
          break;
      case opt_pin:
          pinthreads = !clp->negated;
          break;
      case opt_threads:
          nlogger = tcpthreads = udpthreads = nckthreads = clp->val.i;
          break;
      case opt_logdir: {
          const char *s = strtok((char *) clp->vstr, ",");
          for (; s; s = strtok(NULL, ","))
              logdirs.push_back(s);
          break;
      }
      case opt_ckpdir: {
          const char *s = strtok((char *) clp->vstr, ",");
          for (; s; s = strtok(NULL, ","))
              ckpdirs.push_back(s);
          break;
      }
      case opt_checkpoint:
          if (clp->negated || (clp->have_val && clp->val.d <= 0))
              checkpoint_interval = -1;
          else if (clp->have_val)
              checkpoint_interval = clp->val.d;
          else
              checkpoint_interval = 30;
          break;
      case opt_port:
          port = clp->val.i;
          break;
      case opt_duration:
          duration[0] = clp->val.d;
          break;
      case opt_limit:
          test_limit = (uint64_t) clp->val.d;
          break;
      case opt_test:
          dotest = clp->vstr;
          break;
      case opt_test_name:
          dotest = clp->option->long_name + 5;
          break;
      case opt_print:
          doprint = !clp->negated;
          break;
      case opt_cores:
          if (firstcore >= 0 || cores.size() > 0) {
              Clp_OptionError(clp, "%<%O%> already given");
              exit(EXIT_FAILURE);
          } else {
              const char *plus = strchr(clp->vstr, '+');
              Json ij = Json::parse(clp->vstr),
                  aj = Json::parse(String("[") + String(clp->vstr) + String("]")),
                  pj1 = Json::parse(plus ? String(clp->vstr, plus) : "x"),
                  pj2 = Json::parse(plus ? String(plus + 1) : "x");
              for (int i = 0; aj && i < aj.size(); ++i)
                  if (!aj[i].is_int() || aj[i].to_i() < 0)
                      aj = Json();
              if (ij && ij.is_int() && ij.to_i() >= 0)
                  firstcore = ij.to_i(), corestride = 1;
              else if (pj1 && pj2 && pj1.is_int() && pj1.to_i() >= 0 && pj2.is_int())
                  firstcore = pj1.to_i(), corestride = pj2.to_i();
              else if (aj) {
                  for (int i = 0; i < aj.size(); ++i)
                      cores.push_back(aj[i].to_i());
              } else {
                  Clp_OptionError(clp, "bad %<%O%>, expected %<CORE1%>, %<CORE1+STRIDE%>, or %<CORE1,CORE2,...%>");
                  exit(EXIT_FAILURE);
              }
          }
          break;
      case opt_norun:
          recovery_only = true;
          break;
      case opt_epoch_interval:
	      epoch_interval_ms = clp->val.d;
	      break;
      default:
          if (opt == Clp_NotOption) {
            remain = Clp_Remain(clp);
            fprintf(stderr, "remain %d arguments for socket-mux\n", remain);
            fflush(stderr);
            break;
          }
          fprintf(stderr, "Usage: mtd [-np] [--ld dir1[,dir2,...]] [--cd dir1[,dir2,...]]\n");
          exit(EXIT_FAILURE);
      }
      if (opt == Clp_NotOption)
          break;
  }
  Clp_DeleteParser(clp);

  if (tcpthreads <= 0 || port <= 0 || port > 65535) {
      fprintf(stderr, "positive --threads and a valid --port are required\n");
      return EXIT_FAILURE;
  }
#ifdef STACKBENCH_ETHDEV_RECORD
  if (tcpthreads != 1) {
      fprintf(stderr, "ethdev recording requires --threads 1\n");
      return EXIT_FAILURE;
  }
#endif
#if defined(SOCKET_MUX_USE_COMPLETION)
#line 994
#else
#line 912
#endif
  if (logging && !(capabilities & MUX_WORKER_BLOCKING_CALLS)) {
      fprintf(stderr, "selected socket-mux execution backend requires --no-log (or -n)\n");
      return EXIT_FAILURE;
  }
#ifdef TRACEPOINT_ENABLED
  if (!(capabilities & MUX_WORKER_NATIVE_TLS)) {
      fprintf(stderr, "selected socket-mux execution backend does not support tracepoints (native library TLS)\n");
      return EXIT_FAILURE;
  }
#endif
  ret = pipe(quit_pipe);
  always_assert(ret == 0);
  ret = fcntl(quit_pipe[1], F_SETFL, O_NONBLOCK);
  always_assert(ret == 0);
  evalsync_init_env();

  if (logdirs.empty())
      logdirs.push_back(".");
  if (ckpdirs.empty())
      ckpdirs.push_back(".");
  if (firstcore < 0)
      firstcore = cores.size() ? cores.back() + 1 : 0;
  for (; (int) cores.size() < udpthreads; firstcore += corestride)
      cores.push_back(firstcore);

  // for -pg profiling
  signal(SIGINT, catchint);
  signal(SIGPIPE, SIG_IGN); // a client's early close is a write error of its connection
  // log epoch starts at 1
  global_log_epoch = 1;
  global_wake_epoch = 0;
  log_epoch_interval.tv_sec = 0;
  log_epoch_interval.tv_usec = 200000;

  // set a timer for incrementing the global epoch
  if (!dotest) {
      if (!epoch_interval_ms) {
	    printf("WARNING: epoch interval is 0, it means no GC is executed\n");
      } else {
        printf("WARNING: epoch interval is %lf \n", epoch_interval_ms);
	  signal(SIGALRM, epochinc);
	  struct itimerval etimer;
	  etimer.it_interval.tv_sec = epoch_interval_ms / 1000;
	  etimer.it_interval.tv_usec = fmod(epoch_interval_ms, 1000) * 1000;
	  etimer.it_value.tv_sec = epoch_interval_ms / 1000;
	  etimer.it_value.tv_usec = fmod(epoch_interval_ms, 1000) * 1000;
	  ret = setitimer(ITIMER_REAL, &etimer, NULL);
	  always_assert(ret == 0);
      }
  }

  // for parallel recovery
  ret = pthread_cond_init(&rec_cond, 0);
  always_assert(ret == 0);
  ret = pthread_mutex_init(&rec_mu, 0);
  always_assert(ret == 0);

  // for waking up the checkpoint thread
  ret = pthread_cond_init(&checkpoint_cond, 0);
  always_assert(ret == 0);
  ret = pthread_mutex_init(&checkpoint_mu, 0);
  always_assert(ret == 0);

  threadinfo *main_ti = threadinfo::make(threadinfo::TI_MAIN, -1);
  main_ti->pthread() = pthread_self();

  initial_timestamp = timestamp();
  tree = new Masstree::default_table;
  tree->initialize(*main_ti);
  printf("%s, %s, pin-threads %s, ", tree->name(), row_type::name(),
         pinthreads ? "enabled" : "disabled");
  if(logging){
    printf("logging enabled\n");
    log_init();
    recover(main_ti);
  } else {
    printf("logging disabled\n");
  }

//   // UDP threads, each with its own port.
//   if (udpthreads == 0)
//       printf("0 udp threads\n");
//   else if (udpthreads == 1)
//       printf("1 udp thread (port %d)\n", port);
//   else
//       printf("%d udp threads (ports %d-%d)\n", udpthreads, port, port + udpthreads - 1);
//   for(i = 0; i < udpthreads; i++){
//     threadinfo *ti = threadinfo::make(threadinfo::TI_PROCESS, i);
//     ret = pthread_create(&ti->pthread(), 0, udp_threadfunc, ti);
//     always_assert(ret == 0);
//   }

  if (dotest) {
      if (strcmp(dotest, "palm") == 0) {
        runtest("palma", 1);
        runtest("palmb", tcpthreads);
      } else
        runtest(dotest, tcpthreads);
      tree->stats(stderr);
      if (doprint)
          tree->print(stdout);
      exit(0);
  }

  std::vector<char*> controller_argv{argv[0], const_cast<char*>("--")};
  controller_argv.insert(controller_argv.end(), argv + argc - remain, argv + argc);
  controller_argv.push_back(nullptr);
  // Runtime threads, as well as workers, must inherit the blocked signals.
  sigset_t blocked;
  sigemptyset(&blocked);
  sigaddset(&blocked, SIGINT);
  sigaddset(&blocked, SIGALRM);
  always_assert(pthread_sigmask(SIG_BLOCK, &blocked, &controller_signal_mask) == 0);
  ret = mux_controller_run(remain + 2, controller_argv.data(), run_server);
  always_assert(pthread_sigmask(SIG_SETMASK, &controller_signal_mask, NULL) == 0);
  if (ret < 0) {
      fprintf(stderr, "mux_controller_run: %s (%d)\n", strerror(-ret), -ret);
      return EXIT_FAILURE;
  }
  return ret;
}

static int run_server(int, char **)
{
  const unsigned capabilities = mux_worker_capabilities();
  int ret;
  std::vector<mux_worker_config> configs(tcpthreads);
  owner_accepted = new owner_count[tcpthreads];
  printf("%d tcp threads (port %d)\n", tcpthreads, port);
  // Publish only after every threadinfo and configuration has been constructed.
  for (int i = 0; i < tcpthreads; ++i) {
      threadinfo* ti = threadinfo::make(threadinfo::TI_PROCESS, i);
      configs[i] = {static_cast<unsigned>(i),
                    pinthreads && (capabilities & MUX_WORKER_THREAD_AFFINITY) ? cores[i] : -1,
                    1024, ti};
  }
  mux_worker_group* workers = nullptr;
  ret = mux_workers_start(&workers, tcpthreads, configs.data(), tcp_threadfunc);
  always_assert(pthread_sigmask(SIG_SETMASK, &controller_signal_mask, NULL) == 0);
  if (ret) {
      fprintf(stderr, "mux_workers_start: %s (%d)\n", strerror(-ret), -ret);
      workers_stopping.store(true, std::memory_order_release);
      go_quit = 1;
      for (const auto& config : configs)
          static_cast<threadinfo*>(config.arg)->stop();
      if (workers)
          mux_workers_join(workers);
      return EXIT_FAILURE;
  }
  if (owner_stats_start()) {
      workers_stopping.store(true, std::memory_order_release);
      go_quit = 1;
      for (const auto& config : configs)
          static_cast<threadinfo*>(config.arg)->stop();
      mux_workers_join(workers);
      return EXIT_FAILURE;
  }

  evalsync_ready();
  evalsync_measure_start();

  // Keep group join on its native controller (required by batch executors).
  canceling(workers);
  return RECORD_FINISH(owner_stats_finish()) ? EXIT_FAILURE : 0;
}

static int owner_stats_write()
{
    std::string temporary = std::string(owner_stats.path) + ".XXXXXX";
    int fd = mkstemp(&temporary[0]);
    FILE* f = fd < 0 ? NULL : fdopen(fd, "w");
    bool failed = false;
    if (!f) {
        failed = true;
        if (fd >= 0) {
            close(fd);
            unlink(temporary.c_str());
        }
    } else {
        fchmod(fd, 0644);
        fputs("{\"owners\": [", f);
        for (int i = 0; i < tcpthreads; ++i)
            fprintf(f, "%s{\"accepted\": %" PRIu64 "}", i ? ", " : "",
                    owner_accepted[i].accepted.load(std::memory_order_relaxed));
        fputs("]}\n", f);
        failed = ferror(f);
        if (fclose(f))
            failed = true;
        if (failed || rename(temporary.c_str(), owner_stats.path)) {
            failed = true;
            unlink(temporary.c_str());
        }
    }
    if (failed && !owner_stats.warned) {
        owner_stats.warned = true;
        fprintf(stderr, "mtd owners: cannot write %s: %s\n", owner_stats.path, strerror(errno));
    }
    return failed ? -1 : 0;
}

static void* owner_stats_main(void*)
{
    pthread_mutex_lock(&owner_stats.mutex);
    while (!owner_stats.stop) {
        pthread_mutex_unlock(&owner_stats.mutex);
        owner_stats_write();
        struct timespec until;
        clock_gettime(CLOCK_REALTIME, &until);
        until.tv_nsec += OWNER_STATS_PERIOD_MS * 1000000L;
        until.tv_sec += until.tv_nsec / 1000000000L;
        until.tv_nsec %= 1000000000L;
        pthread_mutex_lock(&owner_stats.mutex);
        while (!owner_stats.stop && pthread_cond_timedwait(&owner_stats.cond, &owner_stats.mutex, &until) == 0)
            /* spurious wakeup */;
    }
    pthread_mutex_unlock(&owner_stats.mutex);
    return NULL;
}

// Starts the writer, if MASSTREE_MUX_STATS names a file, with every signal
// blocked: SIGINT stays with the controller.
static int owner_stats_start()
{
    const char* path = getenv("MASSTREE_MUX_STATS");
    if (!path || !*path)
        return 0;
    owner_stats.path = path;
    sigset_t all, previous;
    sigfillset(&all);
    pthread_sigmask(SIG_BLOCK, &all, &previous);
    int ret = pthread_create(&owner_stats.thread, NULL, owner_stats_main, NULL);
    pthread_sigmask(SIG_SETMASK, &previous, NULL);
    if (ret) {
        fprintf(stderr, "mtd owners: cannot start the statistics thread: %s\n", strerror(ret));
        return -1;
    }
    owner_stats.running = true;
    return 0;
}

// After the workers joined: stops the writer and writes the final counts.
static int owner_stats_finish()
{
    if (!owner_stats.running)
        return 0;
    pthread_mutex_lock(&owner_stats.mutex);
    owner_stats.stop = true;
    pthread_cond_signal(&owner_stats.cond);
    pthread_mutex_unlock(&owner_stats.mutex);
    pthread_join(owner_stats.thread, NULL);
    owner_stats.running = false;
    return owner_stats_write();
}

void
catchint(int)
{
    int saved_errno = errno;
    char cmd = 0;

    // Does not matter if the write fails (when the pipe is full)
    int r = write(quit_pipe[1], &cmd, sizeof(cmd));
    (void)r;
    errno = saved_errno;
}

inline const char *threadtype(int type) {
  switch (type) {
    case threadinfo::TI_MAIN:
      return "main";
    case threadinfo::TI_PROCESS:
      return "process";
    case threadinfo::TI_LOG:
      return "log";
    case threadinfo::TI_CHECKPOINT:
      return "checkpoint";
    default:
      always_assert(0 && "Unknown threadtype");
      break;
  };
}

void *
canceling(void *arg)
{
    char cmd;
    int r;
    do {
        r = read(quit_pipe[0], &cmd, sizeof(cmd));
    } while (r < 0 && errno == EINTR);
    always_assert(r == sizeof(cmd) && cmd == 0);
    go_quit = 1;
    workers_stopping.store(true, std::memory_order_release);
    evalsync_measure_end();
    evalsync_stop();
    // Cancel wake up checkpointing threads
    pthread_mutex_lock(&checkpoint_mu);
    pthread_cond_signal(&checkpoint_cond);
    pthread_mutex_unlock(&checkpoint_mu);

    fprintf(stderr, "\n");
    // cancel outstanding threads. Checkpointing threads will exit safely
    // when the checkpointing thread 0 sees go_quit, and don't need cancel
    for (threadinfo *ti = threadinfo::allthreads; ti; ti = ti->next())
        if (ti->purpose() != threadinfo::TI_MAIN
            && ti->purpose() != threadinfo::TI_CHECKPOINT) {
            // int r = pthread_cancel(ti->pthread());
            ti->stop();
            // always_assert(r == 0);
        }

    r = mux_workers_join(static_cast<mux_worker_group*>(arg));
    always_assert(r == 0);
    // TCP workers belong to the worker group, not to the native pthread list.
    for (threadinfo *ti = threadinfo::allthreads; ti; ti = ti->next())
        if (ti->purpose() != threadinfo::TI_MAIN
            && ti->purpose() != threadinfo::TI_PROCESS) {
            fprintf(stderr, "joining thread %s:%d\n",
                    threadtype(ti->purpose()), ti->index());
            fflush(stdout);
            int r = pthread_join(ti->pthread(), 0);
            always_assert(r == 0);
        }
    tree->stats(stderr);
    return NULL;
}

void
epochinc(int)
{
    globalepoch += 2;
    active_epoch = threadinfo::min_active_epoch();
}

// Return 1 if success, -1 if I/O error or protocol unmatch
int handshake(Json& request, threadinfo& ti) {
    always_assert(request.is_a() && request.size() >= 2
                  && request[1].is_i() && request[1].as_i() == Cmd_Handshake
                  && (request.size() == 2 || request[2].is_o()));
    if (request.size() >= 2
        && request[2]["maxkeylen"].is_i()
        && request[2]["maxkeylen"].as_i() > MASSTREE_MAXKEYLEN) {
        request[2] = false;
        request[3] = "bad maxkeylen";
        request.resize(4);
    } else {
        request[2] = true;
        request[3] = ti.index();
        request[4] = row_type::name();
        request.resize(5);
    }
    request[1] = Cmd_Handshake + 1;
    return request[2].as_b() ? 1 : -1;
}

// execute command, return result.
int onego(query<row_type>& q, Json& request, Str request_str, threadinfo& ti) {
    // Protect lock owners and waiters on preemptible execution backends.
    mux_worker_guard transaction;
    int command = request[1].as_i();
    if (command == Cmd_Checkpoint) {
        if (!(mux_worker_capabilities() & MUX_WORKER_BLOCKING_CALLS)) {
            request[1] = -1; // Existing unsupported-command protocol response.
            request.resize(2);
            return 1; // Handled rejection: let the reactor flush the response.
        }
        // force checkpoint
        pthread_mutex_lock(&checkpoint_mu);
        pthread_cond_broadcast(&checkpoint_cond);
        pthread_mutex_unlock(&checkpoint_mu);
        request.resize(2);
    } else if (command == Cmd_Get) {
        q.run_get(tree->table(), request, ti);
    } else if (command == Cmd_Put && request.size() > 3
               && (request.size() % 2) == 1) { // insert or update
        Str key(request[2].as_s());
        const Json* req = request.array_data() + 3;
        const Json* end_req = request.end_array_data();
        request[2] = q.run_put(tree->table(), request[2].as_s(),
                               req, end_req, ti);
        if (ti.logger() && request_str) {
            // use the client's parsed version of the request
            msgpack::parser mp(request_str.data());
            mp.skip_array_size().skip_primitives(3);
            ti.logger()->record(logcmd_put, q.query_times(), key, Str(mp.position(), request_str.end()));
        } else if (ti.logger())
            ti.logger()->record(logcmd_put, q.query_times(), key, req, end_req);
        request.resize(3);
    } else if (command == Cmd_Replace) { // insert or update
        Str key(request[2].as_s()), value(request[3].as_s());
        request[2] = q.run_replace(tree->table(), key, value, ti);
        if (ti.logger()) // NB may block
            ti.logger()->record(logcmd_replace, q.query_times(), key, value);
        request.resize(3);
    } else if (command == Cmd_Remove) { // remove
        Str key(request[2].as_s());
        bool removed = q.run_remove(tree->table(), key, ti);
        if (removed && ti.logger()) // NB may block
            ti.logger()->record(logcmd_remove, q.query_times(), key, Str());
        request[2] = removed;
        request.resize(3);
    } else if (command == Cmd_Scan) {
        q.run_scan(tree->table(), request, ti);
    } else {
        request[1] = -1;
        request.resize(2);
        return -1;
    }
    request[1] = command + 1;
    return 1;
}

#if HAVE_SYS_EPOLL_H
struct tcpfds {
    int epollfd;
    int listenerfd;
#ifndef SOCKET_MUX_USE_COMPLETION
    std::map<int, conn*> connections;
#endif
    ~tcpfds() {
#ifndef SOCKET_MUX_USE_COMPLETION
        // Destructors close TCP connections, which can park: no preempt guard.
        for (auto& entry : connections) delete entry.second;
#endif
        if (mux_close(listenerfd) || mux_close(epollfd)) {
            network_error("close TCP event loop");
            _Exit(EXIT_FAILURE);
        }
    }

    tcpfds(int first_fd) : listenerfd(first_fd) {
        epollfd = mux_epoll_create(1024);
        if (epollfd < 0) {
            network_error("epoll_create");
            exit(EXIT_FAILURE);
        }
        EPOLL_EVENT_TYPE ev;
        ev.events = EPOLLIN;
        ev.data.ptr = (void *) 1;
        int r = mux_epoll_ctl(epollfd, EPOLL_CTL_ADD, first_fd, &ev);
        always_assert(r == 0);
    }

    enum { max_events = 100 };
    typedef EPOLL_EVENT_TYPE eventset[max_events];
    int wait(eventset &es, int timeout) {
        return mux_epoll_wait(epollfd, es, max_events, timeout);
    }

    conn *event_conn(eventset &es, int i, readylist &ready) {
        struct conn* conn;
        conn = (struct conn *)es[i].data.ptr;

        if (conn == (struct conn*)1) return conn;
        if ((es[i].events & EPOLLERR) == EPOLLERR) {
            if (mux_socket_process_error(conn->fd)) {
                // printf("got EPOLLERR, remove connection %d\n", conn->fd);
                this->remove(conn->fd);
#ifndef SOCKET_MUX_USE_COMPLETION
                ready.remove(conn);
#line 1370
#endif
                delete conn;
            }
            return NULL;
        }
        return conn;
    }

    void add(int fd, conn *c) {
#ifndef SOCKET_MUX_USE_COMPLETION
        connections.emplace(fd, c);
#endif
        EPOLL_EVENT_TYPE ev;
        ev.events = EPOLLIN;
        ev.data.ptr = c;
        int r = mux_epoll_ctl(epollfd, EPOLL_CTL_ADD, fd, &ev);
        always_assert(r == 0);
    }

    void remove(int fd) {
#ifndef SOCKET_MUX_USE_COMPLETION
        connections.erase(fd);
#endif
        int r = mux_epoll_ctl(epollfd, EPOLL_CTL_DEL, fd, NULL);
        // always_assert(r == 0);
        if (r != 0) {
            network_error("epoll_ctl DEL");
            _Exit(EXIT_FAILURE);
        }
    }
};
#else
class tcpfds {
    int nfds_;
    fd_set rfds_;
    std::vector<conn *> conns_;

  public:
    tcpfds(int pipefd)
        : nfds_(pipefd + 1) {
        always_assert(pipefd < FD_SETSIZE);
        FD_ZERO(&rfds_);
        FD_SET(pipefd, &rfds_);
        conns_.resize(nfds_, 0);
        conns_[pipefd] = (conn *) 1;
    }

    typedef fd_set eventset;
    int wait(eventset &es) {
        es = rfds_;
        int r = select(nfds_, &es, 0, 0, 0);
        return r > 0 ? nfds_ : r;
    }

    conn *event_conn(eventset &es, int i) const {
        return FD_ISSET(i, &es) ? conns_[i] : 0;
    }

    void add(int fd, conn *c) {
        always_assert(fd < FD_SETSIZE);
        FD_SET(fd, &rfds_);
        if (fd >= nfds_) {
            nfds_ = fd + 1;
            conns_.resize(nfds_, 0);
        }
        conns_[fd] = c;
    }

    void remove(int fd) {
        always_assert(fd < FD_SETSIZE);
        FD_CLR(fd, &rfds_);
        if (fd == nfds_ - 1) {
            while (nfds_ > 0 && !FD_ISSET(nfds_ - 1, &rfds_))
                --nfds_;
        }
    }
};
#endif

void prepare_thread(threadinfo *ti) {
    if (pinthreads && !mux_worker_active()) {
        int ret = mux_worker_set_affinity(cores[ti->index()]);
        if (ret) {
            mux_worker_guard guard;
            fprintf(stderr, "mux_worker_set_affinity: %s (%d)\n", strerror(-ret), -ret);
            exit(EXIT_FAILURE);
        }
    }
    if (logging)
        ti->set_logger(&logs->log(ti->index() % nlogger));
}

#if defined(SOCKET_MUX_USE_COMPLETION)
static void handle_completions(struct mux_cqe* cqes, int completed, std::deque<conn*>& ready) {
    for (int i = 0; i < completed; i++) {
        int* opc = (int*)cqes[i].user_data;

        if (*opc == MUX_OP_SEND) {
            struct kvout *out = owner_of<struct kvout, int>(opc, &kvout::opc);
            out->state = FLOW_URING_STATE::FLOW_URING_STATE_NONE;
            // The buffer this send read, if the output outgrew it meanwhile (kvout::grow).
            free(out->retired);
            out->retired = NULL;
            if (cqes[i].res >= 0) {
                out->sent += cqes[i].res;
                if (out->sent == (int)out->n)
                    out->sent = out->n = 0;
                // printf("[tid %d] [fd %d] send done: %d, offset: %d, n: %d\n", gettid(), out->fd, cqes[i].res, out->sent, out->n);
            } else {
                printf("[fd %d] send error %d\n", out->fd, cqes[i].res);
                // The connection failed: its receive ends it, without this output.
                out->sent = out->n = 0;
            }
            // The rest of a short send, and what flushes appended meanwhile.
            if (out->n != 0)
                kvflush(out);
        } else if (*opc == MUX_OP_RECV) {
            struct conn *conn = owner_of<struct conn, int>(opc, &conn::opc);
            // printf("[fd %d] recv %d\n", conn->fd, cqes[i].res);
            conn->handle_recv(&cqes[i]);
            // Bytes to parse, or the end of the stream for try_receive to report.
            if (!conn->closing)
                ready.push_back(conn);
        }
    }
}
#else
#line 1460
#endif

void tcp_threadfunc(mux_worker* worker, void* x) {
    threadinfo* ti = reinterpret_cast<threadinfo*>(x);
    int enable = 1;
    int err;
    struct sockaddr_in new_addr;
    struct sockaddr_in listen_addr;
    socklen_t addr_len;
    uint64_t start, end;
    uint64_t transactions = 0, response = 0;
    struct linger linger_opt = {0, 0};

    prepare_thread(ti);

#ifdef STACKBENCH_ETHDEV_RECORD
    if (sb_record_start()) {
        fprintf(stderr, "failed to start ethdev recording\n");
        _Exit(EXIT_FAILURE);
    }
#endif
#if defined(SOCKET_MUX_USE_COMPLETION)
#line 1598
#else
#line 1474
#endif
    int listen_fd = mux_socket(AF_INET, SOCK_STREAM, 0);
    if (listen_fd < 0) { network_error("socket"); exit(EXIT_FAILURE); }
    listen_addr.sin_family = AF_INET;
    listen_addr.sin_addr.s_addr = INADDR_ANY;
    listen_addr.sin_port = htons(port);

    char buffer[128];
    utils_datetime(buffer, sizeof(buffer));
    fprintf(stderr, "[%s] listen to %d \n", buffer, port);

    int flags = mux_fcntl(listen_fd, F_GETFL, 0);
    if (flags < 0) { network_error("fcntl"); exit(EXIT_FAILURE); }
    if ((err = mux_fcntl(listen_fd, F_SETFL, flags | O_NONBLOCK))) {
        network_error("fcntl");
        exit(EXIT_FAILURE);
    }

    mux_setsockopt(listen_fd, SOL_SOCKET, SO_REUSEADDR, &enable, sizeof(enable));
    mux_setsockopt(listen_fd, SOL_SOCKET, SO_REUSEPORT, &enable, sizeof(enable));

    if ((err = mux_bind(listen_fd, (struct sockaddr *) &listen_addr, sizeof(listen_addr)))) {
        network_error("bind");
        exit(EXIT_FAILURE);
    }

    if ((err = mux_listen(listen_fd, 4096))) {
        network_error("listen");
        exit(EXIT_FAILURE);
    }

    if (mux_listen_postprocess(listen_fd)) { network_error("listen postprocess"); _Exit(EXIT_FAILURE); }

    mux_setsockopt(listen_fd, IPPROTO_TCP, TCP_NODELAY, &enable, sizeof(enable));

    tcpfds sloop(listen_fd);
    int listen_error = mux_worker_listen_epoll(worker, listen_fd, sloop.epollfd);
    if (listen_error) {
        mux_worker_guard guard;
        fprintf(stderr, "mux_worker_listen_epoll: %s (%d)\n", strerror(-listen_error), -listen_error);
        _Exit(EXIT_FAILURE);
    }
    mux_worker_ready(worker);
    tcpfds::eventset events;
    readylist ready;
    query<row_type> q;

#if defined(SOCKET_MUX_USE_COMPLETION)
    struct mux_ring *ring = mux_ring_create(RING_SIZE, MUX_RING_SINGLE_THREAD | MUX_RING_LOW_LATENCY);
    struct mux_cqe *cqes = (struct mux_cqe *) calloc(RING_SIZE, sizeof(struct mux_cqe));

    if (!ring || !cqes) {
        mux_worker_guard guard;
        fprintf(stderr, "mux_ring_create failed\n");
        _Exit(EXIT_FAILURE);
    }
    int register_error = mux_ring_register_files(ring, FIXED_FILES);
    if (register_error) {
        mux_worker_guard guard;
        fprintf(stderr, "mux_ring_register_files: %s (%d)\n", strerror(-register_error), -register_error);
        _Exit(EXIT_FAILURE);
    }
    // Fixed-file slots: never used past num_files, and the closed connections' ones.
    int num_files = 0;
    std::vector<int> free_files;
    std::vector<conn*> closing;
#else
#line 1529
#endif

    while (ti->is_running()) {

#if defined(SOCKET_MUX_USE_COMPLETION)
        int nev = sloop.wait(events, 1);
#else
#ifdef STACKBENCH_ETHDEV_RECORD
        sb_record_wait_begin();
#endif
#line 1536
        RECORD_WINDOW(sloop.connections, transactions); int nev = sloop.wait(events, ready.empty() ? 1 : 0);
#ifdef STACKBENCH_ETHDEV_RECORD
        sb_record_wait_end(nev > 0 || !ready.empty());
#endif
#endif
#if defined(SOCKET_MUX_USE_COMPLETION)
#line 1675
#else
#line 1533
#endif
        if (nev < 0) {
            if (mux_errno() == EINTR) continue; // Recheck the worker stop flag.
            network_error("epoll_wait");
            exit(EXIT_FAILURE);
        }

#if defined (TRACEPOINT_ENABLED)
        if (lttng_ust_tracepoint_enabled(masstree, epoll_wait) && (nev != 0)) {
            lttng_ust_do_tracepoint(masstree, epoll_wait, ti->index(), nev);
        }
#endif

        for (int i = 0; i < nev; i++)
            if (conn *c = sloop.event_conn(events, i, ready)) {
                if (c == (conn *) 1) {
                    ready.push_back(c);
                } else {
#if defined(SOCKET_MUX_USE_COMPLETION)
                    c->issue_recv();
#else
                    c->event = true;
                    ready.push_back(c);
#endif
                }
            }

#if defined(SOCKET_MUX_USE_COMPLETION)
        int submitted = mux_ring_submit(ring);
        int completed = mux_ring_poll(ring, cqes, RING_SIZE);

#if defined (TRACEPOINT_ENABLED)
        if (lttng_ust_tracepoint_enabled(masstree, io_uring) && (submitted != 0 || completed != 0)) {
            lttng_ust_do_tracepoint(masstree, io_uring, ti->index(), submitted, completed);
        }
#endif

        // if (submitted != 0 || completed != 0)
        //     printf("submitted: %d, completed: %d\n", submitted, completed);
        handle_completions(cqes, completed, ready);
        mux_ring_cq_advance(ring, completed);
#else
#line 1603
#endif

#if defined(SOCKET_MUX_USE_COMPLETION)
        while (!ready.empty() && ti->is_running()) {
#else
        // Upstream empties the list before it asks for events again. Under a backlog that is tens of
        // milliseconds without a call of the network stack, and some stacks receive only inside one: ask
        // after one turn of each connection that is ready now.
        for (size_t turns = ready.size(); turns != 0 && ti->is_running(); --turns) {
#line 1605
#endif
            conn* c = ready.front();
            ready.pop_front();

            if (c == (conn *) 1) {
                // new connections
                addr_len = sizeof(new_addr);
                int new_fd = mux_accept(listen_fd, (struct sockaddr*) &new_addr, &addr_len);

                if (new_fd == -1) {
                    const int error = mux_errno();
                    if (error == EAGAIN || error == EWOULDBLOCK
                        || error == EINTR || error == ECONNABORTED) {
                        continue;
                    } else {
                        network_error("accept");
                        exit(-1);
                    }
                }
                std::atomic<uint64_t>& accepted = owner_accepted[ti->index()].accepted;
                accepted.store(accepted.load(std::memory_order_relaxed) + 1, std::memory_order_relaxed);

                mux_setsockopt(new_fd, IPPROTO_TCP, TCP_NODELAY, &enable, sizeof(enable));
                mux_setsockopt(new_fd, SOL_SOCKET, SO_LINGER, (void *)&linger_opt, sizeof(linger));

                int flags = mux_fcntl(new_fd, F_GETFL, 0);
                if (flags == -1) {
                    network_error("fcntl");
                    exit(EXIT_FAILURE);
                }
                if (mux_fcntl(new_fd, F_SETFL, flags | O_NONBLOCK)) {
                    network_error("fcntl");
                    exit(EXIT_FAILURE);
                }

#if defined(SOCKET_MUX_USE_COMPLETION)
                int slot;
                if (!free_files.empty()) {
                    slot = free_files.back();
                    free_files.pop_back();
                } else if (num_files < FIXED_FILES) {
                    slot = num_files++;
                } else {
                    mux_worker_guard guard;
                    fprintf(stderr, "fd %d: all %d fixed-file slots hold open connections\n", new_fd, FIXED_FILES);
                    _Exit(EXIT_FAILURE);
                }
                int ret = mux_ring_update_file(ring, slot, new_fd);
                if (ret != 0) {
                    mux_worker_guard guard;
                    fprintf(stderr, "mux_ring_update_file(%d, fd %d): %s (%d)\n", slot, new_fd, strerror(-ret), -ret);
                    _Exit(EXIT_FAILURE);
                }

                struct conn *c = new conn(new_fd, ring, slot);
#else
#line 1649
                struct conn *c = new conn(new_fd); RECORD_OPENED(c);
#endif
                sloop.add(c->fd, c);
            } else if (c) {
                // Should not block as suggested by epoll
                uint64_t xposition = c->xposition(); RECORD_TURN(c);
                int received = c->try_receive();
                if (received == 0) { RECORD_NOTHING(c, xposition);
                    continue;
                }
                Json& request = c->fetch();

                int ret;
                if (unlikely(!request)) { RECORD_NOTHING(c, xposition);
                    if (received > 0)
                        network_error("request receive");
                    goto closed;
                }

#if defined(SOCKET_MUX_USE_COMPLETION)
#line 1806
#else
#line 1670
#endif
                if (!c->is_handshake_done()) { RECORD_HANDSHAKE(c);
                    if (!request.is_a() || request.size() < 2 || !request[1].is_i() || request[1].as_i() != Cmd_Handshake) {
                        fprintf(stderr, "failed handshake\n");
                        goto closed;
                    }
                    int ret = handshake(request, *ti);
                    msgpack::unparse(*c->kvout, request); RECORD_REPLY(c)
#if defined(SOCKET_MUX_USE_COMPLETION)
#line 1816
#else
#line 1680
#endif
                    kvflush(c->kvout);
                    if (ret < 0) {
                        goto closed;
                    }
                    c->set_handshake_done();
                    // Requests that came with the handshake: no event tells of them again.
                    if (c->check(0)) {
                        ready.push_back(c);
                    }
                    continue;
                }

                RECORD_REQUEST(c); ti->rcu_start();

#if defined (TRACEPOINT_ENABLED)
                start = __rdtsc();
#endif
                ret = onego(q, request, c->recent_string(xposition), *ti);
                transactions++;
#if defined (TRACEPOINT_ENABLED)
                end = __rdtsc();
                if (lttng_ust_tracepoint_enabled(masstree, operation)) {
                    lttng_ust_do_tracepoint(masstree, operation, ti->index(), end - start);
                }
#endif
                {
                    // Deferred layer-removal callbacks also acquire tree locks.
                    mux_worker_guard gc;
                    ti->rcu_stop();
                }

                msgpack::unparse(*c->kvout, request); RECORD_REPLY(c)
                request.clear();
#if defined(SOCKET_MUX_USE_COMPLETION)
#line 1852
#else
#line 1716
#endif
                if (likely(ret >= 0)) {
#if defined(SOCKET_MUX_USE_COMPLETION)
                    // A flush only submits: answers that follow a send in flight already leave together.
                    kvflush(c->kvout);
                    if (c->check(0)) {
                        ready.push_back(c);
                    }
#else
                    // As upstream: the answers to requests read together leave together. No kept answer waits
                    // for the client: try_receive flushes before it receives.
                    if (c->check(0)) {
                        ready.push_back(c);
                    } else if (kvflush(c->kvout) < 0) {
                        network_error("socket write");
                        goto closed;
                    } else if (c->event) {
                        // More came while it waited: receive it, a stack need not tell twice.
                        ready.push_back(c);
                    }
#endif
                    response++;
                    continue;
                }
                // char buffer[128];
                // utils_datetime(buffer, sizeof(buffer));
                // printf("[%s] request handling error: (%d, %s), remove connection\n", buffer, errno, strerror(errno));
            closed:

                sloop.remove(c->fd);
#if defined(SOCKET_MUX_USE_COMPLETION)
                c->begin_close();
                closing.push_back(c);
#else
                // As upstream: what was answered before the end still leaves.
                kvflush(c->kvout);
#line 1733
                delete c;
#line 1733
#endif
            }
        }

#if defined(SOCKET_MUX_USE_COMPLETION)
        submitted = mux_ring_submit(ring);
        completed = mux_ring_poll(ring, cqes, RING_SIZE);
        // if (submitted != 0 || completed != 0)
        //     printf("submitted: %d, completed: %d\n", submitted, completed);
#if defined (TRACEPOINT_ENABLED)
        if (lttng_ust_tracepoint_enabled(masstree, io_uring) && (submitted != 0 || completed != 0)) {
            lttng_ust_do_tracepoint(masstree, io_uring, ti->index(), submitted, completed);
        }
#endif
        handle_completions(cqes, completed, ready);
        mux_ring_cq_advance(ring, completed);

        // Closed connections without operations in flight give their fixed-file slots back.
        for (size_t i = 0; i < closing.size();) {
            conn* c = closing[i];
            if (!c->idle()) {
                ++i;
                continue;
            }
            int ret = mux_ring_update_file(ring, c->ring_offset, -1);
            if (ret != 0) {
                mux_worker_guard guard;
                fprintf(stderr, "mux_ring_update_file(%d, -1): %s (%d)\n", c->ring_offset, strerror(-ret), -ret);
                _Exit(EXIT_FAILURE);
            }
            free_files.push_back(c->ring_offset);
            delete c;
            closing[i] = closing.back();
            closing.pop_back();
        }
#else
#line 1779
#endif
    }

#if !defined(SOCKET_MUX_USE_COMPLETION)
    // The stop can come between a connection's requests: what is answered already still leaves.
    for (conn* c : ready)
        if (c && c != (conn *) 1)
            kvflush(c->kvout);
#line 1781
#endif
    mux_worker_guard guard;
    printf("handle %ld transactions, send %ld response during lifetime\n", transactions, response);
    fflush(stdout);
}

// serve a client udp socket, in a dedicated thread
void* udp_threadfunc(void* x) {
  threadinfo* ti = reinterpret_cast<threadinfo*>(x);
  ti->pthread() = pthread_self();
  prepare_thread(ti);

  struct sockaddr_in sin;
  bzero(&sin, sizeof(sin));
  sin.sin_family = AF_INET;
  sin.sin_port = htons(port + ti->index());

  int s = socket(AF_INET, SOCK_DGRAM, 0);
  always_assert(s >= 0);
  int ret = bind(s, (struct sockaddr *) &sin, sizeof(sin));
  always_assert(ret == 0 && "bind failed");
  int sobuflen = 512*1024;
  setsockopt(s, SOL_SOCKET, SO_RCVBUF, &sobuflen, sizeof(sobuflen));

  String buf = String::make_uninitialized(4096);
  struct kvout *kvout = new_bufkvout();
  msgpack::streaming_parser parser;
  StringAccum sa;

  query<row_type> q;
  while(1){
    struct sockaddr_in sin;
    socklen_t sinlen = sizeof(sin);
    ssize_t cc = recvfrom(s, const_cast<char*>(buf.data()), buf.length(),
                          0, (struct sockaddr *) &sin, &sinlen);
    if(cc < 0){
      perror("udpgo read");
      exit(EXIT_FAILURE);
    }
    kvout_reset(kvout);

    parser.reset();
    unsigned consumed = parser.consume(buf.data(), buf.length(), buf);

    // Fail if we received a partial request
    if (parser.success() && parser.result().is_a()) {
        ti->rcu_start();
        if (onego(q, parser.result(), Str(buf.data(), consumed), *ti) >= 0) {
            sa.clear();
            msgpack::unparser<StringAccum> cu(sa);
            cu << parser.result();
            cc = sendto(s, sa.data(), sa.length(), 0,
                        (struct sockaddr*) &sin, sinlen);
            always_assert(cc == (ssize_t) sa.length());
        }
        ti->rcu_stop();
    } else
      printf("onego failed\n");
  }
  return 0;
}

static String log_filename(const char* logdir, int logindex) {
    struct stat sb;
    int r = stat(logdir, &sb);
    if (r < 0 && errno == ENOENT) {
        r = mkdir(logdir, 0777);
        if (r < 0) {
            fprintf(stderr, "%s: %s\n", logdir, strerror(errno));
            always_assert(0);
        }
    }

    StringAccum sa;
    sa.snprintf(strlen(logdir) + 24, "%s/kvd-log-%d", logdir, logindex);
    return sa.take_string();
}

void log_init() {
  int ret, i;

  logs = logset::make(nlogger);
  for (i = 0; i < nlogger; i++)
      logs->log(i).initialize(log_filename(logdirs[i % logdirs.size()], i));

  cks = (ckstate *)malloc(sizeof(ckstate) * nckthreads);
  for (i = 0; i < nckthreads; i++) {
    threadinfo *ti = threadinfo::make(threadinfo::TI_CHECKPOINT, i);
    cks[i].state = CKState_Uninit;
    cks[i].ti = ti;
    ret = pthread_create(&ti->pthread(), 0, conc_checkpointer, ti);
    always_assert(ret == 0);
  }
}

// read a checkpoint, insert key/value pairs into tree.
// must be followed by a read of the log!
// since checkpoint is not consistent
// with any one point in time.
// returns the timestamp of the first log record that needs
// to come from the log.
kvepoch_t read_checkpoint(threadinfo *ti, const char *path) {
    double t0 = now();

    int fd = open(path, 0);
    if(fd < 0){
        printf("no %s\n", path);
        return 0;
    }
    struct stat sb;
    int ret = fstat(fd, &sb);
    always_assert(ret == 0);
    char *p = (char *) mmap(0, sb.st_size, PROT_READ, MAP_FILE|MAP_PRIVATE, fd, 0);
    always_assert(p != MAP_FAILED);
    close(fd);

    msgpack::parser par(String::make_stable(p, sb.st_size));
    Json j;
    par >> j;
    std::cerr << j << "\n";
    always_assert(j["generation"].is_i() && j["size"].is_i());
    uint64_t gen = j["generation"].as_i();
    uint64_t n = j["size"].as_i();
    printf("reading checkpoint with %" PRIu64 " nodes\n", n);

    // read data
    for (uint64_t i = 0; i != n; ++i)
        ckstate::insert(tree->table(), par, *ti);

    munmap(p, sb.st_size);
    double t1 = now();
    printf("%.1f MB, %.2f sec, %.1f MB/sec\n",
           sb.st_size / 1000000.0,
           t1 - t0,
           (sb.st_size / 1000000.0) / (t1 - t0));
    return gen;
}

void
waituntilphase(int phase)
{
  always_assert(pthread_mutex_lock(&rec_mu) == 0);
  while (rec_state != phase)
    always_assert(pthread_cond_wait(&rec_cond, &rec_mu) == 0);
  always_assert(pthread_mutex_unlock(&rec_mu) == 0);
}

void
inactive(void)
{
  always_assert(pthread_mutex_lock(&rec_mu) == 0);
  rec_nactive --;
  always_assert(pthread_cond_broadcast(&rec_cond) == 0);
  always_assert(pthread_mutex_unlock(&rec_mu) == 0);
}

void recovercheckpoint(threadinfo *ti) {
    waituntilphase(REC_CKP);
    char path[256];
    sprintf(path, "%s/kvd-ckp-%" PRId64 "-%d",
            ckpdirs[ti->index() % ckpdirs.size()],
            ckp_gen.value(), ti->index());
    kvepoch_t gen = read_checkpoint(ti, path);
    always_assert(ckp_gen == gen);
    inactive();
}

void
recphase(int nactive, int state)
{
  rec_nactive = nactive;
  rec_state = state;
  always_assert(pthread_cond_broadcast(&rec_cond) == 0);
  while (rec_nactive)
    always_assert(pthread_cond_wait(&rec_cond, &rec_mu) == 0);
}

// read the checkpoint file.
// read each log file.
// insert will ignore attempts to update with timestamps
// less than what was in the entry from the checkpoint file.
// so we don't have to do an explicit merge by time of the log files.
void
recover(threadinfo *)
{
  recovering = true;
  // XXX: discard temporary checkpoint and ckp-gen files generated before crash

  // get the generation of the checkpoint from ckp-gen, if any
  char path[256];
  sprintf(path, "%s/kvd-ckp-gen", ckpdirs[0]);
  ckp_gen = 0;
  rec_ckp_min_epoch = rec_ckp_max_epoch = 0;
  int fd = open(path, O_RDONLY);
  if (fd >= 0) {
      Json ckpj = Json::parse(read_file_contents(fd));
      close(fd);
      if (ckpj && ckpj["kvdb_checkpoint"] && ckpj["generation"].is_number()) {
          ckp_gen = ckpj["generation"].to_u64();
          rec_ckp_min_epoch = ckpj["min_epoch"].to_u64();
          rec_ckp_max_epoch = ckpj["max_epoch"].to_u64();
          printf("recover from checkpoint %" PRIu64 " [%" PRIu64 ", %" PRIu64 "]\n", ckp_gen.value(), rec_ckp_min_epoch.value(), rec_ckp_max_epoch.value());
      }
  } else {
    printf("no %s\n", path);
  }
  always_assert(pthread_mutex_lock(&rec_mu) == 0);

  // recover from checkpoint, and set timestamp of the checkpoint
  recphase(nckthreads, REC_CKP);

  // find minimum maximum timestamp of entries in each log
  rec_log_infos = new logreplay::info_type[nlogger];
  recphase(nlogger, REC_LOG_TS);

  // replay log entries, remove inconsistent entries, and append
  // an empty log entry with minimum timestamp

  // calculate log range

  // Maximum epoch seen in the union of the logs and the checkpoint. (We
  // don't commit a checkpoint until all logs are flushed past the
  // checkpoint's max_epoch.)
  kvepoch_t max_epoch = rec_ckp_max_epoch;
  if (max_epoch)
      max_epoch = max_epoch.next_nonzero();
  for (logreplay::info_type *it = rec_log_infos;
       it != rec_log_infos + nlogger; ++it)
      if (it->last_epoch
          && (!max_epoch || max_epoch < it->last_epoch))
          max_epoch = it->last_epoch;

  // Maximum first_epoch seen in the logs. Full log information is not
  // available for epochs before max_first_epoch.
  kvepoch_t max_first_epoch = 0;
  for (logreplay::info_type *it = rec_log_infos;
       it != rec_log_infos + nlogger; ++it)
      if (it->first_epoch
          && (!max_first_epoch || max_first_epoch < it->first_epoch))
          max_first_epoch = it->first_epoch;

  // Maximum epoch of all logged wake commands.
  kvepoch_t max_wake_epoch = 0;
  for (logreplay::info_type *it = rec_log_infos;
       it != rec_log_infos + nlogger; ++it)
      if (it->wake_epoch
          && (!max_wake_epoch || max_wake_epoch < it->wake_epoch))
          max_wake_epoch = it->wake_epoch;

  // Minimum last_epoch seen in QUIESCENT logs.
  kvepoch_t min_quiescent_last_epoch = 0;
  for (logreplay::info_type *it = rec_log_infos;
       it != rec_log_infos + nlogger; ++it)
      if (it->quiescent
          && (!min_quiescent_last_epoch || min_quiescent_last_epoch > it->last_epoch))
          min_quiescent_last_epoch = it->last_epoch;

  // If max_wake_epoch && min_quiescent_last_epoch <= max_wake_epoch, then a
  // wake command was missed by at least one quiescent log. We can't replay
  // anything at or beyond the minimum missed wake epoch. So record, for
  // each log, the minimum wake command that at least one quiescent thread
  // missed.
  if (max_wake_epoch && min_quiescent_last_epoch <= max_wake_epoch)
      rec_replay_min_quiescent_last_epoch = min_quiescent_last_epoch;
  else
      rec_replay_min_quiescent_last_epoch = 0;
  recphase(nlogger, REC_LOG_ANALYZE_WAKE);

  // Calculate upper bound of epochs to replay.
  // This is the minimum of min_post_quiescent_wake_epoch (if any) and the
  // last_epoch of all non-quiescent logs.
  rec_replay_max_epoch = max_epoch;
  for (logreplay::info_type *it = rec_log_infos;
       it != rec_log_infos + nlogger; ++it) {
      if (!it->quiescent
          && it->last_epoch
          && it->last_epoch < rec_replay_max_epoch)
          rec_replay_max_epoch = it->last_epoch;
      if (it->min_post_quiescent_wake_epoch
          && it->min_post_quiescent_wake_epoch < rec_replay_max_epoch)
          rec_replay_max_epoch = it->min_post_quiescent_wake_epoch;
  }

  // Calculate lower bound of epochs to replay.
  rec_replay_min_epoch = rec_ckp_min_epoch;
  // XXX what about max_first_epoch?

  // Checks.
  if (rec_ckp_min_epoch) {
      always_assert(rec_ckp_min_epoch > max_first_epoch);
      always_assert(rec_ckp_min_epoch < rec_replay_max_epoch);
      always_assert(rec_ckp_max_epoch < rec_replay_max_epoch);
      fprintf(stderr, "replay [%" PRIu64 ",%" PRIu64 ") from [%" PRIu64 ",%" PRIu64 ") into ckp [%" PRIu64 ",%" PRIu64 "]\n",
              rec_replay_min_epoch.value(), rec_replay_max_epoch.value(),
              max_first_epoch.value(), max_epoch.value(),
              rec_ckp_min_epoch.value(), rec_ckp_max_epoch.value());
  }

  // Actually replay.
  delete[] rec_log_infos;
  rec_log_infos = 0;
  recphase(nlogger, REC_LOG_REPLAY);

  // done recovering
  recphase(0, REC_DONE);
#if !NDEBUG
  // check that all delta markers have been recycled (leaving only remove
  // markers and real values)
  uint64_t deltas_created = 0, deltas_removed = 0;
  for (threadinfo *ti = threadinfo::allthreads; ti; ti = ti->next()) {
      deltas_created += ti->counter(tc_replay_create_delta);
      deltas_removed += ti->counter(tc_replay_remove_delta);
  }
  if (deltas_created)
      fprintf(stderr, "deltas created: %" PRIu64 ", removed: %" PRIu64 "\n", deltas_created, deltas_removed);
  always_assert(deltas_created == deltas_removed);
#endif

  global_log_epoch = rec_replay_max_epoch.next_nonzero();

  always_assert(pthread_mutex_unlock(&rec_mu) == 0);
  recovering = false;
  if (recovery_only)
      exit(0);
}

void
writecheckpoint(const char *path, ckstate *c, double t0)
{
  double t1 = now();
  printf("memory phase: %" PRIu64 " nodes, %.2f sec\n", c->count, t1 - t0);

  int fd = creat(path, 0666);
  always_assert(fd >= 0);

  // checkpoint file format, all msgpack:
  //   {"generation": generation, "size": size, ...}
  //   then `size` triples of key (string), timestmap (int), value (whatever)
  Json j = Json().set("generation", ckp_gen.value())
      .set("size", c->count)
      .set("firstkey", c->startkey);
  StringAccum sa;
  msgpack::unparse(sa, j);
  checked_write(fd, sa.data(), sa.length());
  checked_write(fd, c->vals->buf, c->vals->n);

  int ret = fsync(fd);
  always_assert(ret == 0);
  ret = close(fd);
  always_assert(ret == 0);

  double t2 = now();
  c->bytes = c->vals->n;
  printf("file phase (%s): %" PRIu64 " bytes, %.2f sec, %.1f MB/sec\n",
         path,
         c->bytes,
         t2 - t1,
         (c->bytes / 1000000.0) / (t2 - t1));
}

void
conc_filecheckpoint(threadinfo *ti)
{
    ckstate *c = &cks[ti->index()];
    c->vals = new_bufkvout();
    double t0 = now();
    tree->table().scan(c->startkey, true, *c, *ti);
    char path[256];
    sprintf(path, "%s/kvd-ckp-%" PRId64 "-%d",
            ckpdirs[ti->index() % ckpdirs.size()],
            ckp_gen.value(), ti->index());
    writecheckpoint(path, c, t0);
    c->count = 0;
    free(c->vals);
}

static Json
prepare_checkpoint(kvepoch_t min_epoch, int nckthreads, const Str *pv)
{
    Json j;
    j.set("kvdb_checkpoint", true)
        .set("min_epoch", min_epoch.value())
        .set("max_epoch", global_log_epoch.value())
        .set("generation", ckp_gen.value())
        .set("nckthreads", nckthreads);

    Json pvj;
    for (int i = 1; i < nckthreads; ++i)
        pvj.push_back(Json::make_string(pv[i].s, pv[i].len));
    j.set("pivots", pvj);

    return j;
}

static void
commit_checkpoint(Json ckpj)
{
    // atomically commit a set of checkpoint files by incrementing
    // the checkpoint generation on disk
    char path[256];
    sprintf(path, "%s/kvd-ckp-gen", ckpdirs[0]);
    int r = atomic_write_file_contents(path, ckpj.unparse());
    always_assert(r == 0);
    fprintf(stderr, "kvd-ckp-%" PRIu64 " [%s,%s]: committed\n",
            ckp_gen.value(), ckpj["min_epoch"].to_s().c_str(),
            ckpj["max_epoch"].to_s().c_str());

    // delete old checkpoint files
    for (int i = 0; i < nckthreads; i++) {
        char path[256];
        sprintf(path, "%s/kvd-ckp-%" PRId64 "-%d",
                ckpdirs[i % ckpdirs.size()],
                ckp_gen.value() - 1, i);
        unlink(path);
    }
}

static kvepoch_t
max_flushed_epoch()
{
    kvepoch_t mfe = 0, ge = global_log_epoch;
    for (int i = 0; i < nlogger; ++i) {
        loginfo& log = logs->log(i);
        kvepoch_t fe = log.quiescent() ? ge : log.flushed_epoch();
        if (!mfe || fe < mfe)
            mfe = fe;
    }
    return mfe;
}

// concurrent periodic checkpoint
void* conc_checkpointer(void* x) {
  threadinfo* ti = reinterpret_cast<threadinfo*>(x);
  ti->pthread() = pthread_self();
  recovercheckpoint(ti);
  ckstate *c = &cks[ti->index()];
  c->count = 0;
  pthread_cond_init(&c->state_cond, NULL);
  c->state = CKState_Ready;
  while (recovering)
    sleep(1);
  if (checkpoint_interval <= 0)
      return 0;
  if (ti->index() == 0) {
    for (int i = 1; i < nckthreads; i++)
      while (cks[i].state != CKState_Ready)
        ;
    Str *pv = new Str[nckthreads + 1];
    Json uncommitted_ckp;

    while (1) {
      struct timespec ts;
      set_timespec(ts, now() + (uncommitted_ckp ? 0.25 : checkpoint_interval));

      pthread_mutex_lock(&checkpoint_mu);
      if (!go_quit)
        pthread_cond_timedwait(&checkpoint_cond, &checkpoint_mu, &ts);
      if (go_quit) {
          for (int i = 0; i < nckthreads; i++) {
              cks[i].state = CKState_Quit;
              pthread_cond_signal(&cks[i].state_cond);
          }
          pthread_mutex_unlock(&checkpoint_mu);
          break;
      }
      pthread_mutex_unlock(&checkpoint_mu);

      if (uncommitted_ckp) {
          kvepoch_t mfe = max_flushed_epoch();
          if (!mfe || mfe > uncommitted_ckp["max_epoch"].to_u64()) {
              commit_checkpoint(uncommitted_ckp);
              uncommitted_ckp = Json();
          }
          continue;
      }

      double t0 = now();
      ti->rcu_start();
      for (int i = 0; i < nckthreads + 1; i++)
        pv[i].assign(NULL, 0);
      tree->findpivots(pv, nckthreads + 1);
      ti->rcu_stop();

      kvepoch_t min_epoch = global_log_epoch;
      pthread_mutex_lock(&checkpoint_mu);
      ckp_gen = ckp_gen.next_nonzero();
      for (int i = 0; i < nckthreads; i++) {
          cks[i].startkey = pv[i];
          cks[i].endkey = (i == nckthreads - 1 ? Str() : pv[i + 1]);
          cks[i].state = CKState_Go;
          pthread_cond_signal(&cks[i].state_cond);
      }
      pthread_mutex_unlock(&checkpoint_mu);

      ti->rcu_start();
      conc_filecheckpoint(ti);
      ti->rcu_stop();

      cks[0].state = CKState_Ready;
      uint64_t bytes = cks[0].bytes;
      pthread_mutex_lock(&checkpoint_mu);
      for (int i = 1; i < nckthreads; i++) {
        while (cks[i].state != CKState_Ready)
          pthread_cond_wait(&cks[i].state_cond, &checkpoint_mu);
        bytes += cks[i].bytes;
      }
      pthread_mutex_unlock(&checkpoint_mu);

      uncommitted_ckp = prepare_checkpoint(min_epoch, nckthreads, pv);

      for (int i = 0; i < nckthreads + 1; i++)
        if (pv[i].s)
          free((void *)pv[i].s);
      double t = now() - t0;
      fprintf(stderr, "kvd-ckp-%" PRIu64 " [%s,%s]: prepared (%.2f sec, %" PRIu64 " MB, %" PRIu64 " MB/sec)\n",
              ckp_gen.value(), uncommitted_ckp["min_epoch"].to_s().c_str(),
              uncommitted_ckp["max_epoch"].to_s().c_str(),
              t, bytes / (1 << 20), (uint64_t)(bytes / t) >> 20);
    }
  } else {
    while(1) {
      pthread_mutex_lock(&checkpoint_mu);
      while (c->state != CKState_Go && c->state != CKState_Quit)
        pthread_cond_wait(&c->state_cond, &checkpoint_mu);
      if (c->state == CKState_Quit) {
        pthread_mutex_unlock(&checkpoint_mu);
        break;
      }
      pthread_mutex_unlock(&checkpoint_mu);

      ti->rcu_start();
      conc_filecheckpoint(ti);
      ti->rcu_stop();

      pthread_mutex_lock(&checkpoint_mu);
      c->state = CKState_Ready;
      pthread_cond_signal(&c->state_cond);
      pthread_mutex_unlock(&checkpoint_mu);
    }
  }
  return 0;
}
