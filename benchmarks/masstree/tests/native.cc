/* Real mtd main, worker reactors, queries, adapter and native scheduler.
 * Most workers use real waits; worker 0 also exercises synthetic reactor I/O. Evalsync/device/IOKernel boundaries are
 * mocked. No real network packets here. */
#include "query_masstree.hh"
#include "kvthread.hh"
#include "kvproto.hh"
#include "msgpack.hh"
#include "caladan_support.hh"
#include <socket_mux.h>
#include <atomic>
#include <errno.h>
#include <deque>
#include <signal.h>
#include <unistd.h>

using lcdf::Json;
using lcdf::String;
#define CHECK(c) do { if (!(c)) { fprintf(stderr, "native Masstree check: %s\n", #c); abort(); } } while (0)
static constexpr unsigned count = 64;
static threadinfo* workers[count];
static std::atomic<unsigned> spawned{0}, tested{0}, finished{0};
static std::atomic<bool> seen[count];
// Task-owned fixture state, not pthread TLS (workers can migrate).
static bool interrupted[count];
static bool stop_interrupted;
static std::atomic<bool> reactor_done{false}, interrupted_stop_done{false};
static unsigned reactor_step, replies_seen;
static int synthetic_fd = -1;
static void* connection_data;
static String request_bytes, response_bytes;
static size_t request_offset;
extern int handshake(Json&, threadinfo&);
extern int onego(query<row_type>&, Json&, Str, threadinfo&);
extern "C" void masstree_test_cede();
extern "C" int masstree_test_preempt_enabled();
extern "C" int __real_masstree_spawn(void (*fn)(void*), void* arg);
extern "C" int __real_mux_epoll_wait(int, struct epoll_event*, int, int);
extern "C" int __real_mux_caladan_worker_fini();
extern "C" int __real_mux_errno();
extern "C" int __real_mux_accept(int, struct sockaddr*, socklen_t*);
extern "C" int __real_mux_epoll_ctl(int, int, int, struct epoll_event*);
extern "C" ssize_t __real_mux_recv(int, void*, size_t, int);
extern "C" ssize_t __real_mux_send(int, const void*, size_t, int);
extern "C" void __real_exit(int) __attribute__((noreturn));

// Override only deliberately injected wait errors. Real mux errors still use
// the adapter's task-local channel; libc errno cannot model a green-task error.
extern "C" int __wrap_mux_errno() {
    if (mux_caladan_in_runtime()) {
        int id = mux_getcpu_index();
        if (id >= 0 && unsigned(id) < count && interrupted[id]) {
            interrupted[id] = false;
            return EINTR;
        }
    }
    return __real_mux_errno();
}
extern "C" int __wrap_mux_accept(int fd, struct sockaddr* addr, socklen_t* len) {
    if (mux_getcpu_index() != 0) return __real_mux_accept(fd, addr, len);
    CHECK(reactor_step == 2 && synthetic_fd == -1);
    // A real owned handle makes normal registration/close/fini valid. Only its
    // accept/receive/send boundaries are synthetic, not the application reactor.
    synthetic_fd = mux_socket(AF_INET, SOCK_STREAM, 0);
    CHECK(synthetic_fd >= 0);
    return synthetic_fd;
}
extern "C" int __wrap_mux_epoll_ctl(int ep, int op, int fd, struct epoll_event* ev) {
    if (mux_getcpu_index() == 0 && fd == synthetic_fd && op == EPOLL_CTL_ADD) {
        CHECK(ev && ev->data.ptr);
        connection_data = ev->data.ptr;
    }
    return __real_mux_epoll_ctl(ep, op, fd, ev);
}
extern "C" ssize_t __wrap_mux_recv(int fd, void* buf, size_t len, int flags) {
    if (mux_getcpu_index() != 0 || fd != synthetic_fd)
        return __real_mux_recv(fd, buf, len, flags);
    CHECK(request_offset < size_t(request_bytes.length()));
    size_t n = std::min(len, size_t(request_bytes.length()) - request_offset);
    memcpy(buf, request_bytes.data() + request_offset, n);
    request_offset += n;
    return n;
}
extern "C" ssize_t __wrap_mux_send(int fd, const void* buf, size_t len, int flags) {
    if (mux_getcpu_index() != 0 || fd != synthetic_fd)
        return __real_mux_send(fd, buf, len, flags);
    CHECK(replies_seen < 3 && len > 0);
    size_t n = std::min(len, size_t(2)); // Exercise kvflush's partial-send loop.
    response_bytes += String(static_cast<const char*>(buf), n);
    Json expected = replies_seen == 0
        ? Json::array(10, Cmd_Handshake + 1, true, 0, row_type::name())
        : Json::array(10 + replies_seen, -1);
    String wire = msgpack::unparse(expected);
    CHECK(response_bytes.length() <= wire.length());
    CHECK(!memcmp(response_bytes.data(), wire.data(), response_bytes.length()));
    if (response_bytes.length() == wire.length()) {
        ++replies_seen;
        response_bytes = String();
    }
    return n;
}

extern "C" int __wrap_masstree_spawn(void (*fn)(void*), void* arg) {
    auto* ti = static_cast<threadinfo*>(arg);
    unsigned id = ti->index();
    CHECK(id < count && workers[id] == nullptr);
    workers[id] = ti;
    ti->pthread() = 0; // Sentinel: application green workers must not write it.
    spawned.fetch_add(1);
    return __real_masstree_spawn(fn, arg);
}
extern "C" int __wrap_mux_epoll_wait(int fd, struct epoll_event* ev, int n, int timeout) {
    CHECK(mux_caladan_in_runtime() && masstree_test_preempt_enabled());
    unsigned id = mux_getcpu_index();
    CHECK(id < count && workers[id]->index() == int(id));
    CHECK(workers[id]->pthread() == 0);
    if (!seen[id].exchange(true)) {
        threadinfo& ti = *workers[id];
        Json hello = Json::array(0, Cmd_Handshake);
        CHECK(handshake(hello, ti) == 1 && hello[3].as_i() == int(id));
        if (id == 0) masstree_test_cede();
        CHECK(mux_getcpu_index() == int(id));
        // Independent green error state survives another worker and migration.
        int expected_error = (id & 1) ? EAFNOSUPPORT : EPROTOTYPE;
        CHECK(mux_socket((id & 1) ? AF_INET6 : AF_INET, SOCK_DGRAM, 0) == -1);
        masstree_yield();
        CHECK(mux_errno() == expected_error);
        query<row_type> q;
        for (unsigned i = 0; i < 100; ++i) {
            // Contend on the same tree key; allocate/parser/container work is
            // outside the transaction guard, just as in the actual reactor.
            Json request = Json::array(0, Cmd_Replace, "shared-prefix/key-a", "value");
            String wire = msgpack::unparse(request);
            msgpack::streaming_parser parser;
            parser.consume(wire.data(), wire.length(), wire);
            CHECK(parser.success());
            request = parser.result();
            std::deque<Json> pending;
            pending.push_back(request);
            masstree_yield();
            ti.rcu_start();
            CHECK(onego(q, pending.front(), Str(), ti) == 1);
            Json other = Json::array(0, Cmd_Replace, "shared-prefix/key-b", "value");
            CHECK(onego(q, other, Str(), ti) == 1);
            if (i % 4 == 0) {
                Json a = Json::array(0, Cmd_Remove, "shared-prefix/key-a");
                Json b = Json::array(0, Cmd_Remove, "shared-prefix/key-b");
                CHECK(onego(q, a, Str(), ti) == 1);
                CHECK(onego(q, b, Str(), ti) == 1);
            }
            {
                caladan_guard gc;
                ti.rcu_stop();
            }
        }
        Json checkpoint = Json::array(0, Cmd_Checkpoint);
        CHECK(onego(q, checkpoint, Str(), ti) == 1);
        CHECK(checkpoint.size() == 2 && checkpoint[1].as_i() == -1);
        tested.fetch_add(1, std::memory_order_release);
    }
    if (id == 0) {
        unsigned step = reactor_step++;
        if (step == 0) {
            interrupted[id] = true;
            return -1; // Must continue the outer reactor loop, not exit.
        }
        if (step == 1) {
            ev[0] = {};
            ev[0].events = EPOLLIN;
            ev[0].data.ptr = reinterpret_cast<void*>(1); // Existing listener tag.
            return 1;
        }
        if (step >= 2 && step <= 4) {
            CHECK(connection_data && replies_seen == step - 2);
            request_bytes = msgpack::unparse(Json::array(8 + step,
                step == 2 ? Cmd_Handshake : Cmd_Checkpoint));
            request_offset = 0;
            ev[0] = {};
            ev[0].events = EPOLLIN;
            ev[0].data.ptr = connection_data;
            return 1;
        }
        CHECK(replies_seen == 3 && !interrupted[id]);
        reactor_done.store(true, std::memory_order_release);
    } else if (id == 1) {
        CHECK(!stop_interrupted); // EINTR must not retry inside the wait itself.
        stop_interrupted = true;
        workers[id]->stop();
        interrupted[id] = true;
        return -1; // The outer loop must observe stop and finish this worker.
    }
    return __real_mux_epoll_wait(fd, ev, n, timeout);
}
extern "C" int __wrap_mux_caladan_worker_fini() {
    CHECK(mux_caladan_in_runtime() && masstree_test_preempt_enabled());
    unsigned id = mux_getcpu_index();
    int ret = __real_mux_caladan_worker_fini();
    CHECK(ret == 0);
    if (id == 1) {
        CHECK(stop_interrupted && !interrupted[id]);
        interrupted_stop_done.store(true, std::memory_order_release);
    }
    finished.fetch_add(1);
    return ret;
}
static void* stop_when_tested(void*) {
    CHECK(!mux_caladan_in_runtime());
    while (tested.load(std::memory_order_acquire) != count
           || !reactor_done.load(std::memory_order_acquire)
           || !interrupted_stop_done.load(std::memory_order_acquire)) usleep(1000);
    CHECK(kill(getpid(), SIGINT) == 0);
    return nullptr;
}
extern "C" int __wrap_evalsync_init_env() { CHECK(!mux_caladan_in_runtime()); return 0; }
extern "C" int __wrap_evalsync_ready() {
    CHECK(!mux_caladan_in_runtime() && spawned == count);
    pthread_t control;
    CHECK(pthread_create(&control, nullptr, stop_when_tested, nullptr) == 0);
    CHECK(pthread_detach(control) == 0);
    return 0;
}
extern "C" int __wrap_evalsync_measure_start() { CHECK(!mux_caladan_in_runtime()); return 0; }
extern "C" int __wrap_evalsync_measure_end() { CHECK(!mux_caladan_in_runtime()); return 0; }
extern "C" int __wrap_evalsync_stop() { CHECK(!mux_caladan_in_runtime()); return 0; }
extern "C" void __wrap_exit(int status) {
    if (status == 0) {
        CHECK(!mux_caladan_in_runtime());
        CHECK(spawned == count && tested == count && finished == count);
        CHECK(reactor_done && interrupted_stop_done);
        puts("Masstree reactor EINTR continuation/stop + handshake/checkpoint wire responses: PASS (synthetic I/O)");
        puts("Masstree native lifecycle/identity/queries/shutdown: PASS (64 workers, 2 kthreads)");
    }
    __real_exit(status);
}
