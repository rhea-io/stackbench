// Appended to the actual adapter translation unit by seastar-correctness.py.
#include <cstdio>
#include <cstdlib>
static void start_worker() {
    seastar_thread_initializer init{0};
    assert(mux_thread_init(&init) == 0);
}
static int new_socket() { return mux_socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK, IPPROTO_TCP); }
static sockaddr_in endpoint(uint16_t port, unsigned ip = INADDR_ANY) {
    sockaddr_in a{}; a.sin_family = AF_INET; a.sin_port = htons(port); a.sin_addr.s_addr = htonl(ip); return a;
}
static int bind_port(int fd, uint16_t port) {
    auto a = endpoint(port); return mux_bind(fd, reinterpret_cast<sockaddr*>(&a), sizeof(a));
}
static int connect_to(int fd) {
    auto a = endpoint(1234, 1); return mux_connect(fd, reinterpret_cast<sockaddr*>(&a), sizeof(a));
}
static void attach_connection(int fd, std::shared_ptr<ss::connection_control> c) {
    connected(lookup(fd), ss::make_connection(std::move(c)));
}
static void assert_bad(int fd) {
    assert(mux_fcntl(fd, F_GETFL) == -1 && mux_errno() == EBADF);
    assert(mux_close(fd) == -1 && mux_errno() == EBADF);
}
static void idle() {
    deferred::all(); ss::last_dial.reset();
    assert(!worker_storage && !deferred::live_owners);
    assert(!ss::live_sources && !ss::live_sinks && !ss::live_dials && !native_connect::tcb::live);
    assert(deferred::live_states == 0);
    assert(ss::listener_state::ports.empty() && !ss::dial_shutdowns);
}
static void churn() {
    start_worker();
    int ep1 = mux_epoll_create1(0), ep2 = mux_epoll_create1(0);
    for (int i = 0; i != 70000; ++i) {
        int fd = new_socket(); assert(fd == 2);
        auto c = std::make_shared<ss::connection_control>(); attach_connection(fd, c);
        epoll_event event{}; event.events = EPOLLIN | EPOLLOUT; event.data.u64 = 0xfeed;
        assert(!mux_epoll_ctl(ep1, EPOLL_CTL_ADD, fd, &event));
        assert(!mux_epoll_ctl(ep2, EPOLL_CTL_ADD, fd, &event));
        assert(mux_send(fd, "x", 1, 0) == 1);
        assert(!mux_close(fd)); assert_bad(fd);
        assert(!current().slots[fd]);
        assert(lookup(ep1).registrations.empty() && lookup(ep2).registrations.empty());
        int reused = new_socket(); assert(reused == fd);
        // Canceled read completion belongs to the retired handle. Even with its
        // callback finished, the sink and connection still await put completion.
        deferred::all(); assert(!c->destroyed && ss::live_sources == 1 && ss::live_sinks == 1);
        assert(!lookup(reused).connection && !lookup(reused).error && !lookup(reused).received.size());
        if (i & 1) c->write.fail(EPIPE); else c->write.succeed();
        // Native put bookkeeping, adapter callback and retirement are distinct.
        if (!deferred::inline_ready) {
            deferred::one(); assert(!c->destroyed && !c->write_borrowed);
            deferred::one(); assert(!c->destroyed); // writing=false is insufficient.
        }
        deferred::all(); assert(c->destroyed && c->ack_waiters == 1);
        assert(!ss::live_sources && !ss::live_sinks);
        assert(!mux_close(reused));
        assert(current().slots.size() == 3 && current().free_slots.size() == 1);
        assert(deferred::live_states == 2); // Only fixture read/write promises remain.
    }
    assert(!mux_close(ep1) && !mux_close(ep2)); assert_bad(ep1); assert_bad(ep2);
    int fd = new_socket(); assert(fd == ep2); assert(!lookup(fd).epoll); assert(!mux_close(fd));
    assert(!mux_seastar_worker_fini());
}
static void completed_io(bool exceptional) {
    start_worker(); int fd = new_socket();
    auto c = std::make_shared<ss::connection_control>();
    c->read.succeed(); // EOF and put are ready before the adapter starts them.
    if (exceptional) c->write.fail(EPIPE); else c->write.succeed();
    attach_connection(fd, c);
    auto n = mux_send(fd, "x", 1, 0);
    if (exceptional && deferred::inline_ready) assert(n == -1 && mux_errno() == EPIPE);
    else assert(n == 1);
    deferred::all(); assert(!lookup(fd).reading && !lookup(fd).writing);
    assert(lookup(fd).eof && lookup(fd).error == (exceptional ? EPIPE : 0));
    assert(!mux_shutdown(fd, SHUT_WR));
    assert(c->output_closes == 1 && c->ack_waiters == 1);
    assert(!mux_close(fd));
    // A fully completed handle is destroyed immediately, without another API
    // call, scheduler turn, worker teardown or sweep over other closed sockets.
    assert(c->destroyed && c->output_closes == 2 && c->ack_waiters == 1);
    assert(deferred::tasks.empty()); assert(!mux_seastar_worker_fini());
}
// mtd's kvflush: on EAGAIN only retry, with nothing else running the reactor.
// Every retry that cannot make progress is the livelock.
static void flush(int fd, const char* data) {
    constexpr int retries = 100000;
    for (int n = 0, left = int(std::strlen(data)); left; ) {
        auto rc = mux_send(fd, data, left, MSG_NOSIGNAL);
        if (rc < 0) {
            assert(mux_errno() == EAGAIN);
            if (++n == retries) {
                std::fprintf(stderr, "livelock: mux_send still EAGAIN after %d retries\n", retries);
                std::abort();
            }
            continue;
        }
        data += rc; left -= int(rc);
    }
}
// Two responses back to back on one connection, as for two pipelined
// requests in one recv: the second put waits for the first, which completes
// only when the reactor runs.
static void pipelined_send() {
    start_worker(); int fd = new_socket();
    auto c = std::make_shared<ss::connection_control>(); c->native_puts = true;
    attach_connection(fd, c);
    int before = deferred::yields;
    flush(fd, "resp-one");
    assert(lookup(fd).writing && deferred::yields == before); // no yield while idle
    flush(fd, "resp-two");
    assert(deferred::yields == before + 1); // one reactor turn, one retry
    deferred::all(); assert(!lookup(fd).writing && c->wire == "resp-oneresp-two");
    // A reactor turn that does not complete the put still ends with EAGAIN.
    c->native_puts = false; c->write = ss::promise<>();
    assert(mux_send(fd, "x", 1, 0) == 1);
    before = deferred::yields;
    assert(mux_send(fd, "y", 1, 0) == -1 && mux_errno() == EAGAIN);
    assert(deferred::yields == before + 1 && lookup(fd).writing);
    // A put the turn fails is the connection's error.
    c->write.fail(EPIPE);
    assert(mux_send(fd, "y", 1, 0) == -1 && mux_errno() == EPIPE);
    assert(!lookup(fd).writing && lookup(fd).error == EPIPE);
    assert(!mux_close(fd)); deferred::all(); assert(c->destroyed);
    assert(!mux_seastar_worker_fini());
}
static ss::temporary_buffer<char> chars(const char* s) {
    ss::temporary_buffer<char> b; b.bytes = s; return b;
}
// SPDK's NVMe/TCP target reads a socket's payload once per poll and takes a
// short read as in progress, so one readv must take every received fragment.
static void drain_fragments() {
    start_worker(); int fd = new_socket();
    auto c = std::make_shared<ss::connection_control>();
    c->fragments = {"0123", "45678", "9ab"};
    attach_connection(fd, c); deferred::all();
    int yields = deferred::yields;
    char a[5], b[3], d[10], big[64];
    iovec v[] = {{a, sizeof(a)}, {nullptr, 0}, {b, sizeof(b)}, {d, sizeof(d)}};
    if (!deferred::inline_ready) {
        // Each refill is a scheduled continuation: one fragment per call.
        assert(mux_read(fd, big, 64) == 4 && !std::memcmp(big, "0123", 4));
        assert(mux_read(fd, big, 64) == -1 && mux_errno() == EAGAIN);
        deferred::all(); assert(mux_read(fd, big, 64) == 5 && !std::memcmp(big, "45678", 5));
        deferred::all(); assert(mux_read(fd, big, 64) == 3 && !std::memcmp(big, "9ab", 3));
        assert(deferred::yields == yields);
        assert(!mux_close(fd)); assert(!mux_seastar_worker_fini());
        return;
    }
    // Several fragments across a multi-entry iov, in one call.
    assert(mux_readv(fd, v, 4) == 12);
    assert(!std::memcmp(a, "01234", 5) && !std::memcmp(b, "567", 3) && !std::memcmp(d, "89ab", 4));
    assert(lookup(fd).reading && c->read_borrowed);
    assert(mux_readv(fd, v, 4) == -1 && mux_errno() == EAGAIN);
    // A packet's first fragment completes the wait; the rest are ready.
    c->read.succeed(chars("cdef")); deferred::all(); c->read = {};
    c->fragments = {"ghij", "kl"};
    assert(mux_recv(fd, big, 64, MSG_PEEK) == 4 && !std::memcmp(big, "cdef", 4));
    assert(mux_read(fd, big, 64) == 10 && !std::memcmp(big, "cdefghijkl", 10));
    assert(mux_read(fd, big, 64) == -1 && mux_errno() == EAGAIN);
    // A buffer smaller than the ready bytes keeps the remainder for the next call.
    c->read.succeed(chars("mnopqr")); deferred::all(); c->read = {};
    c->fragments = {"stuvw"};
    assert(mux_read(fd, big, 8) == 8 && !std::memcmp(big, "mnopqrst", 8));
    assert(lookup(fd).received.size() == 3 && c->fragments.empty());
    assert(mux_read(fd, big, 64) == 3 && !std::memcmp(big, "uvw", 3));
    assert(mux_read(fd, big, 64) == -1 && mux_errno() == EAGAIN);
    // EOF behind data: the data now, end of stream on the next call.
    c->read.succeed(chars("xy")); deferred::all(); c->read = {};
    c->fragments = {"z", ""};
    assert(mux_read(fd, big, 64) == 3 && !std::memcmp(big, "xyz", 3));
    assert(lookup(fd).eof && mux_read(fd, big, 64) == 0);
    assert(deferred::yields == yields);
    assert(!mux_close(fd) && c->destroyed);
    assert(!mux_seastar_worker_fini());
}
static void pending_io(bool exceptional) {
    start_worker(); int ep = mux_epoll_create1(0), fd = new_socket();
    auto old = std::make_shared<ss::connection_control>(); old->cancel_read = false;
    attach_connection(fd, old); assert(mux_send(fd, "data", 4, 0) == 4);
    assert(!mux_shutdown(fd, SHUT_WR)); assert(!mux_shutdown(fd, SHUT_WR));
    assert(old->output_closes == 1 && old->ack_waiters == 1);
    epoll_event event{}; event.events = EPOLLIN | EPOLLOUT; event.data.u64 = 111;
    assert(!mux_epoll_ctl(ep, EPOLL_CTL_ADD, fd, &event));
    assert(!mux_close(fd)); assert_bad(fd);
    int reused = new_socket(); assert(reused == fd);
    auto fresh = std::make_shared<ss::connection_control>(); attach_connection(reused, fresh);
    // The old registration must not silently bind to the fresh connected socket.
    epoll_event got{}; assert(mux_epoll_wait(ep, &got, 1, 0) == 0);
    assert(mux_epoll_ctl(ep, EPOLL_CTL_MOD, reused, &event) == -1 && mux_errno() == ENOENT);
    event.data.u64 = 222; assert(!mux_epoll_ctl(ep, EPOLL_CTL_ADD, reused, &event));
    if (exceptional) old->write.fail(EIO); else old->write.succeed();
    deferred::all(); assert(!old->destroyed); // Read still borrows source this.
    if (exceptional) old->read.fail(ECONNRESET); else old->read.succeed(ss::temporary_buffer<char>(8));
    deferred::all(); assert(old->destroyed && old->ack_waiters == 1 && old->output_closes == 2);
    assert(!lookup(reused).error && !lookup(reused).received.size());
    assert(mux_epoll_wait(ep, &got, 1, 0) == 1 && got.data.u64 == 222 && got.events == EPOLLOUT);
    assert(!mux_close(reused)); deferred::all(); assert(fresh->destroyed);
    // An exceptional adapter completion also must be consumed, even without a
    // native result callback to swallow it first.
    int broken = new_socket(); ss::promise<> p; lookup(broken).write_done = p.get_future();
    if (exceptional) p.fail(ENOMEM);
    assert(!mux_close(broken));
    if (!exceptional) p.fail(EIO);
    deferred::all();
    assert(!mux_seastar_worker_fini());
}
static void pending_connect(bool exceptional, int completion_stage) {
    start_worker(); int fd = new_socket();
    assert(connect_to(fd) == -1 && mux_errno() == EINPROGRESS);
    auto dial = ss::last_dial;
    auto late = std::make_shared<ss::connection_control>();
    if (completion_stage) {
        if (exceptional) dial->connect.fail(ECONNREFUSED);
        else dial->connect.succeed(ss::make_connection(late));
        deferred::one(); // Native result ready; adapter has not yet observed it.
        if (completion_stage == 2) deferred::all(); // Also close after consuming the result.
    }
    assert(!mux_close(fd)); assert_bad(fd);
    assert(dial->destroyed == (completion_stage == 2 && exceptional));
    int reused = new_socket(); assert(reused == fd);
    if (!completion_stage) {
        if (exceptional) dial->connect.fail(ECONNREFUSED);
        else dial->connect.succeed(ss::make_connection(late));
    }
    deferred::all();
    assert(dial->destroyed && (exceptional || late->destroyed));
    assert(!lookup(reused).connection && !lookup(reused).error);
    assert(!mux_seastar_worker_fini());
}
struct native_dial {
    std::shared_ptr<native_connect::tcp> net = std::make_shared<native_connect::tcp>();
    std::weak_ptr<native_connect::tcb> weak;
    std::shared_ptr<deferred::completion<void>> result;
    std::optional<ss::future<>> observed;
    explicit native_dial(std::shared_ptr<ss::dial_control> dial) {
        // Separate allocation lets ASan detect raw callbacks after final release.
        auto t = std::shared_ptr<native_connect::tcb>(new native_connect::tcb(*net));
        weak = t; result = t->_connect_done.state;
        net->_tcbs.emplace(native_connect::connid{0, 1, 1234, 5678}, t);
        auto c = std::make_shared<native_connect::connection>(t);
        // Native socket_impl owns a connection, and its connect continuation
        // owns another reference until it forwards the native result.
        dial->destroy_native = [net = net, c]() mutable { c.reset(); };
        observed = t->_connect_done.get_future().then_wrapped([dial, c](ss::future<> f) {
            assert(c->_tcb->_state == native_connect::tcb::CLOSED);
            assert(c->_tcb->_tcp._tcbs.empty() && c->_tcb->_packetq.empty());
            try { f.get(); assert(false && "expected failed native connect"); }
            catch (...) { dial->connect.set_exception(std::current_exception()); }
        });
    }
    void refuse() {
        auto t = weak.lock(); assert(t);
        native_connect::tcp_hdr h;
        t->input_handle_syn_sent_state(&h, {}); // Actual native refusal decision.
    }
    void finish_result() {
        deferred::all(); assert(observed->available()); observed->get(); observed.reset();
        assert(result->consumed && result->completions == 1);
    }
};
static void refused_churn() {
    start_worker();
    for (int i = 0; i != 5000; ++i) {
        {
            int fd = new_socket(); assert(fd == 0);
            assert(connect_to(fd) == -1 && mux_errno() == EINPROGRESS);
            auto dial = ss::last_dial;
            native_dial native(dial);
            native.refuse(); native.finish_result();
            assert(mux_socket_process_error(fd) == -1 && mux_errno() == ECONNREFUSED);
            int error = 0; socklen_t size = sizeof(error);
            assert(!mux_getsockopt(fd, SOL_SOCKET, SO_ERROR, &error, &size) && error == ECONNREFUSED);
            assert(!mux_close(fd)); assert_bad(fd);
            // A completed refusal frees immediately, with no sweep or fini.
            assert(dial->destroyed && !ss::live_dials && native.weak.expired());
            assert(!current().slots[fd] && current().slots.size() == 1);
            assert(current().free_slots.size() == 1 && deferred::tasks.empty());
        }
        ss::last_dial.reset();
        assert(!deferred::live_states && !native_connect::tcb::live);
    }
    assert(!mux_seastar_worker_fini());
}
static void failed_native_connect(int kind, int completion_stage, bool finish_worker,
                                  native_connect::resolution late) {
    start_worker(); int fd = new_socket();
    assert(connect_to(fd) == -1 && mux_errno() == EINPROGRESS);
    auto dial = ss::last_dial;
    native_dial native(dial);
    native.weak.lock()->output(); // Native callback owns the TCB across failure.
    auto complete = [&] {
        auto t = native.weak.lock(); assert(t);
        switch (kind) {
        case 0: native.refuse(); break;
        case 1: native.net->_inet.finish(native_connect::resolution::timeout); break;
        case 2: t->retransmit(); break; // Actual exhausted SYN retry budget.
        case 3: t->_conn->shutdown_connect(); break;
        }
    };
    if (completion_stage) {
        complete();
        if (completion_stage == 2) deferred::all();
    }
    assert(!mux_close(fd)); assert_bad(fd);
    if (finish_worker) { assert(!mux_seastar_worker_fini()); start_worker(); }
    int reused = new_socket(); assert(reused == fd);
    int signals = deferred::signals;
    if (!completion_stage) complete();
    native.finish_result();
    assert(dial->destroyed && !ss::live_dials);
    assert(!lookup(reused).connection && !lookup(reused).error);
    assert(signals == deferred::signals);
    if (kind != 1) {
        // The wrapper is already gone. Only the pending native callback holds
        // its context; neither late success nor either failure may restart work.
        {
            auto t = native.weak.lock(); assert(t && !t->_conn);
            assert(t->_state == native_connect::tcb::CLOSED && native.net->_tcbs.empty());
            assert(!t->_retransmit.armed() && !t->persist && !t->delayed);
            assert(t->_packetq.empty() && !t->_snd.closed && !t->_snd.close_requested);
        }
        native.net->_inet.finish(late); deferred::all();
    }
    assert(native.weak.expired() && native.net->_poll_tcbs.empty());
    assert(native.result->completions == 1 && native.net->_inet.calls == 1);
    assert(signals == deferred::signals);
    assert(!mux_close(reused) && !mux_seastar_worker_fini());
}
static void resolved_before_cancel(bool callback_first, native_connect::resolution ready) {
    start_worker(); int fd = new_socket();
    assert(connect_to(fd) == -1 && mux_errno() == EINPROGRESS);
    auto dial = ss::last_dial; native_dial native(dial);
    native.weak.lock()->output();
    native.net->_inet.finish(ready);
    if (callback_first) deferred::all();
    if (!native.result->ready) native.weak.lock()->_conn->shutdown_connect();
    assert(!mux_close(fd)); assert(!mux_seastar_worker_fini());
    native.finish_result();
    assert(dial->destroyed);
    // A resolution already transferred to the native poll queue owns a context
    // until that queue is drained, independently of the released wrapper.
    for (auto& [t, dst] : native.net->_poll_tcbs) {
        assert(t->_state == native_connect::tcb::CLOSED && !t->_conn && t->_packetq.empty());
        assert(!t->_retransmit.armed());
    }
    native.net->_poll_tcbs.clear();
    assert(native.weak.expired() && native.net->_tcbs.empty());
}
static void shutdown_pending_read(bool exceptional) {
    start_worker(); int fd = new_socket();
    auto c = std::make_shared<ss::connection_control>(); c->cancel_read = false;
    attach_connection(fd, c);
    assert(!mux_shutdown(fd, SHUT_RD)); // Must return while source still borrows.
    assert(lookup(fd).reading && c->read_borrowed);
    if (exceptional) c->read.fail(ECONNRESET);
    else c->read.succeed(ss::temporary_buffer<char>(8));
    deferred::all();
    assert(!lookup(fd).reading && !lookup(fd).received.size() && !lookup(fd).error);
    char byte; assert(mux_read(fd, &byte, 1) == 0);
    assert(!mux_close(fd) && c->destroyed);
    assert(!mux_seastar_worker_fini());
}
static void late_accept(bool exceptional) {
    start_worker(); int ep = mux_epoll_create1(0), fd = new_socket();
    assert(!bind_port(fd, 1234) && !mux_listen(fd, 8));
    auto* listener = ss::listener_state::ports.at(1234);
    auto completion = listener->accept; // Retains test promise, not the borrowed listener.
    listener->abort_error = true;
    epoll_event event{}; event.events = EPOLLIN; event.data.u64 = 11;
    assert(!mux_epoll_ctl(ep, EPOLL_CTL_ADD, fd, &event));
    assert(mux_close(fd) == -1 && mux_errno() == ENOMEM); assert_bad(fd);
    assert(lookup(ep).registrations.empty());
    int reused = new_socket(); assert(reused == fd);
    auto late = std::make_shared<ss::connection_control>();
    if (exceptional) completion.fail(ECONNABORTED);
    else completion.succeed(ss::accept_result{ss::make_connection(late), ss::make_ipv4_address(1, 5678)});
    deferred::all(); assert(ss::listener_state::ports.empty());
    assert(exceptional || late->destroyed); assert(!lookup(reused).accepted && !lookup(reused).error);
    assert(!bind_port(reused, 1234) && !mux_listen(reused, 8));
    assert(!mux_close(reused)); // Local cancellation joins safely, releasing port now.
    assert(ss::listener_state::ports.empty());
    int bound = new_socket(); assert(!bind_port(bound, 1234)); assert(!mux_close(bound));
    int rebound = new_socket(); assert(!bind_port(rebound, 1234)); assert(!mux_close(rebound));
    assert(!mux_seastar_worker_fini());
}
static void fini_pending(bool exceptional) {
    start_worker(); int ep = mux_epoll_create1(0), fd = new_socket(), dial_fd = new_socket(), listen_fd = new_socket();
    auto io = std::make_shared<ss::connection_control>(); io->cancel_read = false;
    attach_connection(fd, io); assert(mux_send(fd, "x", 1, 0) == 1);
    assert(connect_to(dial_fd) == -1 && mux_errno() == EINPROGRESS); auto dial = ss::last_dial;
    assert(!bind_port(listen_fd, 1234) && !mux_listen(listen_fd, 8));
    auto* listener = ss::listener_state::ports.at(1234); listener->abort_error = true;
    auto accept = listener->accept;
    assert(mux_seastar_worker_fini() == -1 && mux_errno() == ENOMEM);
    // No peer has progressed. Worker teardown must have returned and destroyed
    // its owner while each pending object remains independently retained.
    assert(!worker_storage && deferred::live_owners == 0 && !io->destroyed && !dial->destroyed);
    assert(mux_seastar_worker_fini() == 0);
    start_worker();
    assert(new_socket() == ep && new_socket() == fd);
    int signals = deferred::signals;
    worker_active = false;
    auto late_connect = std::make_shared<ss::connection_control>();
    auto late_accept = std::make_shared<ss::connection_control>();
    if (exceptional) { dial->connect.fail(ECONNREFUSED); accept.fail(ECONNABORTED); }
    else {
        dial->connect.succeed(ss::make_connection(late_connect));
        accept.succeed(ss::accept_result{ss::make_connection(late_accept), ss::make_ipv4_address(1, 5678)});
    }
    // Resolve writes before reads to check that no completed sink gets destroyed
    // while another borrower is outstanding, including after worker-local death.
    if (exceptional) io->write.fail(EPIPE); else io->write.succeed();
    deferred::all(); assert(!io->destroyed);
    assert(dial->destroyed && (exceptional || (late_accept->destroyed && late_connect->destroyed)));
    // A stalled read retains only its own handle. Completed accepts and all
    // completed connects are reclaimed, including exceptional results.
    io->read.fail(ECONNABORTED); deferred::all();
    assert(io->destroyed && dial->destroyed
        && (exceptional || (late_accept->destroyed && late_connect->destroyed)));
    assert(signals == deferred::signals);
    worker_active = true;
    assert(!lookup(fd).connection && !lookup(fd).error);
    assert(!mux_seastar_worker_fini());
}
static void epoll_ready_list() {
    start_worker();
    int ep1 = mux_epoll_create1(0), ep2 = mux_epoll_create1(0);
    int s[4];
    std::shared_ptr<ss::connection_control> c[4];
    for (int i = 0; i < 4; ++i) {
        s[i] = new_socket();
        c[i] = std::make_shared<ss::connection_control>();
        attach_connection(s[i], c[i]);
    }

    // 1. Multiple epoll fds watching the same socket + no spurious wakeups
    //    from write completion when only EPOLLIN is registered.
    epoll_event ev{};
    ev.events = EPOLLIN; ev.data.u64 = 10;
    assert(!mux_epoll_ctl(ep1, EPOLL_CTL_ADD, s[0], &ev));
    ev.events = EPOLLOUT; ev.data.u64 = 20;
    assert(!mux_epoll_ctl(ep2, EPOLL_CTL_ADD, s[0], &ev));
    ev.events = EPOLLIN; ev.data.u64 = 11;
    assert(!mux_epoll_ctl(ep1, EPOLL_CTL_ADD, s[1], &ev));

    epoll_event got[8]{};
    assert(mux_epoll_wait(ep1, got, 4, 0) == 0);
    assert(mux_epoll_wait(ep2, got, 4, 0) == 1 && got[0].data.u64 == 20 && got[0].events == EPOLLOUT);

    int ep1_sig = lookup(ep1).changed->signals;
    int ep2_sig = lookup(ep2).changed->signals;
    assert(mux_send(s[0], "a", 1, 0) == 1);
    assert(mux_epoll_wait(ep2, got, 4, 0) == 0); // Writing suppresses EPOLLOUT.
    assert(lookup(ep1).changed->signals == ep1_sig);
    c[0]->write.succeed();
    deferred::all();
    assert(lookup(ep1).changed->signals == ep1_sig); // No spurious wakeup on EPOLLIN-only epoll.
    assert(lookup(ep2).changed->signals == ep2_sig + 1); // EPOLLOUT epoll was signaled.
    assert(mux_epoll_wait(ep1, got, 4, 0) == 0);
    assert(mux_epoll_wait(ep2, got, 4, 0) == 1 && got[0].data.u64 == 20 && got[0].events == EPOLLOUT);

    int total_sig = deferred::signals;
    assert(mux_send(s[1], "b", 1, 0) == 1);
    c[1]->write.succeed();
    deferred::all();
    assert(deferred::signals == total_sig); // Zero signals when only EPOLLIN is registered.

    // 2. Level-triggered persistence across repeated waits, partial reads, and full drain.
    c[0]->read.succeed(ss::temporary_buffer<char>(4));
    deferred::all();
    assert(mux_epoll_wait(ep1, got, 4, 0) == 1 && got[0].data.u64 == 10 && got[0].events == EPOLLIN);
    assert(mux_epoll_wait(ep1, got, 4, 0) == 1 && got[0].data.u64 == 10 && got[0].events == EPOLLIN);
    char buf[4];
    assert(mux_recv(s[0], buf, 2, 0) == 2);
    assert(mux_epoll_wait(ep1, got, 4, 0) == 1 && got[0].data.u64 == 10 && got[0].events == EPOLLIN);
    c[0]->read = {};
    assert(mux_recv(s[0], buf, 2, 0) == 2);
    assert(mux_epoll_wait(ep1, got, 4, 0) == 0); // Drained socket unlinked from ready list.

    // 3. EPOLL_CTL_MOD and EPOLL_CTL_DEL.
    ep1_sig = lookup(ep1).changed->signals;
    ev.events = EPOLLOUT; ev.data.u64 = 100;
    assert(!mux_epoll_ctl(ep1, EPOLL_CTL_MOD, s[0], &ev));
    assert(lookup(ep1).changed->signals == ep1_sig + 1);
    assert(mux_epoll_wait(ep1, got, 4, 0) == 1 && got[0].data.u64 == 100 && got[0].events == EPOLLOUT);
    ev.events = EPOLLIN; ev.data.u64 = 101;
    assert(!mux_epoll_ctl(ep1, EPOLL_CTL_MOD, s[0], &ev));
    assert(mux_epoll_wait(ep1, got, 4, 0) == 0);
    assert(!mux_epoll_ctl(ep2, EPOLL_CTL_DEL, s[0], nullptr));
    assert(mux_epoll_wait(ep2, got, 4, 0) == 0);
    assert(lookup(ep2).registrations.empty() && lookup(s[0]).watches.size() == 1);
    assert(mux_epoll_ctl(ep2, EPOLL_CTL_DEL, s[0], nullptr) == -1 && mux_errno() == ENOENT);
    assert(mux_epoll_ctl(ep2, EPOLL_CTL_MOD, s[0], &ev) == -1 && mux_errno() == ENOENT);

    // 4. Round-robin fairness when ready > maxevents (and single pass when maxevents > ready).
    for (int i = 0; i < 4; ++i) {
        ev.events = EPOLLOUT; ev.data.u64 = uint64_t(i + 1);
        int op = (i < 2) ? EPOLL_CTL_MOD : EPOLL_CTL_ADD;
        assert(!mux_epoll_ctl(ep1, op, s[i], &ev));
    }
    assert(mux_epoll_wait(ep1, got, 2, 0) == 2 && got[0].data.u64 == 1 && got[1].data.u64 == 2);
    assert(mux_epoll_wait(ep1, got, 2, 0) == 2 && got[0].data.u64 == 3 && got[1].data.u64 == 4);
    assert(mux_epoll_wait(ep1, got, 2, 0) == 2 && got[0].data.u64 == 1 && got[1].data.u64 == 2);
    assert(mux_epoll_wait(ep1, got, 3, 0) == 3
        && got[0].data.u64 == 3 && got[1].data.u64 == 4 && got[2].data.u64 == 1);
    assert(mux_epoll_wait(ep1, got, 8, 0) == 4
        && got[0].data.u64 == 2 && got[1].data.u64 == 3 && got[2].data.u64 == 4 && got[3].data.u64 == 1);

    // 5. Closing a socket while ready on multiple epolls.
    ev.events = EPOLLOUT; ev.data.u64 = 202;
    assert(!mux_epoll_ctl(ep2, EPOLL_CTL_ADD, s[1], &ev));
    ev.events = EPOLLOUT; ev.data.u64 = 203;
    assert(!mux_epoll_ctl(ep2, EPOLL_CTL_ADD, s[2], &ev));
    assert(!mux_close(s[1])); assert_bad(s[1]);
    assert(mux_epoll_wait(ep1, got, 8, 0) == 3
        && got[0].data.u64 == 3 && got[1].data.u64 == 4 && got[2].data.u64 == 1);
    assert(mux_epoll_wait(ep2, got, 8, 0) == 1 && got[0].data.u64 == 203);

    // 6. Closing an epoll fd while sockets are ready on it.
    assert(lookup(s[2]).watches.size() == 2);
    assert(!mux_close(ep2)); assert_bad(ep2);
    assert(lookup(s[2]).watches.size() == 1);
    c[2]->read.succeed(ss::temporary_buffer<char>(4));
    deferred::all();
    assert(mux_epoll_wait(ep1, got, 8, 0) == 3
        && got[0].data.u64 == 3 && got[1].data.u64 == 4 && got[2].data.u64 == 1);

    // 7. Shutdown transitions, implicit EPOLLERR|EPOLLHUP with events==0, and accept transitions.
    assert(!mux_shutdown(s[3], SHUT_WR)); // Drops EPOLLOUT readiness on s[3].
    assert(mux_epoll_wait(ep1, got, 8, 0) == 2 && got[0].data.u64 == 3 && got[1].data.u64 == 1);
    ev.events = EPOLLIN | EPOLLRDHUP; ev.data.u64 = 40;
    assert(!mux_epoll_ctl(ep1, EPOLL_CTL_MOD, s[3], &ev));
    assert(mux_epoll_wait(ep1, got, 8, 0) == 2); // s[3] still unready for IN/RDHUP.
    assert(!mux_shutdown(s[3], SHUT_RD)); // Adds EPOLLIN | EPOLLRDHUP.
    assert(mux_epoll_wait(ep1, got, 8, 0) == 3 && got[2].data.u64 == 40
        && got[2].events == (EPOLLIN | EPOLLRDHUP));

    int err_ep = mux_epoll_create1(0);
    int err_fd = new_socket();
    auto err_c = std::make_shared<ss::connection_control>();
    attach_connection(err_fd, err_c);
    ev.events = 0; ev.data.u64 = 55;
    assert(!mux_epoll_ctl(err_ep, EPOLL_CTL_ADD, err_fd, &ev));
    assert(mux_epoll_wait(err_ep, got, 4, 0) == 0);
    int err_sig = lookup(err_ep).changed->signals;
    err_c->read.fail(ECONNRESET);
    deferred::all();
    assert(lookup(err_ep).changed->signals == err_sig + 1);
    assert(mux_epoll_wait(err_ep, got, 4, 0) == 1 && got[0].data.u64 == 55
        && got[0].events == (EPOLLERR | EPOLLHUP));

    int lfd = new_socket();
    assert(!bind_port(lfd, 2345) && !mux_listen(lfd, 8));
    auto* listener = ss::listener_state::ports.at(2345);
    ev.events = EPOLLIN; ev.data.u64 = 66;
    assert(!mux_epoll_ctl(err_ep, EPOLL_CTL_ADD, lfd, &ev));
    assert(mux_epoll_wait(err_ep, got, 4, 0) == 1 && got[0].data.u64 == 55); // Listener not ready yet.
    auto accepted_c = std::make_shared<ss::connection_control>();
    listener->accept.succeed(ss::accept_result{ss::make_connection(accepted_c), ss::make_ipv4_address(1, 5678)});
    deferred::all();
    assert(mux_epoll_wait(err_ep, got, 4, 0) == 2 && got[1].data.u64 == 66 && got[1].events == EPOLLIN);
    listener->accept = {};
    int child = mux_accept(lfd, nullptr, nullptr);
    assert(child >= 0);
    assert(mux_epoll_wait(err_ep, got, 4, 0) == 1 && got[0].data.u64 == 55); // Listener unqueued after accept.

    assert(!mux_close(child) && !mux_close(lfd) && !mux_close(err_fd) && !mux_close(err_ep));
    assert(!mux_close(s[0]) && !mux_close(s[2]) && !mux_close(s[3]) && !mux_close(ep1));
    assert(!mux_seastar_worker_fini());
}
int main() {
    native_configured = true;
    for (bool inline_ready : {false, true}) {
        deferred::inline_ready = inline_ready;
        std::fprintf(stderr, "lifecycle: inline_ready=%d, epoll ready-list contracts\n", inline_ready);
        epoll_ready_list(); idle();
        std::fprintf(stderr, "lifecycle: inline_ready=%d, pipelined sends\n", inline_ready);
        pipelined_send(); idle();
        std::fprintf(stderr, "lifecycle: inline_ready=%d, readv drains ready fragments\n", inline_ready);
        drain_fragments(); idle();
        std::fprintf(stderr, "lifecycle: inline_ready=%d, 70000 ordinary connections\n", inline_ready);
        churn(); idle();
        std::fprintf(stderr, "lifecycle: 5000 completed native refusals\n");
        refused_churn(); idle();
        std::fprintf(stderr, "lifecycle: native failure/close/worker-exit orderings\n");
        for (int kind : {0, 1, 2, 3}) for (int stage : {0, 1, 2})
            for (bool fini : {false, true})
                for (auto late : {native_connect::resolution::success, native_connect::resolution::full,
                                  native_connect::resolution::timeout}) {
                    failed_native_connect(kind, stage, fini, late); idle();
                }
        std::fprintf(stderr, "lifecycle: ready resolution/cancellation orderings\n");
        for (bool callback_first : {false, true})
            for (auto ready : {native_connect::resolution::success, native_connect::resolution::full,
                               native_connect::resolution::timeout}) {
                resolved_before_cancel(callback_first, ready); idle();
            }
        std::fprintf(stderr, "lifecycle: pending IO/accept/connect and worker exit\n");
        for (bool exceptional : {false, true}) {
            shutdown_pending_read(exceptional); idle();
            completed_io(exceptional); idle();
            pending_io(exceptional); idle();
            late_accept(exceptional); idle();
            for (int stage : {0, 1, 2}) { pending_connect(exceptional, stage); idle(); }
            fini_pending(exceptional); idle();
        }
    }
}
