/* Controlled native-close ABI doubles (close frees the qd and ends its pop),
 * NOT native transport/reuse proof. */
#define main completion_suite_main
#include "demikernel_async_simulated.c"
#undef main
static int connected(void)
{
    int fd = mux_socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in addr = {.sin_family = AF_INET};
    ERROR(mux_connect(fd, (void *)&addr, sizeof(addr)), EINPROGRESS);
    finish(&sockets[fd].connect, 0);
    assert(!mux_sync() && sockets[fd].connected);
    return fd;
}
static int listener(void)
{
    int fd = mux_socket(AF_INET, SOCK_STREAM, 0);
    assert(!mux_listen(fd, 4));
    return fd;
}
static int accepted_result(int fd)
{
    finish(&sockets[fd].accept, 0);
    int child = native_qd();
    fake[sockets[fd].accept.qt].qr.qr_value.ares.qd = child;
    return child;
}
static void linger_options(int fd)
{
    struct linger v = {9, 9}; socklen_t n = sizeof(v);
    assert(!mux_getsockopt(fd, SOL_SOCKET, SO_LINGER, &v, &n));
    assert(n == sizeof(v) && !v.l_onoff && !v.l_linger);
    ERROR(mux_setsockopt(fd, SOL_SOCKET, SO_LINGER, NULL, sizeof(v)), EFAULT);
    ERROR(mux_setsockopt(fd, SOL_SOCKET, SO_LINGER, &v, sizeof(v) - 1), EINVAL);
    v = (struct linger){-1, 0};
    ERROR(mux_setsockopt(fd, SOL_SOCKET, SO_LINGER, &v, sizeof(v)), EINVAL);
    v = (struct linger){1, -1};
    ERROR(mux_setsockopt(fd, SOL_SOCKET, SO_LINGER, &v, sizeof(v)), EINVAL);
    /* Native close never blocks: only the abortive {1, 0} is accepted. */
    v = (struct linger){1, 0};
    assert(!mux_setsockopt(fd, SOL_SOCKET, SO_LINGER, &v, sizeof(v)));
    v = (struct linger){1, 1};
    ERROR(mux_setsockopt(fd, SOL_SOCKET, SO_LINGER, &v, sizeof(v)), EOPNOTSUPP);
    v = (struct linger){9, 9};
    assert(!mux_getsockopt(fd, SOL_SOCKET, SO_LINGER, &v, &n));
    assert(n == sizeof(v) && v.l_onoff == 1 && !v.l_linger && !native_linger[fd]);
    v = (struct linger){0, 7};
    assert(!mux_setsockopt(fd, SOL_SOCKET, SO_LINGER, &v, sizeof(v)));
    assert(!mux_getsockopt(fd, SOL_SOCKET, SO_LINGER, &v, &n));
    assert(!v.l_onoff && !v.l_linger);
    n = sizeof(int); int enabled = 1;
    assert(!mux_getsockopt(fd, SOL_SOCKET, SO_LINGER, &enabled, &n));
    assert(!enabled && n == sizeof(v));
    int lowat = 1;
    assert(!mux_setsockopt(fd, SOL_SOCKET, SO_RCVLOWAT, &lowat, sizeof(lowat)));
    lowat = 0; n = sizeof(lowat);
    assert(!mux_getsockopt(fd, SOL_SOCKET, SO_RCVLOWAT, &lowat, &n) && lowat == 1);
    nodelay(fd);
}
static void close_and_buffers(void)
{
    int fd = connected(), ep = mux_epoll_create1(0);
    linger_options(fd);
    struct epoll_event ev = {.events = EPOLLOUT, .data.fd = fd};
    assert(!mux_epoll_ctl(ep, EPOLL_CTL_ADD, fd, &ev));
    close_error[fd] = EIO;
    ERROR(mux_close(fd), EIO);
    assert(sockets[fd].closing && sockets[fd].used && !epolls[ep].member[fd]);
    ERROR(mux_close(fd), EBADF);
    ERROR(mux_fcntl(fd, F_GETFL), EBADF);
    ERROR(mux_write(fd, "x", 1), EBADF);
    ERROR(mux_epoll_ctl(ep, EPOLL_CTL_MOD, fd, &ev), EBADF);
    assert(!mux_sync() && close_calls[fd] == 1 && admitted == 1);
    assert(!mux_epoll_wait(ep, &ev, 1, 0));
    assert(!mux_close(ep));

    /* Close defers both pending and ready EBUSY completions, not their retry. */
    for (int completed = 0; completed <= 1; ++completed) {
        fd = connected();
        assert(mux_write(fd, "x", 1) == 1);
        if (completed) finish(&sockets[fd].push, EBUSY);
        int before = frees, submissions = pushes;
        unsigned held = admitted;
        assert(!mux_close(fd) && frees == before && !close_calls[fd]);
        ERROR(mux_write(fd, "y", 1), EBADF);
        if (!completed) finish(&sockets[fd].push, EBUSY);
        assert(!mux_sync() && admitted == held && frees == before && pushes == submissions + 1);
        assert(!close_calls[fd] && sockets[fd].push.pending);
        finish(&sockets[fd].push, 0);
        assert(!mux_sync() && admitted == held - 1 && frees == before + 1 && close_calls[fd] == 1);
        assert(!sockets[fd].used && !native_open[fd] && !mux_sync() && close_calls[fd] == 1);
    }
    /* Terminal RX cannot discard TX already accepted before that error. */
    char byte;
    fd = connected(); assert(mux_write(fd, "x", 1) == 1);
    ERROR(mux_read(fd, &byte, 1), EAGAIN);
    finish(&sockets[fd].pop, ECONNRESET); finish(&sockets[fd].push, EBUSY);
    assert(!mux_sync() && sockets[fd].terminal && sockets[fd].tx_retry);
    int before = frees, submissions = pushes;
    assert(!mux_close(fd) && !close_calls[fd]);
    assert(!mux_sync() && pushes == submissions + 1 && frees == before);
    finish(&sockets[fd].push, 0);
    assert(!mux_sync() && frees == before + 1 && close_calls[fd] == 1);

    /* A deferred native error surfaces once through sync, without retry/reuse. */
    fd = connected(); assert(mux_write(fd, "x", 1) == 1);
    assert(!mux_close(fd)); close_error[fd] = EIO;
    finish(&sockets[fd].push, 0);
    ERROR(mux_sync(), EIO);
    assert(sockets[fd].closing && sockets[fd].close_attempted && close_calls[fd] == 1);
    ERROR(mux_fcntl(fd, F_GETFL), EBADF);
    assert(!mux_sync() && close_calls[fd] == 1);

    /* Independent proven POP/PUSH completions drain after logical close. */
    fd = connected(); assert(mux_write(fd, "x", 1) == 1);
    ERROR(mux_read(fd, &byte, 1), EAGAIN);
    assert(!mux_close(fd)); before = frees; submissions = pushes;
    finish(&sockets[fd].push, ECONNRESET); finish(&sockets[fd].pop, 0);
    fake[sockets[fd].pop.qt].qr.qr_value.sga = demi_sgaalloc(2);
    assert(!mux_sync() && frees == before + 2 && pushes == submissions && close_calls[fd] == 1);

    /* Failed free retains the SGA, not permission to send it a second time.
     * Close collects the available result and frees at once. */
    fd = connected(); assert(mux_write(fd, "x", 1) == 1);
    finish(&sockets[fd].push, 0);
    free_error = EIO; before = frees; submissions = pushes;
    ERROR(mux_close(fd), EIO);
    ERROR(mux_sync(), EIO);
    assert(sockets[fd].tx.sga_buf && !sockets[fd].push.pending && close_calls[fd] == 1);
    free_error = 0;
    assert(!mux_sync() && frees == before + 1 && pushes == submissions);
    assert(!sockets[fd].used);

    /* Completed TX held only by a failed free needs no deferred FIN. */
    fd = connected(); assert(mux_write(fd, "x", 1) == 1);
    finish(&sockets[fd].push, 0); free_error = EIO;
    assert(!mux_sync() && sockets[fd].tx.sga_buf && !sockets[fd].tx_accepted);
    close_error[fd] = EIO;
    ERROR(mux_close(fd), EIO);
    ERROR(mux_fcntl(fd, F_GETFL), EBADF);
    free_error = 0;
    assert(!mux_sync() && !sockets[fd].tx.sga_buf && close_calls[fd] == 1);

    fd = connected(); ERROR(mux_read(fd, &byte, 1), EAGAIN);
    finish(&sockets[fd].pop, 0);
    fake[sockets[fd].pop.qt].qr.qr_value.sga = demi_sgaalloc(2);
    assert(!mux_sync() && sockets[fd].rx.sga_buf);
    free_error = EIO; before = frees;
    ERROR(mux_close(fd), EIO); /* Close frees unread data at once. */
    ERROR(mux_sync(), EIO);
    assert(sockets[fd].used && sockets[fd].rx.sga_buf && frees == before);
    free_error = 0;
    assert(!mux_sync() && frees == before + 1 && close_calls[fd] == 1);
    assert(!sockets[fd].used);
}
static void pending_connections(void)
{
    struct sockaddr_in addr = {.sin_family = AF_INET};
    for (int error = 0; error <= 1; ++error) {
        int fd = mux_socket(AF_INET, SOCK_STREAM, 0);
        ERROR(mux_connect(fd, (void *)&addr, sizeof(addr)), EINPROGRESS);
        /* Native cannot close a connecting socket: close waits for the result. */
        assert(!mux_close(fd) && !close_calls[fd]);
        assert(!mux_sync() && sockets[fd].connect.pending && !close_calls[fd]);
        int submissions = connects + pops + pushes;
        finish(&sockets[fd].connect, error ? ECONNREFUSED : 0);
        /* Then aborts, as Linux resets a SYN-ACK for a closed socket, and releases. */
        assert(!mux_sync() && !sockets[fd].used && native_linger[fd] && close_calls[fd] == 1);
        assert(!native_open[fd] && connects + pops + pushes == submissions);
        ERROR(mux_connect(fd, (void *)&addr, sizeof(addr)), EBADF);
    }
    /* A poll failure still drains independent, already available results.
     * An accepted push keeps the record past close until both arrive. */
    int fd = connected(); char byte;
    assert(mux_write(fd, "x", 1) == 1);
    ERROR(mux_read(fd, &byte, 1), EAGAIN);
    assert(!mux_close(fd) && !close_calls[fd]);
    finish(&sockets[fd].pop, 0);
    fake[sockets[fd].pop.qt].qr.qr_value.sga = demi_sgaalloc(1);
    finish(&sockets[fd].push, 0); native_poll_error = EIO;
    ERROR(mux_sync(), EIO);
    assert(!sockets[fd].rx.sga_buf && close_calls[fd] == 1); native_poll_error = 0;
}
static void listener_children(void)
{
    for (int when = 0; when < 3; ++when) {
        int fd = listener();
        ERROR(mux_accept(fd, NULL, NULL), EAGAIN);
        int child = -1;
        if (when) child = accepted_result(fd);
        if (when == 2) assert(!mux_sync() && sockets[fd].accepted == child);
        assert(!mux_close(fd) && native_open[fd]); /* A listener keeps its qd. */
        if (!when) child = accepted_result(fd);
        close_error[child] = when ? 0 : EIO;
        unsigned held = admitted;
        if (!when) ERROR(mux_sync(), EIO); else assert(!mux_sync());
        /* Late children are reset; a failed native close keeps the record. */
        assert(sockets[fd].accepted == -1 && native_linger[child]);
        if (when) assert(!sockets[child].used && !native_open[child]);
        else assert(sockets[child].used && sockets[child].closing);
        assert(close_calls[fd] == 1 && close_calls[child] == 1 && admitted == held - !!when);
        assert(!mux_sync() && close_calls[child] == 1);
        ERROR(mux_accept(fd, NULL, NULL), EBADF);
    }
    /* A proven failed accept releases only its unused reservation. */
    int fd = listener(); ERROR(mux_accept(fd, NULL, NULL), EAGAIN);
    unsigned held = admitted;
    assert(!mux_close(fd)); finish(&sockets[fd].accept, ECONNABORTED);
    assert(!mux_sync() && admitted == held - 1 && sockets[fd].used);

    /* Delivered children remain independent of the listener. */
    fd = listener(); ERROR(mux_accept(fd, NULL, NULL), EAGAIN);
    int child = accepted_result(fd);
    assert(mux_accept(fd, NULL, NULL) == child);
    assert(!mux_close(fd));
    assert(!mux_sync() && !close_calls[child]);
    assert(!mux_close(child) && !mux_sync() && close_calls[child] == 1);
    assert(!sockets[child].used && !native_linger[child]);

    /* Scheduler rejection can strand an allocated child without a token. */
    fd = listener(); held = admitted;
    accept_submit_error = EAGAIN;
    ERROR(mux_accept(fd, NULL, NULL), EAGAIN);
    accept_submit_error = 0;
    int submissions = accepts;
    ERROR(mux_accept(fd, NULL, NULL), EAGAIN);
    assert(accepts == submissions && admitted == held + 1 && !sockets[fd].accept.pending);
    assert(!mux_close(fd));
    assert(!mux_sync() && admitted == held + 1 && close_calls[fd] == 1);
}
static void quarantine(void)
{
    int fd = connected(); char byte;
    ERROR(mux_read(fd, &byte, 1), EAGAIN);
    assert(mux_write(fd, "x", 1) == 1);
    demi_qtoken_t qt = sockets[fd].push.qt;
    fake[qt].wait_error = EINVAL;
    int before = frees;
    assert(!mux_close(fd));
    finish(&sockets[fd].pop, ECONNRESET);
    assert(!mux_sync());
    assert(sockets[fd].push.pending && sockets[fd].push.quarantined && sockets[fd].tx.sga_buf);
    int waits = fake[qt].waits;
    for (int i = 0; i < 3; ++i) assert(!mux_sync());
    assert(fake[qt].waits == waits && frees == before && !close_calls[fd]);
    int listening = listener(); ERROR(mux_accept(listening, NULL, NULL), EAGAIN);
    demi_qtoken_t accept_qt = sockets[listening].accept.qt;
    fake[accept_qt].wait_error = EIO;
    assert(!mux_close(listening)); assert(!mux_sync());
    int accept_waits = fake[accept_qt].waits;
    assert(sockets[listening].accept.pending && sockets[listening].accept.quarantined);
    assert(admitted == 3 && close_calls[listening] == 1);
    /* Submission failure is not an EBUSY completion: no retry/free/FIN proof. */
    int uncertain = connected(); push_submit_error = EBUSY;
    ERROR(mux_write(uncertain, "x", 1), EBUSY);
    push_submit_error = 0;
    assert(!mux_close(uncertain) && !close_calls[uncertain]);
    /* An ambiguous retry submission still owns the previously accepted TX. */
    int retry = connected(); assert(mux_write(retry, "x", 1) == 1);
    assert(!mux_close(retry)); finish(&sockets[retry].push, EBUSY);
    push_submit_error = EBUSY;
    assert(!mux_sync()); push_submit_error = 0;
    assert(sockets[retry].tx_accepted && sockets[retry].tx_uncertain && !close_calls[retry]);
    int submissions = pushes;
    int independent = connected();
    assert(!mux_close(independent) && !mux_sync() && close_calls[independent] == 1);
    assert(!sockets[independent].used && admitted == 5 && pushes == submissions);
    fake[qt].wait_error = 0; finish(&sockets[fd].push, 0);
    assert(!mux_sync() && fake[qt].waits == waits && !fake[qt].consumed);
    forbid_native_cleanup = 1;
    assert(!mux_demikernel_worker_fini());
    assert(!worker && admitted == 5 && fake[qt].waits == waits && !fake[qt].consumed);
    assert(fake[accept_qt].waits == accept_waits && sockets[listening].accept.pending);
    assert(sockets[uncertain].tx_uncertain && sockets[uncertain].tx.sga_buf && pushes == submissions);
    assert(sockets[fd].used && !close_calls[fd] && sockets[fd].tx.sga_buf);
    assert(!stack_exec_demikernel_global_fini());
    assert(atomic_load(&phase) == 3 && admitted == 5 && frees == before);
}
static void bind_progress_checks(void)
{
    struct sockaddr_in addr = {.sin_family = AF_INET, .sin_port = htons(9000)};
    int fd = mux_socket(AF_INET, SOCK_STREAM, 0);
    assert(!mux_bind(fd, (void *)&addr, sizeof(addr)) && !mux_listen(fd, 4));
    ERROR(mux_accept(fd, NULL, NULL), EAGAIN);
    int candidate = mux_socket(AF_INET, SOCK_STREAM, 0);
    ERROR(mux_bind(candidate, (void *)&addr, sizeof(addr)), EADDRINUSE);
    assert(!mux_close(fd)); /* Releases the address; the listener keeps its qd. */
    assert(!bound_port[fd] && sockets[fd].accept.pending && admitted == 3);
    int polls = polled, binds = bind_calls;
    ERROR(mux_bind(fd, (void *)&addr, sizeof(addr)), EBADF);
    ERROR(mux_bind(candidate, NULL, sizeof(addr)), EFAULT);
    worker = 0;
    ERROR(mux_bind(candidate, (void *)&addr, sizeof(addr)), EPERM);
    worker = 1;
    assert(polled == polls && bind_calls == binds);
    native_poll_error = EIO;
    ERROR(mux_bind(candidate, (void *)&addr, sizeof(addr)), EIO);
    assert(polled == polls + 1 && bind_calls == binds);
    native_poll_error = 0;
    /* Cold bind passes through the native result; no listener reuse promise. */
    bound_port[fd] = addr.sin_port;
    ERROR(mux_bind(candidate, (void *)&addr, sizeof(addr)), EADDRINUSE);
    assert(polled == polls + 2 && bind_calls == binds + 1);
    assert(sockets[fd].used && sockets[fd].accept.pending && close_calls[fd] == 1);
    assert(!mux_close(candidate) && !mux_sync() && admitted == 2 && !sockets[candidate].used);
}
static void finalization(void)
{
    int fd = connected(), ep = mux_epoll_create1(0);
    char byte;
    ERROR(mux_read(fd, &byte, 1), EAGAIN);
    finish(&sockets[fd].pop, 0);
    fake[sockets[fd].pop.qt].qr.qr_value.sga = demi_sgaalloc(2);
    assert(!mux_sync() && sockets[fd].rx.sga_buf);
    assert(mux_write(fd, "x", 1) == 1);
    int listening = listener();
    ERROR(mux_accept(listening, NULL, NULL), EAGAIN);
    assert(admitted == 3 && allocs == frees + 2);
    struct socket_state saved, saved_listener;
    memcpy(&saved, &sockets[fd], sizeof(saved));
    memcpy(&saved_listener, &sockets[listening], sizeof(saved_listener));
    /* Neither terminal hook may enter native cleanup or consume any token,
     * even with live buffers, available results and native errors queued. */
    finish(&sockets[fd].push, 0);
    close_error[fd] = native_poll_error = free_error = EIO;
    forbid_native_cleanup = 1;
    pthread_t thread;
    assert(!pthread_create(&thread, NULL, foreign, &fd));
    assert(!pthread_join(thread, NULL));
    ERROR(mux_shutdown(fd, SHUT_RD), EOPNOTSUPP); /* Refused before native. */
    ERROR(mux_demikernel_worker_fini(), EBUSY);
    assert(worker && !close_calls[fd]);
    assert(stack_exec_demikernel_global_fini() == -EBUSY);
    assert(!mux_close(ep));
    assert(!mux_demikernel_worker_fini() && !worker && worker_used);
    assert(admitted == 3 && !memcmp(&saved, &sockets[fd], sizeof(saved)));
    assert(!memcmp(&saved_listener, &sockets[listening], sizeof(saved_listener)));
    assert(!fake[saved.push.qt].consumed && !fake[saved_listener.accept.qt].consumed);
    ERROR(mux_demikernel_worker_fini(), EPERM);
    ERROR(mux_read(fd, &byte, 1), EPERM);
    ERROR(mux_write(fd, "x", 1), EPERM);
    ERROR(mux_sync(), EPERM);
    BACKEND_THREAD_INITIALIZER thread_init = {.index = 0};
    ERROR(mux_thread_init(&thread_init), EALREADY);
    assert(!mux_fini() && atomic_load(&phase) == 3);
    ERROR(mux_fini(), ENODEV);
    ERROR(mux_demikernel_worker_fini(), ENODEV);
    ERROR(mux_thread_init(&thread_init), ENODEV);
    ERROR(mux_socket(AF_INET, SOCK_STREAM, 0), ENODEV);
    ERROR(mux_read(fd, &byte, 1), ENODEV);
    ERROR(mux_write(fd, "x", 1), ENODEV);
    ERROR(mux_close(fd), ENODEV);
    ERROR(mux_sync(), ENODEV);
    struct mux_initializer init = {.program = "terminal"};
    assert(!setenv("CONFIG_PATH", "/unused", 1));
    ERROR(mux_init(&init), EALREADY);
    assert(!memcmp(&saved, &sockets[fd], sizeof(saved)));
    assert(!memcmp(&saved_listener, &sockets[listening], sizeof(saved_listener)));
    assert(allocs == frees + 2 && admitted == 3);
}
int main(int argc, char **argv)
{
    atomic_store(&phase, 2); is_owner = worker = worker_used = 1;
    if (argc > 1 && !strcmp(argv[1], "--terminal")) { finalization(); return 0; }
    if (argc > 1 && !strcmp(argv[1], "--bind-progress")) { bind_progress_checks(); return 0; }
    if (argc > 1) { quarantine(); return 0; }
    close_and_buffers();
    pending_connections();
    listener_children();
    assert(allocs == frees);
    return 0;
}
