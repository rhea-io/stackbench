#include "socket_mux.h"
#include <assert.h>
#include <arpa/inet.h>
#include <dlfcn.h>
#include <stdio.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <fcntl.h>
#include <limits.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <sys/uio.h>

#define ERROR(call, error) do { errno = 0; assert((call) == -1); assert(errno == (error)); } while (0)

/* SIMULATED native results for the event-translation check only. Otherwise,
 * and always in --live mode, these forward to the real libvppcom. */
int vppcom_app_create(const char *name);
int vppcom_epoll_wait(uint32_t ep, struct epoll_event *events, int maxevents, double timeout);
void vppcom_worker_index_set(int index);
static int simulated, native_result, native_maxevents;
static double native_timeout;
static struct epoll_event native_events[32];
static void *native(const char *name) { void *f = dlsym(RTLD_NEXT, name); assert(f); return f; }
#define NATIVE(name) ((__typeof__(&name))native(#name))
int vppcom_app_create(const char *name)
{
    return simulated ? 0 : NATIVE(vppcom_app_create)(name);
}
int vppcom_epoll_wait(uint32_t ep, struct epoll_event *events, int maxevents, double timeout)
{
    if (!simulated) return NATIVE(vppcom_epoll_wait)(ep, events, maxevents, timeout);
    assert(ep == 5 && native_result <= maxevents);
    native_maxevents = maxevents; native_timeout = timeout;
    if (native_result > 0) memcpy(events, native_events, native_result * sizeof(*events));
    return native_result;
}

/* The fixed VCL reports a peer-only FIN as EPOLLIN|EPOLLRDHUP per interest,
 * never HUP, and keeps the registration armed; HUP comes once both
 * directions are closed, on reset or on a failed connect, often without
 * EPOLLIN, and disarms, except where the TX/RX readiness that EPOLL_CTL_ADD
 * finds or the LT rescan hides it, as the KNOWN DEVIATION rows show (vpp.c
 * mux_epoll_wait cites the vppcom.c and VPP TCP paths). The
 * adapter must add EPOLLIN to any RDHUP or HUP result, keep data.u64 and
 * change nothing else, so FIFO data is still read to EOF after a FIN, while
 * VPP keeps the transport (vpp.c mux_epoll_wait lists when reads fail
 * first). Each case pairs
 * what one vppcom.c path returns for the registered interest with Linux's
 * tcp_poll result for the same interest and socket state (reference values
 * written here, not measured), labeled LINUX MATCH or KNOWN DEVIATION; the
 * check fails if a label disagrees with the translated result. A match is
 * per report only: every HUP result disarms the VCL registration, which Linux
 * does not. The native engine and VPP transport do not run, so this proves
 * only the translation. */
static const struct translation {
    const char *path;
    uint32_t vcl, linux_mask;
    const char *deviation; /* NULL: the adapter's result is Linux's */
} translations[] = {
    {"peer-only FIN, IN|OUT|RDHUP, TX full",
     EPOLLIN | EPOLLRDHUP, EPOLLIN | EPOLLRDHUP, NULL},
    {"peer-only FIN, IN|OUT, TX full", EPOLLIN, EPOLLIN, NULL},
    {"TX dequeue after peer-only FIN, OUT", EPOLLOUT, EPOLLOUT, NULL},
    {"our SHUT_WR then peer FIN, IN|RDHUP",
     EPOLLRDHUP | EPOLLHUP, EPOLLIN | EPOLLRDHUP | EPOLLHUP, NULL},
    {"our SHUT_WR then peer FIN, IN", EPOLLHUP, EPOLLIN | EPOLLHUP, NULL},
    {"LT rescan, both directions closed, RX empty, IN|RDHUP",
     EPOLLHUP | EPOLLRDHUP, EPOLLIN | EPOLLRDHUP | EPOLLHUP, NULL},
    {"reset (peer RST while ESTABLISHED, or FIN limit after our SHUT_WR before the peer's FIN), "
     "IN|RDHUP",
     EPOLLERR | EPOLLHUP | EPOLLRDHUP | EPOLLIN,
     EPOLLIN | EPOLLRDHUP | EPOLLHUP | EPOLLERR, NULL},
    {"RX data, IN", EPOLLIN, EPOLLIN, NULL},
    {"peer-only FIN, RDHUP-only interest", EPOLLRDHUP, EPOLLRDHUP,
     "EPOLLIN added without EPOLLIN interest"},
    {"LT rescan, both directions closed, RX empty, IN",
     EPOLLHUP | EPOLLRDHUP, EPOLLIN | EPOLLHUP, "RDHUP without RDHUP interest"},
    {"reset, OUT", EPOLLERR | EPOLLHUP, EPOLLOUT | EPOLLERR | EPOLLHUP,
     "EPOLLIN added without interest; reset reports no EPOLLOUT"},
    {"our SHUT_WR then peer FIN, IN|OUT|RDHUP", EPOLLRDHUP | EPOLLHUP,
     EPOLLIN | EPOLLOUT | EPOLLRDHUP | EPOLLHUP, "full close reports no EPOLLOUT"},
    {"reset before accept, IN|RDHUP", EPOLLERR | EPOLLHUP,
     EPOLLIN | EPOLLRDHUP | EPOLLHUP | EPOLLERR, "no RD_SHUTDOWN flag, so no RDHUP"},
    {"failed connect, OUT", EPOLLOUT | EPOLLHUP, EPOLLOUT | EPOLLERR | EPOLLHUP,
     "EPOLLIN added without interest; no EPOLLERR"},
    {"after our SHUT_WR, FIN limit after the peer's FIN, peer RST or retransmission abort "
     "(each notified as the peer's FIN, not as a reset), IN|RDHUP", EPOLLRDHUP | EPOLLHUP,
     EPOLLIN | EPOLLRDHUP | EPOLLHUP | EPOLLERR, "no EPOLLERR: the error reads as the peer's FIN"},
    {"peer-only FIN, ET IN|OUT|RDHUP, TX space", EPOLLIN | EPOLLRDHUP,
     EPOLLIN | EPOLLOUT | EPOLLRDHUP, "the FIN report carries no EPOLLOUT"},
    {"LT rescan, peer-only FIN, RX data, IN|RDHUP", EPOLLIN,
     EPOLLIN | EPOLLRDHUP, "RDHUP withheld until RX is empty"},
    {"LT rescan, peer-only FIN, RX empty, IN|OUT|RDHUP, TX space", EPOLLOUT,
     EPOLLIN | EPOLLOUT | EPOLLRDHUP, "EOF withheld while EPOLLOUT is ready"},
    {"LT rescan, our SHUT_WR then peer FIN, RX empty, IN|OUT|RDHUP, TX space",
     EPOLLOUT, EPOLLIN | EPOLLOUT | EPOLLRDHUP | EPOLLHUP,
     "HUP and EOF withheld while EPOLLOUT is ready, on every wait until VPP frees the transport"
     " (after the FIN limit ended it after the peer's FIN, not before the app's close)"},
    {"LT rescan, reset while listed, IN|RDHUP", EPOLLHUP | EPOLLRDHUP,
     EPOLLIN | EPOLLRDHUP | EPOLLHUP | EPOLLERR, "no EPOLLERR"},
    {"ADD after peer-only FIN, ET IN|OUT|RDHUP, TX space, RX empty", EPOLLOUT,
     EPOLLIN | EPOLLOUT | EPOLLRDHUP, "TX event replaces the FIN report; EOF never reported"},
    {"ADD after peer-only FIN, ET IN|RDHUP, RX data", EPOLLIN,
     EPOLLIN | EPOLLRDHUP, "RX event replaces the FIN report; no RDHUP"},
    {"ADD after our SHUT_WR and peer FIN, ET IN|OUT|RDHUP, TX space, RX empty",
     EPOLLOUT, EPOLLIN | EPOLLOUT | EPOLLRDHUP | EPOLLHUP,
     "TX event replaces the FIN report; HUP and EOF never reported"},
};
static const char *mask(uint32_t events, char buf[32])
{
    static const struct { uint32_t bit; const char *name; } names[] = {
        {EPOLLIN, "IN"}, {EPOLLOUT, "OUT"}, {EPOLLRDHUP, "RDHUP"},
        {EPOLLHUP, "HUP"}, {EPOLLERR, "ERR"}};
    buf[0] = 0;
    for (size_t i = 0; i < sizeof(names) / sizeof(names[0]); ++i)
        if (events & names[i].bit) strcat(strcat(buf, buf[0] ? "|" : ""), names[i].name);
    return buf[0] ? buf : "none";
}
static void simulated_events(void)
{
    puts("SIMULATED: VCL epoll results from a test double; not VPP transport evidence");
    puts("KNOWN DEVIATIONS (not Linux): EPOLLIN added to RDHUP/HUP without EPOLLIN"
         " interest; LT rescans report RDHUP without RDHUP interest; no LT re-arm"
         " after HUP (both directions closed, reset, failed connect); LT rescan of"
         " a VPP_CLOSING (not reset) session withholds RDHUP/HUP while RX holds"
         " data and EOF/HUP while EPOLLOUT is ready (a fully closed session with"
         " OUT interest reports EPOLLOUT alone on every wait until VPP frees the"
         " transport, which it keeps until the app's close after the FIN limit"
         " ended it after the peer's FIN); LT rescan reports a reset of a listed"
         " session as HUP|RDHUP"
         " without EPOLLERR; a peer FIN arriving before our FIN is ACKed is"
         " reported only once our FIN is ACKed or the connection ends; a peer"
         " RST in a closing state, VPP's retransmission abort and its FIN-limit"
         " reset after the peer's FIN read as the peer's FIN (or go"
         " unreported), without EPOLLERR; EPOLL_CTL_ADD of a half-closed or"
         " fully closed session with TX space or RX data reports only"
         " EPOLLOUT/EPOLLIN, no RDHUP/HUP (with EPOLLET and RX empty, EOF is"
         " never reported); MQ reports carry only their own condition; reads of"
         " a reset session fail with ECONNRESET at once, and of any ended session"
         " with ENOTCONN once VPP frees its transport, even with RX data unread"
         " (kept until the app's close only in CLOSE_WAIT and after a FIN-limit"
         " end after the peer's FIN)");
    puts("NOT RUN ON VPP (here or by --live): the VCL results below are read from"
         " vppcom.c, and which report a TCP end gets from VPP's tcp.c,"
         " tcp_input.c, tcp_output.c and session.c; the peer-only FIN MQ, MOD"
         " and LT rescan paths and ADD with IN|RDHUP or OUT-only interest"
         " (IN|RDHUP, no HUP, registration kept armed) are checked SIMULATED by"
         " stacks/vpp/tests/vcl_epoll_half_close.c, and the FIN limit's"
         " notifications (a reset before the peer's FIN; after it, only the end"
         " of the peer's stream, the connection kept until the app's close) by"
         " stacks/vpp/tests/tcp_half_close_timers.c; the ADD rows with TX"
         " space or RX data, the reset-while-listed row and the fully closed LT"
         " rescan row with TX space are not");
    puts("ONLY --live ON VPP VERIFIES: FIN_WAIT_2 DISCONNECTED-before-RX ordering,"
         " no disarm on local SHUT_WR, data then EOF readable after the HUP event");
    simulated = 1;
    struct mux_initializer init = {.program = "vpp-contract-simulated"};
    assert(mux_init(&init) == 0);
    vppcom_worker_index_set(0);
    enum { count = sizeof(translations) / sizeof(translations[0]) };
    _Static_assert(count < sizeof(native_events) / sizeof(native_events[0]), "room for a sentinel");
    for (int i = 0; i < count; ++i)
        native_events[i] = (struct epoll_event){.events = translations[i].vcl,
                                                .data.u64 = UINT64_C(0xfedcba9876543210) + i};
    native_result = count;
    struct epoll_event got[count + 1];
    got[count] = (struct epoll_event){.events = EPOLLHUP, .data.u64 = 7};
    assert(mux_epoll_wait(5, got, count + 1, -7) == count);
    assert(native_maxevents == count + 1 && native_timeout == -1);
    for (int i = 0; i < count; ++i) {
        const struct translation *t = &translations[i];
        uint32_t want = t->vcl & (EPOLLRDHUP | EPOLLHUP) ? t->vcl | EPOLLIN : t->vcl;
        char vcl[32], adapter[32], linux_events[32];
        printf("%s: %s: VCL %s -> adapter %s; Linux %s%s%s\n",
               t->deviation ? "KNOWN DEVIATION" : "LINUX MATCH", t->path,
               mask(t->vcl, vcl), mask(got[i].events, adapter),
               mask(t->linux_mask, linux_events), t->deviation ? "; " : "",
               t->deviation ? t->deviation : "");
        assert(got[i].events == want);
        assert((got[i].events != t->linux_mask) == (t->deviation != NULL));
        assert(got[i].data.u64 == UINT64_C(0xfedcba9876543210) + i);
    }
    assert(got[count].events == EPOLLHUP && got[count].data.u64 == 7);
    native_result = 0;
    assert(mux_epoll_wait(5, got, 1, 3) == 0 && native_timeout == 3);
    native_result = -EBADF;
    got[0] = (struct epoll_event){.events = EPOLLHUP, .data.u64 = 1};
    ERROR(mux_epoll_wait(5, got, 1, 0), EBADF);
    assert(got[0].events == EPOLLHUP && got[0].data.u64 == 1);
    /* VCL has no workers here, so the real app_destroy returns at once. */
    assert(mux_fini() == 0);
    vppcom_worker_index_set(-1);
    simulated = 0;
    ERROR(mux_epoll_wait(5, got, 1, 0), EPERM);
}

/* Optional live check: configured VPP plus a Linux peer sending one 'A' byte
 * to address:2119. Peer must wait for 'AP' before sending anything else,
 * then read EOF, send 'B' and close. No CTest invocation uses this mode. */
static int live(const char *host)
{
    alarm(15);
    struct mux_initializer init = {.program = "vpp-contract"};
    struct vpp_thread_initializer worker = {.index = 0};
    assert(mux_init(&init) == 0);
    assert(mux_thread_init(&worker) == 0);
    int listener = mux_socket(AF_INET, SOCK_STREAM, 0);
    assert(listener >= 0);
    struct sockaddr_in addr = {.sin_family = AF_INET, .sin_port = htons(2119)};
    assert(inet_pton(AF_INET, host, &addr.sin_addr) == 1);
    assert(mux_bind(listener, (void *)&addr, sizeof(addr)) == 0);
    struct linger linger = {.l_onoff = 1};
    ERROR(mux_setsockopt(listener, SOL_SOCKET, SO_LINGER, &linger, sizeof(linger)), EOPNOTSUPP);
    linger.l_onoff = 0;
    assert(mux_setsockopt(listener, SOL_SOCKET, SO_LINGER, &linger, sizeof(linger)) == 0);
    assert(mux_listen(listener, 4) == 0);
    puts("live listener ready"); fflush(stdout);
    int fd = mux_accept(listener, NULL, NULL);
    assert(fd >= 0);
    socklen_t linger_len = sizeof(linger);
    linger.l_onoff = 0;
    assert(mux_getsockopt(fd, SOL_SOCKET, SO_LINGER, &linger, &linger_len) == 0);
    assert(linger.l_onoff == 0 && linger.l_linger == 0);
    linger.l_onoff = 0;
    assert(mux_setsockopt(fd, SOL_SOCKET, SO_LINGER, &linger, sizeof(linger)) == 0);
    assert(mux_fcntl(fd, F_SETFL, O_RDWR) == 0);
    int value = 1;
    socklen_t len = sizeof(value);
    assert(mux_setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &value, len) == 0);
    value = 0;
    assert(mux_getsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &value, &len) == 0 && value == 1);
    value = 0;
    ERROR(mux_setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &value, sizeof(value)), EOPNOTSUPP);
    char bytes[2] = {0, 'Z'};
    struct iovec iov[2] = {{bytes, 1}, {bytes + 1, 1}};
    assert(mux_readv(fd, iov, 2) == 1);
    assert(bytes[0] == 'A' && bytes[1] == 'Z');
    assert(mux_write(fd, bytes, 1) == 1);
    int ep = mux_epoll_create1(0);
    assert(ep >= 0);
    struct epoll_event ev = {.events = EPOLLOUT, .data.u64 = UINT64_C(0xfedcba9876543210)};
    assert(mux_epoll_ctl(ep, EPOLL_CTL_ADD, fd, &ev) == 0);
    assert(mux_epoll_wait(ep, &ev, 1, 0) == 1);
    struct timespec start, end;
    assert(clock_gettime(CLOCK_MONOTONIC, &start) == 0);
    assert(mux_epoll_wait(ep, &ev, 1, -1) == 1);
    assert(clock_gettime(CLOCK_MONOTONIC, &end) == 0);
    assert((end.tv_sec - start.tv_sec) * 1000000000LL + end.tv_nsec - start.tv_nsec < 1000000000LL);
    assert((ev.events & EPOLLOUT) && ev.data.u64 == UINT64_C(0xfedcba9876543210));
    assert(mux_write(fd, "P", 1) == 1);
    /* Register once before SHUT_WR, as HAProxy does, and never touch it again:
     * a local SHUT_WR alone must keep edge-triggered reads armed; EPOLLHUP
     * needs the peer's FIN too and arrives readable, as on Linux, so the reply
     * is read to EOF. DEL+ADD, not MOD: MOD keeps the fired LT registration on
     * VCL's LT rescan list, which suppresses MQ events (vppcom.c:3313-3319).
     * No LT variant: one SHUT_WR per connection needs a second peer exchange,
     * and VCL cannot keep LT reads armed after HUP (vpp.c mux_epoll_wait). */
    assert(mux_epoll_ctl(ep, EPOLL_CTL_DEL, fd, NULL) == 0);
    ev = (struct epoll_event){.events = EPOLLIN | EPOLLOUT | EPOLLRDHUP | EPOLLET, .data.u64 = 1};
    assert(mux_epoll_ctl(ep, EPOLL_CTL_ADD, fd, &ev) == 0);
    assert(mux_shutdown(fd, SHUT_WR) == 0);
    struct epoll_event got[8];
    uint32_t seen = 0;
    while (!(seen & EPOLLRDHUP)) {
        int n = mux_epoll_wait(ep, got, 8, -1);
        assert(n > 0);
        for (int i = 0; i < n; ++i) {
            assert(got[i].data.u64 == 1);
            assert(!(got[i].events & EPOLLHUP) || (got[i].events & EPOLLRDHUP));
            assert(!(got[i].events & (EPOLLRDHUP | EPOLLHUP)) || (got[i].events & EPOLLIN));
            seen |= got[i].events;
        }
    }
    assert(seen & EPOLLIN);
    assert(mux_read(fd, bytes, 2) == 1 && bytes[0] == 'B');
    assert(mux_read(fd, bytes, 1) == 0);
    assert(mux_close(ep) == 0);
    assert(mux_close(fd) == 0);
    assert(mux_close(listener) == 0);
    assert(mux_vpp_worker_fini() == 0);
    assert(mux_fini() == 0);
    alarm(0);
    return 0;
}

/* Real-library pre-attachment checks, then the labeled simulated event check;
 * no daemon or kernel-fd fallback. */
int main(int argc, char **argv)
{
    if (argc == 3 && !strcmp(argv[1], "--live")) return live(argv[2]);
    assert(argc == 1);
    assert(mux_fini() == 0);
    assert(mux_vpp_worker_fini() == 0);
    ERROR(mux_init(NULL), EINVAL);
    struct mux_initializer init = {.program = "contract", .argc = 1};
    ERROR(mux_init(&init), EOPNOTSUPP);
    struct vpp_thread_initializer worker = {.index = 0};
    ERROR(mux_thread_init(&worker), EPERM);
    ERROR(mux_socket(AF_UNIX, SOCK_STREAM, 0), EAFNOSUPPORT);
    ERROR(mux_socket(AF_INET, SOCK_DGRAM, 0), ESOCKTNOSUPPORT);
    ERROR(mux_socket(AF_INET, SOCK_STREAM, IPPROTO_UDP), EPROTONOSUPPORT);
    ERROR(mux_socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0), EPERM);
    ERROR(mux_close(0), EPERM);
    ERROR(mux_fcntl(0, F_GETFL), EPERM);
    ERROR(mux_shutdown(0, 3), EINVAL);
    ERROR(mux_shutdown(0, SHUT_WR), EPERM);
    ERROR(mux_bind(0, NULL, 0), EFAULT);
    struct sockaddr_in addr = {.sin_family = AF_INET};
    ERROR(mux_bind(0, (void *)&addr, 1), EINVAL);
    ERROR(mux_connect(0, (void *)&addr, sizeof(addr)), EPERM);
    struct sockaddr_in6 addr6 = {.sin6_family = AF_INET6, .sin6_scope_id = 1};
    ERROR(mux_bind(0, (void *)&addr6, sizeof(addr6)), EOPNOTSUPP);
    ERROR(mux_accept(0, (void *)&addr, NULL), EFAULT);
    ERROR(mux_getsockname(0, NULL, NULL), EFAULT);
    ERROR(mux_getpeername(0, NULL, NULL), EFAULT);
    ERROR(mux_remote_getsockname(1, 0, NULL, NULL), EXDEV);
    ERROR(mux_setsockopt(0, SOL_SOCKET, SO_REUSEPORT, NULL, sizeof(int)), EFAULT);
    int value = 1;
    ERROR(mux_setsockopt(0, IPPROTO_TCP, TCP_NODELAY, &value, 1), EINVAL);
    struct linger linger = {.l_onoff = 1};
    ERROR(mux_setsockopt(0, SOL_SOCKET, SO_LINGER, &linger, sizeof(linger)), EOPNOTSUPP);
    linger.l_linger = 1;
    ERROR(mux_setsockopt(0, SOL_SOCKET, SO_LINGER, &linger, sizeof(linger)), EOPNOTSUPP);
    linger.l_onoff = 0;
    ERROR(mux_setsockopt(0, SOL_SOCKET, SO_LINGER, &linger, sizeof(linger)), EPERM);
    ERROR(mux_getsockopt(0, SOL_SOCKET, SO_ERROR, &value, NULL), EFAULT);
    char byte = 0;
    ERROR(mux_read(0, &byte, (size_t)INT_MAX + 1), EINVAL);
    ERROR(mux_write(0, NULL, 1), EFAULT);
    ERROR(mux_recv(0, &byte, 1, MSG_WAITALL), EOPNOTSUPP);
    ERROR(mux_send(0, &byte, 1, MSG_MORE), EOPNOTSUPP);
    ERROR(mux_readv(0, NULL, -1), EINVAL);
    ERROR(mux_writev(0, NULL, 1), EFAULT);
    struct iovec iov[2] = {{.iov_base = &byte, .iov_len = INT_MAX}, {.iov_base = &byte, .iov_len = 1}};
    ERROR(mux_writev(0, iov, 2), EINVAL);
    ERROR(mux_sendmsg(0, NULL, 0), EFAULT);
    struct msghdr msg = {.msg_iovlen = SIZE_MAX};
    ERROR(mux_recvmsg(0, &msg, 0), EINVAL);
    ERROR(mux_sendto(0, &byte, 1, 0, (void *)&addr, sizeof(addr)), EOPNOTSUPP);
    ERROR(mux_recvfrom(0, &byte, 1, 0, (void *)&addr, NULL), EFAULT);
    ERROR(mux_epoll_create(0), EINVAL);
    ERROR(mux_epoll_create1(1), EINVAL);
    ERROR(mux_epoll_ctl(0, -1, 1, NULL), EINVAL);
    ERROR(mux_epoll_ctl(0, EPOLL_CTL_ADD, 1, NULL), EFAULT);
    ERROR(mux_epoll_wait(0, NULL, 0, 0), EINVAL);
    ERROR(mux_epoll_wait(0, NULL, 1, 0), EFAULT);
    struct epoll_event event = {.data.u64 = UINT64_MAX};
    ERROR(mux_epoll_wait(0, &event, 1, 0), EPERM);
    assert(event.data.u64 == UINT64_MAX);
    ERROR(mux_poll(NULL, 0, 0), ENOTSUP);
    ERROR(mux_select(0, NULL, NULL, NULL, NULL), ENOTSUP);
    ERROR(mux_sync(), EOPNOTSUPP);
    simulated_events();
    return 0;
}
