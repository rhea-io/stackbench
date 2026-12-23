/* Offline test of vectored writes over a simulated VCL session: a byte FIFO
 * with vppcom.c's rules for short, refused and waiting writes. VPP does not run.
 * cc -std=gnu11 -DUSE_VPP -ffunction-sections -fdata-sections \
 *   -I stacks/vpp/src -I frameworks/socket-mux/src/include \
 *   -I frameworks/libevent-mux/include -I frameworks/stack-executor/include \
 *   frameworks/{socket-mux,libevent-mux}/src/vpp.c \
 *   frameworks/libevent-mux/tests/vpp-sendmsg-simulated.c \
 *   -Wl,--gc-sections -pthread -o /tmp/vpp-sendmsg && /tmp/vpp-sendmsg
 */
#include "socket_mux.h"
#include "libevent_mux.h"
#include <vcl/vppcom.h>
#include <assert.h>
#include <limits.h>
#include <stdio.h>
#include <string.h>
#include <sys/uio.h>

#define ERROR(call, error) do { errno = 0; assert((call) == -1); assert(errno == (error)); } while (0)
enum { FD = 1, SIZE = 1 << 16, UNLIMITED = INT_MAX };
int mux_backend;

static struct {
    size_t capacity, used;
    int nonblocking;
    int memory;   /* Bytes the FIFO can still get chunks for. */
    int closed;   /* Native error of a session that is not open. */
    int shutdown; /* Our SHUT_WR: TX space stays, writes fail. */
} tx;
static unsigned char wire[SIZE]; /* All bytes queued, in order. */
static size_t queued;
static unsigned writes, events, waits;

static size_t space(void) { return tx.capacity - tx.used; }
static void drain(size_t bytes) { tx.used -= bytes < tx.used ? bytes : tx.used; }
static void reset(size_t capacity, size_t used, int nonblocking)
{
    tx = (__typeof__(tx)){.capacity = capacity, .used = used,
                          .nonblocking = nonblocking, .memory = UNLIMITED};
    queued = writes = events = waits = 0;
}
static void enqueue(const void *data, size_t len)
{
    assert(len <= space() && queued + len <= sizeof(wire));
    memcpy(wire + queued, data, len);
    queued += len;
    tx.used += len;
    tx.memory -= tx.memory == UNLIMITED ? 0 : (int)len;
}
int vppcom_app_create(const char *name) { assert(name); return 0; }
int vppcom_worker_index(void) { return 0; }
int vppcom_session_worker(uint32_t fd) { return fd >> 24; }
int vppcom_session_attr(uint32_t fd, uint32_t op, void *value, uint32_t *len)
{
    assert(fd == FD);
    if (op == VPPCOM_ATTR_GET_NWRITE) return tx.closed ? tx.closed : (int)space();
    assert(op == VPPCOM_ATTR_GET_FLAGS && *len == sizeof(int));
    *(int *)value = O_RDWR | (tx.nonblocking ? O_NONBLOCK : 0);
    return 0;
}
int vppcom_session_write(uint32_t fd, void *data, size_t len)
{
    assert(fd == FD);
    if (!len) return VPPCOM_OK;
    ++writes;
    assert(data);
    if (tx.closed) return tx.closed;
    if (tx.shutdown) return VPPCOM_EPIPE;
    if (!space()) {
        if (tx.nonblocking) return VPPCOM_EWOULDBLOCK;
        ++waits;
        drain(3);
    }
    if (len > space()) len = space();
    if (len > (size_t)tx.memory) len = tx.memory;
    ++events; /* VPP's worker handles each event before the next write. */
    if (!len) return VPPCOM_EAGAIN;
    enqueue(data, len);
    return len;
}
int vppcom_session_write_segments(uint32_t fd, vppcom_data_segment_t *ds, uint32_t count)
{
    assert(fd == FD && ds);
    if (!ds[0].len) return VPPCOM_OK;
    ++writes;
    if (tx.closed) return tx.closed;
    if (tx.shutdown) return VPPCOM_EPIPE;
    size_t len = 0;
    for (uint32_t i = 0; i < count; ++i) {
        assert(ds[i].len); /* The FIFO's copy breaks on one at a chunk's end. */
        len += ds[i].len;
    }
    if (len > space()) {
        assert(tx.nonblocking); /* VCL would wait for all of it, maybe forever. */
        return VPPCOM_EWOULDBLOCK;
    }
    if (len > (size_t)tx.memory) return VPPCOM_EAGAIN;
    for (uint32_t i = 0; i < count; ++i) enqueue(ds[i].data, ds[i].len);
    ++events;
    return len;
}

static size_t readable; /* Bytes of wire left to read, from its start. */
static unsigned reads;
int vppcom_session_recvfrom(uint32_t fd, void *data, uint32_t len, int flags, vppcom_endpt_t *ep)
{
    static size_t offset;
    assert(fd == FD && data && len && !ep);
    if (!reads++) offset = 0;
    assert(!(flags & ~MSG_DONTWAIT) && !!(flags & MSG_DONTWAIT) == (reads > 1));
    if (!readable) return VPPCOM_EWOULDBLOCK;
    if (len > readable) len = readable;
    memcpy(data, wire + offset, len);
    offset += len;
    readable -= len;
    return len;
}

static ssize_t mux_vector(int fd, const struct msghdr *msg, int flags)
{ return flags ? mux_sendmsg(fd, msg, flags) : mux_writev(fd, msg->msg_iov, msg->msg_iovlen); }
static const struct {
    const char *name;
    ssize_t (*send)(int, const struct msghdr *, int);
    int fills; /* A short count means a full FIFO, h2o's cue to wait for EPOLLOUT. */
} apis[] = {{"lem_sendmsg", lem_sendmsg, 0}, {"mux_sendmsg", mux_sendmsg, 1},
            {"mux_writev", mux_vector, 1}};
#define EACH_API(a) for (size_t a = 0; a < sizeof(apis) / sizeof(apis[0]); ++a)

static unsigned char text[SIZE];
static size_t layout(struct iovec *iov, const size_t *sizes, size_t count)
{
    size_t total = 0;
    for (size_t i = 0; i < count; ++i) {
        iov[i] = (struct iovec){sizes[i] ? text + total : NULL, sizes[i]};
        total += sizes[i];
    }
    return total;
}
/* One call takes the whole message with one write and one event. */
static void whole(const char *what, struct iovec *iov, size_t count, size_t total)
{
    EACH_API(a) {
        struct msghdr msg = {.msg_iov = iov, .msg_iovlen = count};
        reset(SIZE, 0, 1);
        ssize_t n = apis[a].send(FD, &msg, 0);
        printf("%s, %s: %zd of %zu bytes, %u writes, %u events\n",
               apis[a].name, what, n, total, writes, events);
        assert(n == (ssize_t)total && queued == total && !memcmp(wire, text, total));
        assert(writes == !!total && events == !!total);
    }
}
/* Sends as an application does: resumes after a short count, waits for VPP to
 * dequeue after EAGAIN. Every byte must arrive once and in order. */
static void resume(size_t a, const struct iovec *parts, size_t count, size_t total, size_t step)
{
    struct iovec iov[8];
    size_t first = 0, done = 0;
    memcpy(iov, parts, count * sizeof(*iov));
    while (done < total) {
        struct msghdr msg = {.msg_iov = iov + first, .msg_iovlen = count - first};
        size_t before = queued;
        errno = 0;
        ssize_t n = apis[a].send(FD, &msg, MSG_NOSIGNAL);
        if (n < 0) {
            assert(errno == EAGAIN && queued == before);
            assert(!space() || !tx.memory); /* Else no EPOLLOUT would follow. */
            tx.memory = UNLIMITED;
            drain(step);
            continue;
        }
        assert(n > 0 && queued == before + n);
        done += n;
        assert(!apis[a].fills || done == total || !space() || tx.memory != UNLIMITED);
        for (; first < count && (size_t)n >= iov[first].iov_len; ++first) n -= iov[first].iov_len;
        if (n) {
            iov[first].iov_base = (char *)iov[first].iov_base + n;
            iov[first].iov_len -= n;
        }
    }
    assert(queued == total && !memcmp(wire, text, total));
}

int main(void)
{
    struct mux_initializer init = {.program = "simulated-sendmsg"};
    assert(mux_init(&init) == 0);
    for (size_t i = 0; i < sizeof(text); ++i) text[i] = i * 31 + (i >> 8);
    struct iovec iov[IOV_MAX + 1];

    whole("no part", iov, 0, 0);
    whole("1 part", iov, 1, layout(iov, (size_t[]){40}, 1));
    whole("memcached GET, 3 parts", iov, 3, layout(iov, (size_t[]){40, 64, 2}, 3));
    whole("5 parts, 3 empty", iov, 5, layout(iov, (size_t[]){0, 24, 0, 4096, 0}, 5));
    whole("3 parts, 2 empty", iov, 3, layout(iov, (size_t[]){0, 24, 0}, 3));
    whole("3 empty parts", iov, 3, layout(iov, (size_t[]){0, 0, 0}, 3));
    size_t sizes[IOV_MAX];
    for (size_t i = 0; i < IOV_MAX; ++i) sizes[i] = i % 7 * 9;
    whole("IOV_MAX parts", iov, IOV_MAX, layout(iov, sizes, IOV_MAX));

    /* Every fill level and message size against small FIFOs, each at several
     * drain steps, also with FIFO memory for fewer bytes than its free space. */
    size_t total = layout(iov, (size_t[]){0, 5, 0, 9, 2, 0}, 6);
    EACH_API(a)
        for (size_t capacity = 1; capacity <= total + 2; ++capacity)
            for (size_t used = 0; used <= capacity; ++used)
                for (size_t step = 1; step <= capacity; step += 3)
                    for (int memory = -1; memory <= (int)total; ++memory) {
                        reset(capacity, used, 1);
                        if (memory >= 0) tx.memory = memory;
                        resume(a, iov, 6, total, step);
                    }

    EACH_API(a) {
        struct msghdr msg = {.msg_iov = iov, .msg_iovlen = 6};
        /* A message that fits exactly, and one byte more than fits. */
        reset(100, 100 - total, 1);
        assert(apis[a].send(FD, &msg, 0) == (ssize_t)total && writes == 1 && !space());
        reset(100, 101 - total, 1);
        assert(apis[a].send(FD, &msg, 0) == (apis[a].fills ? (ssize_t)total - 1 : 5));
        reset(100, 100, 1);
        ERROR(apis[a].send(FD, &msg, 0), EAGAIN);
        assert(!queued && !events);

        /* Blocking: a message above FIFO capacity makes progress. */
        reset(8, 0, 0);
        assert(apis[a].send(FD, &msg, 0) == (apis[a].fills ? 8 : 5) && !waits);
        reset(8, 8, 0);
        ssize_t n = apis[a].send(FD, &msg, 0);
        assert(n == 3 && waits == 1 && queued == 3 && !memcmp(wire, text, 3));
        reset(100, 0, 0);
        assert(apis[a].send(FD, &msg, 0) == (ssize_t)total && writes == 1 && !waits);

        reset(100, 0, 1);
        tx.shutdown = 1;
        ERROR(apis[a].send(FD, &msg, 0), EPIPE);
        const int errors[] = {VPPCOM_ECONNRESET, VPPCOM_ENOTCONN, VPPCOM_EBADFD};
        for (size_t i = 0; i < sizeof(errors) / sizeof(errors[0]); ++i) {
            tx.closed = errors[i];
            ERROR(apis[a].send(FD, &msg, 0), -errors[i]);
        }
        assert(!queued);

        /* Rejected messages queue nothing. */
        reset(100, 0, 0);
        ERROR(apis[a].send(FD, &msg, MSG_DONTWAIT), EOPNOTSUPP);
        ERROR(apis[a].send(FD, &msg, MSG_OOB), EOPNOTSUPP);
        ERROR(apis[a].send(-1, &msg, 0), EBADF);
        ERROR(apis[a].send(1 << 24 | FD, &msg, 0), EXDEV);
        iov[5] = (struct iovec){NULL, 1};
        ERROR(apis[a].send(FD, &msg, 0), EFAULT);
        iov[5] = (struct iovec){text, INT_MAX};
        ERROR(apis[a].send(FD, &msg, 0), apis[a].fills ? EINVAL : EMSGSIZE);
        iov[5] = (struct iovec){NULL, 0};
        msg.msg_iovlen = IOV_MAX + 1;
        ERROR(apis[a].send(FD, &msg, 0), apis[a].fills ? EINVAL : EMSGSIZE);
        msg.msg_iovlen = 6;
        assert(!queued && !writes);
        tx.nonblocking = 1;
        assert(apis[a].send(FD, &msg, MSG_DONTWAIT | MSG_NOSIGNAL) == (ssize_t)total && writes == 1);
    }

    /* Reads share the vector loop: one native read per part, until one is short. */
    memcpy(wire, text, sizeof(wire));
    for (size_t bytes = 0; bytes <= total + 1; ++bytes) {
        unsigned char got[32] = {0};
        struct iovec in[6] = {{NULL, 0}, {got, 5}, {NULL, 0}, {got + 5, 9}, {got + 14, 2}, {NULL, 0}};
        readable = bytes;
        reads = 0;
        errno = 0;
        ssize_t n = mux_readv(FD, in, 6);
        if (!bytes) assert(n == -1 && errno == EAGAIN && reads == 1);
        else assert(n == (ssize_t)(bytes < total ? bytes : total) && !memcmp(got, text, n));
        assert(!bytes || reads == 1u + (bytes >= 5) + (bytes >= 14));
    }
    puts("SIMULATED VCL vectored writes passed");
    return 0;
}
