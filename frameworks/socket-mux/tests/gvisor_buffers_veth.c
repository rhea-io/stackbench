/* What a connection of the gvisor adapter holds while the other side doesn't
 * read: this process against the kernel's TCP at the other end of a veth pair.
 * gvisor-poll-veth.sh makes the pair and starts it:
 *
 *     gvisor_buffers_veth SNDBUF RCVBUF REQUEST
 *
 * An accepted connection must report SO_SNDBUF SNDBUF and SO_RCVBUF RCVBUF. The
 * owner then writes until the netstack takes no more: SNDBUF bytes must be in the
 * send buffer beyond what the peer's kernel took. The peer reads them, and sends
 * until the owner's window is closed: half of RCVBUF. REQUEST, unless it is 0, is
 * asked for as SPDK does (benchmarks/spdk/src/userspace_tcp/userspace_tcp.c): both
 * ways on the listener, for receiving once more on the connection. */
#include <socket_mux.h>

#include <arpa/inet.h>
#include <fcntl.h>
#include <linux/sockios.h>
#include <netinet/in.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define SERVER "10.0.0.1"
#define PORT 5001
#define PERIOD 251
#define BLOCK (PERIOD * 1024)
/* The peer's own receive buffer, small beside the owner's send buffer. */
#define PEER_BUFFER (64 << 10)
/* A buffer is full once nothing moved for longer than a retransmission takes. */
#define QUIET_US 1.5e6
/* The scale of a 64 MiB buffer's window is 2 KiB, and the last segment may not fit. */
#define WINDOW_SLACK (64 << 10)
#define WATCHDOG_SECONDS 120

#define CHECK(cond)                                                            \
    do {                                                                       \
        if (!(cond)) {                                                         \
            fprintf(stderr, "%s:%d: %s failed (errno %d: %s)\n", __FILE__,     \
                    __LINE__, #cond, errno, strerror(errno));                  \
            exit(EXIT_FAILURE);                                                \
        }                                                                      \
    } while (0)

enum { STARTING, LISTENING, WRITTEN, READ, SENT };
struct shared {
    atomic_int stage;
    atomic_long unread;  /* what the peer's kernel holds of the owner's bytes */
    long written, taken, sent;
};

/* The byte at offset i of either stream is i % PERIOD. */
static char pattern[BLOCK + PERIOD], buffer[BLOCK];

static void watchdog(int signal)
{
    (void)signal;
    static const char message[] = "gvisor_buffers_veth: timed out (a hang)\n";
    (void)!write(STDERR_FILENO, message, sizeof message - 1);
    _exit(EXIT_FAILURE);
}

static double now_us(void)
{
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return (double)t.tv_sec * 1e6 + (double)t.tv_nsec / 1e3;
}

static struct sockaddr_in address(void)
{
    struct sockaddr_in a = {.sin_family = AF_INET, .sin_port = htons(PORT)};
    CHECK(inet_pton(AF_INET, SERVER, &a.sin_addr) == 1);
    return a;
}

/* The client, on the kernel's TCP: libc's calls alone, none of the netstack's. */
static void peer(struct shared *shared)
{
    while (atomic_load(&shared->stage) < LISTENING) usleep(1000);
    int fd = socket(AF_INET, SOCK_STREAM, 0), size = PEER_BUFFER;
    struct sockaddr_in a = address();
    CHECK(fd >= 0 && setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &size, sizeof size) == 0);
    CHECK(connect(fd, (struct sockaddr *)&a, sizeof a) == 0);
    while (atomic_load(&shared->stage) < WRITTEN) {
        int unread;
        CHECK(ioctl(fd, SIOCINQ, &unread) == 0);
        atomic_store(&shared->unread, unread);
        usleep(1000);
    }
    for (long i = 0; i < shared->written;) {
        ssize_t n = recv(fd, buffer, sizeof buffer, 0);
        CHECK(n > 0 && !memcmp(buffer, pattern + i % PERIOD, (size_t)n));
        i += n;
    }
    atomic_store(&shared->stage, READ);

    long sent = 0, taken = 0;
    for (double last = now_us(); now_us() - last < QUIET_US;) {
        ssize_t n = send(fd, pattern + sent % PERIOD, BLOCK, MSG_NOSIGNAL | MSG_DONTWAIT);
        CHECK(n > 0 || errno == EAGAIN);
        if (n > 0) sent += n;
        int unacknowledged;
        CHECK(ioctl(fd, SIOCOUTQ, &unacknowledged) == 0);
        if (n > 0 || sent - unacknowledged != taken) last = now_us();
        else usleep(1000);
        taken = sent - unacknowledged;
    }
    shared->sent = sent;
    shared->taken = taken;
    atomic_store(&shared->stage, SENT);
    /* the owner's close, after it has read everything */
    CHECK(recv(fd, buffer, 1, 0) == 0 && close(fd) == 0);
    exit(EXIT_SUCCESS);
}

static int option(int fd, int name)
{
    int value = -1;
    socklen_t length = sizeof value;
    CHECK(mux_getsockopt(fd, SOL_SOCKET, name, &value, &length) == 0);
    return value;
}

static void request(int fd, int name, int size)
{
    CHECK(!size || mux_setsockopt(fd, SOL_SOCKET, name, &size, sizeof size) == 0);
}

int main(int argc, char **argv)
{
    CHECK(argc == 4);
    long sndbuf = atol(argv[1]), rcvbuf = atol(argv[2]);
    int size = atoi(argv[3]);
    for (int i = 0; i < BLOCK + PERIOD; ++i) pattern[i] = (char)(i % PERIOD);
    CHECK(signal(SIGALRM, watchdog) != SIG_ERR);
    alarm(WATCHDOG_SECONDS);
    struct shared *shared = mmap(NULL, sizeof *shared, PROT_READ | PROT_WRITE,
                                 MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    CHECK(shared != MAP_FAILED);
    pid_t child = fork();
    CHECK(child >= 0);
    if (child == 0) {
        CHECK(prctl(PR_SET_PDEATHSIG, SIGKILL) == 0);
        peer(shared);
    }

    struct mux_initializer init = {.program = argv[0]};
    CHECK(mux_init(&init) == 0);
    struct gvisor_thread_initializer thread = {.index = 0};
    CHECK(mux_thread_init(&thread) == 0);
    int ep = mux_epoll_create1(0), listener = mux_socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in a = address();
    CHECK(ep >= 0 && listener >= 0);
    request(listener, SO_RCVBUF, size);
    request(listener, SO_SNDBUF, size);
    CHECK(mux_bind(listener, (struct sockaddr *)&a, sizeof a) == 0);
    CHECK(mux_listen(listener, 8) == 0);
    atomic_store(&shared->stage, LISTENING);
    int fd = mux_accept(listener, NULL, NULL);
    CHECK(fd >= 0 && mux_fcntl(fd, F_SETFL, O_NONBLOCK) == 0);
    request(fd, SO_RCVBUF, size);
    CHECK(option(fd, SO_SNDBUF) == sndbuf && option(fd, SO_RCVBUF) == rcvbuf);

    /* An empty poll lets the netstack run (src/gvisor.c polled()). */
    struct epoll_event event;
    long written = 0;
    for (double last = now_us(); now_us() - last < QUIET_US;) {
        ssize_t n = mux_write(fd, pattern + written % PERIOD, BLOCK);
        CHECK(n > 0 || errno == EAGAIN);
        if (n > 0) {
            written += n;
            last = now_us();
        }
        CHECK(mux_epoll_wait(ep, &event, 1, 0) == 0);
    }
    long held = written - atomic_load(&shared->unread);
    printf("gvisor buffers: SO_SNDBUF %ld holds %ld bytes beyond the peer's %ld\n", sndbuf, held, written - held);
    CHECK(held == sndbuf && option(fd, SO_SNDBUF) == sndbuf);
    shared->written = written;
    atomic_store(&shared->stage, WRITTEN);

    while (atomic_load(&shared->stage) < SENT) CHECK(mux_epoll_wait(ep, &event, 1, 0) == 0);
    printf("gvisor buffers: SO_RCVBUF %ld holds %ld unread bytes\n", rcvbuf, shared->taken);
    CHECK(shared->taken <= rcvbuf / 2 && shared->taken > rcvbuf / 2 - WINDOW_SLACK);
    for (long i = 0; i < shared->sent;) {
        ssize_t n = mux_read(fd, buffer, sizeof buffer);
        if (n < 0) {
            CHECK(errno == EAGAIN && mux_epoll_wait(ep, &event, 1, 0) == 0);
            continue;
        }
        CHECK(n > 0 && !memcmp(buffer, pattern + i % PERIOD, (size_t)n));
        i += n;
    }

    CHECK(mux_close(fd) == 0);
    int status;
    CHECK(waitpid(child, &status, 0) == child);
    CHECK(WIFEXITED(status) && WEXITSTATUS(status) == EXIT_SUCCESS);
    CHECK(mux_close(listener) == 0 && mux_close(ep) == 0);
    CHECK(mux_gvisor_worker_fini() == 0 && mux_fini() == 0);
    puts("PASS: each buffer holds what it says");
    return EXIT_SUCCESS;
}
