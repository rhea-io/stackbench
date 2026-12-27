/* gVisor's netstack under an owner that polls with timeout 0 and never waits,
 * as SPDK's reactor does (benchmarks/spdk/src/userspace_tcp/userspace_tcp.c
 * utcp_poller_poll()): this process, on one CPU with GOMAXPROCS=1, against the
 * kernel's TCP at the other end of a veth pair, on another CPU.
 * gvisor-poll-veth.sh makes the pair and starts it:
 *
 *     gvisor_poll_veth PEER_CPU
 *
 * The owner answers PINGS requests one at a time. Each needs the netstack's
 * goroutines twice, to receive it and to send the answer. An owner that keeps
 * Go's one P gives it up only to sysmon, which takes it from a thread that keeps
 * calling after 10 ms (runtime/proc.go retake(), forcePreemptNS), so the median
 * round trip is over 10 ms then; LIMIT_US is half of that.
 * It also prints what a poll costs, empty and with an event. At the end the peer
 * resets the connection, which the adapter must report as its error. */
#include <socket_mux.h>

#include <arpa/inet.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define SERVER "10.0.0.1"
#define PORT 5000
#define PINGS 200
#define SIZE 64
#define POLLS 20000
#define LIMIT_US 5000.0
#define WATCHDOG_SECONDS 60

#define CHECK(cond)                                                            \
    do {                                                                       \
        if (!(cond)) {                                                         \
            fprintf(stderr, "%s:%d: %s failed (errno %d: %s)\n", __FILE__,     \
                    __LINE__, #cond, errno, strerror(errno));                  \
            exit(EXIT_FAILURE);                                                \
        }                                                                      \
    } while (0)

enum { STARTING, LISTENING, PINGED, POLLED };
struct shared {
    atomic_int stage;
    double median_us, slowest_us;
};

static void watchdog(int signal)
{
    (void)signal;
    static const char message[] = "gvisor_poll_veth: timed out (a hang)\n";
    (void)!write(STDERR_FILENO, message, sizeof message - 1);
    _exit(EXIT_FAILURE);
}

static double now_us(void)
{
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return (double)t.tv_sec * 1e6 + (double)t.tv_nsec / 1e3;
}

static int ascending(const void *a, const void *b)
{
    double x = *(const double *)a, y = *(const double *)b;
    return (x > y) - (x < y);
}

static struct sockaddr_in address(void)
{
    struct sockaddr_in a = {.sin_family = AF_INET, .sin_port = htons(PORT)};
    CHECK(inet_pton(AF_INET, SERVER, &a.sin_addr) == 1);
    return a;
}

/* The client, on the kernel's TCP: libc's calls alone, none of the netstack's. */
static void peer(struct shared *shared, int cpu)
{
    cpu_set_t set;
    CPU_ZERO(&set);
    CPU_SET(cpu, &set);
    CHECK(sched_setaffinity(0, sizeof set, &set) == 0);
    while (atomic_load(&shared->stage) < LISTENING) usleep(1000);

    int fd = socket(AF_INET, SOCK_STREAM, 0), one = 1;
    struct sockaddr_in a = address();
    CHECK(fd >= 0 && connect(fd, (struct sockaddr *)&a, sizeof a) == 0);
    CHECK(setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof one) == 0);
    static double trips[PINGS];
    for (int i = 0; i < PINGS; ++i) {
        char out[SIZE], in[SIZE];
        memset(out, i, sizeof out);
        double start = now_us();
        CHECK(send(fd, out, sizeof out, MSG_NOSIGNAL) == SIZE);
        CHECK(recv(fd, in, sizeof in, MSG_WAITALL) == SIZE);
        trips[i] = now_us() - start;
        CHECK(!memcmp(in, out, sizeof in));
    }
    qsort(trips, PINGS, sizeof *trips, ascending);
    shared->median_us = trips[PINGS / 2];
    shared->slowest_us = trips[PINGS - 1];
    atomic_store(&shared->stage, PINGED);
    /* A request that the owner leaves unread, so that every poll reports it. */
    CHECK(send(fd, "x", 1, MSG_NOSIGNAL) == 1);
    while (atomic_load(&shared->stage) < POLLED) usleep(1000);
    struct linger reset = {.l_onoff = 1};
    CHECK(setsockopt(fd, SOL_SOCKET, SO_LINGER, &reset, sizeof reset) == 0 && close(fd) == 0);
    exit(EXIT_SUCCESS);
}

/* Microseconds per timeout-0 poll that returns `events` events. */
static double poll_cost(int ep, int events)
{
    struct epoll_event event;
    double start = now_us();
    for (int i = 0; i < POLLS; ++i)
        CHECK(mux_epoll_wait(ep, &event, 1, 0) == events);
    return (now_us() - start) / POLLS;
}

static void answer(int fd)
{
    char buffer[SIZE];
    ssize_t n = mux_read(fd, buffer, sizeof buffer);
    if (n < 0) {
        CHECK(errno == EAGAIN);
        return;
    }
    /* One segment holds a request, and the send buffer an answer. */
    CHECK(n == SIZE && mux_write(fd, buffer, SIZE) == SIZE);
}

int main(int argc, char **argv)
{
    CHECK(argc == 2);
    const char *procs = getenv("GOMAXPROCS");
    cpu_set_t set;
    CHECK(sched_getaffinity(0, sizeof set, &set) == 0);
    CHECK(CPU_COUNT(&set) == 1 && procs && !strcmp(procs, "1"));
    CHECK(signal(SIGALRM, watchdog) != SIG_ERR);
    alarm(WATCHDOG_SECONDS);
    struct shared *shared = mmap(NULL, sizeof *shared, PROT_READ | PROT_WRITE,
                                 MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    CHECK(shared != MAP_FAILED);
    pid_t child = fork();
    CHECK(child >= 0);
    if (child == 0) {
        CHECK(prctl(PR_SET_PDEATHSIG, SIGKILL) == 0);
        peer(shared, atoi(argv[1]));
    }

    struct mux_initializer init = {.program = argv[0]};
    CHECK(mux_init(&init) == 0);
    struct gvisor_thread_initializer thread = {.index = 0};
    CHECK(mux_thread_init(&thread) == 0);
    int ep = mux_epoll_create1(0), listener = mux_socket(AF_INET, SOCK_STREAM, 0), one = 1;
    struct sockaddr_in a = address();
    CHECK(ep >= 0 && listener >= 0);
    CHECK(mux_bind(listener, (struct sockaddr *)&a, sizeof a) == 0);
    CHECK(mux_listen(listener, 8) == 0);
    struct epoll_event event = {.events = EPOLLIN, .data.fd = listener};
    CHECK(mux_epoll_ctl(ep, EPOLL_CTL_ADD, listener, &event) == 0);
    double empty = poll_cost(ep, 0);
    atomic_store(&shared->stage, LISTENING);

    int fd = -1;
    while (atomic_load(&shared->stage) < PINGED) {
        int n = mux_epoll_wait(ep, &event, 1, 0);
        CHECK(n >= 0);
        if (n == 0) continue;
        if (event.data.fd != listener) {
            /* the unread byte, where the peer was quicker than this loop's condition */
            if (atomic_load(&shared->stage) < PINGED) answer(event.data.fd);
            continue;
        }
        CHECK(fd < 0 && (fd = mux_accept(listener, NULL, NULL)) >= 0);
        CHECK(mux_fcntl(fd, F_SETFL, O_NONBLOCK) == 0);
        CHECK(mux_setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof one) == 0);
        event = (struct epoll_event){.events = EPOLLIN, .data.fd = fd};
        CHECK(mux_epoll_ctl(ep, EPOLL_CTL_ADD, fd, &event) == 0);
    }
    while (mux_epoll_wait(ep, &event, 1, 0) == 0) {}
    double ready = poll_cost(ep, 1);
    CHECK(mux_socket_process_error(fd) == 0);
    atomic_store(&shared->stage, POLLED);
    do CHECK(mux_epoll_wait(ep, &event, 1, 0) >= 0);
    while (!(event.events & EPOLLERR));
    CHECK(mux_socket_process_error(fd) == -1 && mux_errno() == ECONNRESET);

    int status;
    CHECK(waitpid(child, &status, 0) == child);
    CHECK(WIFEXITED(status) && WEXITSTATUS(status) == EXIT_SUCCESS);
    CHECK(mux_close(fd) == 0 && mux_close(listener) == 0 && mux_close(ep) == 0);
    CHECK(mux_gvisor_worker_fini() == 0 && mux_fini() == 0);
    printf("gvisor poll: %d round trips, median %.0f us, slowest %.0f us; an empty poll %.2f us, one with an event %.2f us\n",
           PINGS, shared->median_us, shared->slowest_us, empty, ready);
    if (shared->median_us >= LIMIT_US) {
        fprintf(stderr, "FAIL: median round trip %.0f us, not under %.0f us: the owner's polls keep the netstack from running\n",
                shared->median_us, LIMIT_US);
        return EXIT_FAILURE;
    }
    puts("PASS: the netstack runs between an owner's empty polls");
    return EXIT_SUCCESS;
}
