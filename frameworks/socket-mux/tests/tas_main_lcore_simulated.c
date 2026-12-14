/* SIMULATED TAS init placement contract, NOT TAS or DPDK evidence. Compiles
 * the real adapter sources (src/tas.c, src/stack_exec_backend.c) against
 * doubles of tas_init and of the EAL: rte_eal_init pins its caller, the main
 * lcore, to the lowest CPU of -c, as eal.c does. Checks the caller's affinity
 * after init on its two paths:
 *   direct    mux_init, as SPDK calls it before running its main reactor on
 *             the calling thread: exactly the main lcore's CPU.
 *   executor  stack_exec_backend_init, the controller whose CPU-less workers
 *             inherit its affinity: the affinity it had before init. */
#include "../src/tas.c"
#include "../src/stack_exec_backend.c"
#include <assert.h>
#include <string.h>

/* socket_mux.c helpers used by mux_init. */
int mux_backend, backend_argc;
char **backend_argv;
int construct_argv(struct mux_initializer *initializer)
{
    static char *argv[2];
    argv[0] = initializer->program;
    backend_argv = argv;
    backend_argc = 1;
    return 0;
}

/* ---- TAS and EAL doubles -------------------------------------------------- */
static int tas_inits, eal_inits;
static unsigned main_lcore = UINT32_MAX;
static cpu_set_t eal_mask;

int tas_init(void) { ++tas_inits; return 0; }

int rte_eal_init(int argc, char **argv)
{
    ++eal_inits;
    const char *mask = NULL;
    for (int i = 0; i + 1 < argc; ++i)
        if (!strcmp(argv[i], "-c")) mask = argv[i + 1];
    assert(mask);
    char *end;
    unsigned long long bits = strtoull(mask, &end, 16);
    assert(*end == '\0' && bits);
    CPU_ZERO(&eal_mask);
    for (int cpu = 0; cpu < 64; ++cpu)
        if (bits & (1ULL << cpu)) CPU_SET(cpu, &eal_mask);
    main_lcore = (unsigned)__builtin_ctzll(bits);
    cpu_set_t main_cpu;
    CPU_ZERO(&main_cpu);
    CPU_SET(main_lcore, &main_cpu);
    assert(sched_setaffinity(0, sizeof(main_cpu), &main_cpu) == 0);
    return argc - 1;
}
unsigned int rte_get_main_lcore(void) { assert(eal_inits == 1); return main_lcore; }
rte_cpuset_t rte_lcore_cpuset(unsigned int lcore_id)
{
    assert(lcore_id == main_lcore);
    rte_cpuset_t set;
    CPU_ZERO(&set);
    CPU_SET(lcore_id, &set);
    return set;
}

/* The rest of the TAS API: never reached by init. */
#define UNREACHED(ret, name, ...) ret name(__VA_ARGS__) { abort(); }
UNREACHED(void, tas_sync, void)
UNREACHED(int, tas_import_context, void *opaque)
UNREACHED(void *, tas_export_context, void)
UNREACHED(int, tas_socket, int domain, int type, int protocol)
UNREACHED(int, tas_close, int sockfd)
UNREACHED(int, tas_shutdown, int sockfd, int how)
UNREACHED(int, tas_bind, int sockfd, const struct sockaddr *addr, socklen_t addrlen)
UNREACHED(int, tas_connect, int sockfd, const struct sockaddr *addr, socklen_t addrlen)
UNREACHED(int, tas_listen, int sockfd, int backlog)
UNREACHED(int, tas_accept, int sockfd, struct sockaddr *addr, socklen_t *addrlen)
UNREACHED(int, tas_vfcntl, int sockfd, int cmd, va_list args)
UNREACHED(int, tas_getsockopt, int sockfd, int level, int optname, void *optval, socklen_t *optlen)
UNREACHED(int, tas_setsockopt, int sockfd, int level, int optname, const void *optval,
          socklen_t optlen)
UNREACHED(int, tas_getsockname, int sockfd, struct sockaddr *addr, socklen_t *addrlen)
UNREACHED(int, tas_getpeername, int sockfd, struct sockaddr *addr, socklen_t *addrlen)
UNREACHED(ssize_t, tas_read, int fd, void *buf, size_t count)
UNREACHED(ssize_t, tas_recv, int sockfd, void *buf, size_t len, int flags)
UNREACHED(ssize_t, tas_recvfrom, int sockfd, void *buf, size_t len, int flags,
          struct sockaddr *src_addr, socklen_t *addrlen)
UNREACHED(ssize_t, tas_recvmsg, int sockfd, struct msghdr *msg, int flags)
UNREACHED(ssize_t, tas_readv, int sockfd, const struct iovec *iov, int iovcnt)
UNREACHED(ssize_t, tas_write, int fd, const void *buf, size_t count)
UNREACHED(ssize_t, tas_send, int sockfd, const void *buf, size_t len, int flags)
UNREACHED(ssize_t, tas_sendto, int sockfd, const void *buf, size_t len, int flags,
          const struct sockaddr *dest_addr, socklen_t addrlen)
UNREACHED(ssize_t, tas_sendmsg, int sockfd, const struct msghdr *msg, int flags)
UNREACHED(ssize_t, tas_writev, int sockfd, const struct iovec *iov, int iovcnt)
UNREACHED(int, tas_epoll_create, int size)
UNREACHED(int, tas_epoll_create1, int flags)
UNREACHED(int, tas_epoll_ctl, int epfd, int op, int fd, struct epoll_event *event)
UNREACHED(int, tas_epoll_wait, int epfd, struct epoll_event *events, int maxevents, int timeout)

/* ---- cases ------------------------------------------------------------------ */
static void affinity(cpu_set_t *set) { assert(sched_getaffinity(0, sizeof(*set), set) == 0); }

int main(int argc, char **argv)
{
    if (argc != 2 || (strcmp(argv[1], "direct") && strcmp(argv[1], "executor"))) {
        fprintf(stderr, "usage: %s direct|executor\n", argv[0]);
        return 2;
    }
    cpu_set_t before, after, expected;
    affinity(&before);
    /* With one CPU the main lcore's CPU and the whole mask are the same set. */
    if (CPU_COUNT(&before) < 2) {
        fprintf(stderr, "needs an affinity of at least 2 CPUs, has %d\n", CPU_COUNT(&before));
        return 1;
    }
    /* mux_init's -c: the caller's CPUs but CPU 0. */
    CPU_ZERO(&expected);
    for (int cpu = 1; cpu < 64; ++cpu)
        if (CPU_ISSET(cpu, &before)) CPU_SET(cpu, &expected);

    if (!strcmp(argv[1], "direct")) {
        struct mux_initializer init = {.program = "spdk-nvmf"};
        assert(mux_init(&init) >= 0);
        affinity(&after);
        assert(CPU_EQUAL(&eal_mask, &expected));
        CPU_ZERO(&expected);
        CPU_SET(main_lcore, &expected);
        assert(CPU_COUNT(&after) == 1 && CPU_EQUAL(&after, &expected));
    } else {
        assert(stack_exec_backend_init("mtd", 0, NULL) >= 0);
        affinity(&after);
        assert(CPU_EQUAL(&eal_mask, &expected));
        assert(CPU_EQUAL(&after, &before));
    }
    assert(tas_inits == 1 && eal_inits == 1 && mux_backend == MUX_BACKEND_TAS);
    printf("SIMULATED: tas %s init placement passed (main lcore %u)\n", argv[1], main_lcore);
    return 0;
}
