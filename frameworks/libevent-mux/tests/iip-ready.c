/* The ready list of src/iip.c: a dispatch reports the ready connections in the
 * order in which they became ready, whatever left the list in between. The
 * adapter and iip are the real source; DPDK is not linked. Its few doubles here
 * have no port, so a dispatch polls nothing, and the test sets a connection's
 * state as iip's callbacks do. iip-ready.py builds and runs it. */
#include ADAPTER
#undef NDEBUG
#include <assert.h>

RTE_DEFINE_PER_LCORE(unsigned, _lcore_id) = 0;
uint64_t rte_eth_find_next_owned_by(uint16_t port, const uint64_t owner)
{ (void)port; (void)owner; return RTE_MAX_ETHPORTS; }
int stack_worker_listen_epoll(struct stack_worker *worker, int fd, int epoll)
{ (void)worker; (void)fd; (void)epoll; return 0; }

enum { FDS = 12, BASES = 2 };
struct event { int fd; short events; };
struct list { struct event e[FDS]; int n; };
static struct list active[BASES];
static struct event_base bases[BASES];
static struct iip_tcp_conn conns[LEM_SLOTS];
static struct workspace workspace;
void evmap_io_active_(struct event_base *base, evutil_socket_t fd, short events)
{
    struct list *l = &active[base - bases];
    assert(l->n < FDS);
    l->e[l->n++] = (struct event){fd, events};
}

static int open_connection(void)
{
    int fd = lem_socket(AF_INET, SOCK_STREAM, 0);
    assert(fd >= 0);
    struct handle *h = lookup(fd);
    h->kind = CONNECTION;
    h->conn = &conns[fd];
    h->conn->state = __IIP_TCP_STATE_ESTABLISHED;
    return fd;
}
static void close_connection(int fd)
{
    lookup(fd)->conn = NULL; /* iip has let go of it: the slot is free at once. */
    assert(!lem_close(fd));
}
static void set_eof(int fd, bool eof) { struct handle *h = lookup(fd); h->eof = eof; ready(h); }
static void set_full(int fd, bool full)
{ struct handle *h = lookup(fd); h->tx_pending = full ? LEM_TX_LIMIT : 0; ready(h); }
static void dispatch(int b)
{
    struct timeval now = {0, 0};
    active[b].n = 0;
    assert(!lem_backend_dispatch(&bases[b], &now));
}
static void start(void)
{
    current = calloc(1, sizeof(*current));
    assert(current);
    current->engine.workspace = &workspace;
    current->engine.lcore_id = rte_lcore_id();
    for (int i = 0; i < LEM_SLOTS; ++i) current->handles[i].next_free = i + 1;
    current->handles[LEM_SLOTS - 1].next_free = -1;
    for (int b = 0; b < BASES; ++b) assert((bases[b].evbase = lem_backend_init(&bases[b])));
}
static void stop(void)
{
    for (int b = 0; b < BASES; ++b) lem_backend_dealloc(&bases[b]);
    free(current);
    current = NULL;
}
#define EXPECT(b, ...) do { \
    const int want[] = {__VA_ARGS__}; \
    dispatch(b); \
    assert(active[b].n == (int)(sizeof(want) / sizeof(*want))); \
    for (int k = 0; k < active[b].n; ++k) assert(active[b].e[k].fd == want[k]); \
} while (0)
#define EXPECT_NONE(b) do { dispatch(b); assert(!active[b].n); } while (0)

static void first_come_first_served(void)
{
    start();
    int fd[5];
    for (int i = 0; i < 5; ++i) {
        fd[i] = open_connection();
        assert(!lem_backend_add(&bases[0], fd[i], 0, EV_READ, NULL));
    }
    EXPECT_NONE(0);
    const int order[] = {3, 0, 4, 1, 2};
    for (int i = 0; i < 5; ++i) set_eof(fd[order[i]], true);
    for (int i = 0; i < 2; ++i) EXPECT(0, fd[3], fd[0], fd[4], fd[1], fd[2]);
    set_eof(fd[4], true); /* Ready already: more of the same keeps its place. */
    EXPECT(0, fd[3], fd[0], fd[4], fd[1], fd[2]);
    set_eof(fd[0], false); /* Served, then ready again: behind the others. */
    set_eof(fd[0], true);
    EXPECT(0, fd[3], fd[4], fd[1], fd[2], fd[0]);
    stop();
}
/* way: what takes a connection off the list. */
static void unlink_one(int at, int way)
{
    start();
    int fd[4];
    for (int i = 0; i < 4; ++i) {
        fd[i] = open_connection();
        assert(!lem_backend_add(&bases[0], fd[i], 0, EV_READ, NULL));
        if (i < 3) set_eof(fd[i], true);
    }
    switch (way) {
    case 0: set_eof(fd[at], false); break;
    case 1: assert(!lem_backend_del(&bases[0], fd[at], EV_READ, EV_READ, NULL)); break;
    case 2: close_connection(fd[at]); break;
    default: lookup(fd[at])->eof = false; /* Nobody said so: the dispatch finds out. */
    }
    int a = fd[at == 0], b = fd[at == 2 ? 1 : 2];
    if (way == 3) EXPECT(0, a, b);
    set_eof(fd[3], true); /* The tail is right: this one comes last. */
    EXPECT(0, a, b, fd[3]);
    set_eof(b, false);
    set_eof(fd[3], false);
    EXPECT(0, a);
    set_eof(a, false); /* Empty, and used again from there. */
    EXPECT_NONE(0);
    set_eof(b, true);
    set_eof(a, true);
    EXPECT(0, b, a);
    stop();
}

/* Random calls against an array that is kept in the order of arrival. */
static struct list wants[BASES], model[BASES];
static int find(struct list *l, int fd)
{
    int i = 0;
    while (i < l->n && l->e[i].fd != fd) ++i;
    return i;
}
static void erase(struct list *l, int i)
{ memmove(&l->e[i], &l->e[i + 1], (size_t)(--l->n - i) * sizeof(l->e[0])); }
static void follow(int fd, short holds)
{
    for (int b = 0; b < BASES; ++b) {
        int w = find(&wants[b], fd), m = find(&model[b], fd);
        short events = w < wants[b].n ? holds & wants[b].e[w].events : 0;
        if (!events) { if (m < model[b].n) erase(&model[b], m); continue; }
        if (m == model[b].n) model[b].n++;
        model[b].e[m] = (struct event){fd, events};
    }
}
static long random_calls(unsigned seed)
{
    long reported = 0;
    srandom(seed);
    start();
    memset(wants, 0, sizeof(wants));
    memset(model, 0, sizeof(model));
    int fds[FDS];
    bool eof[FDS] = {false}, full[FDS] = {false};
    for (int i = 0; i < FDS; ++i) fds[i] = open_connection();
    for (int step = 0; step < 5000; ++step) {
        int i = (int)(random() % FDS), b = (int)(random() % BASES), fd = fds[i];
        short events = (short)((random() & 1 ? EV_READ : 0) | (random() & 1 ? EV_WRITE : 0));
        int w = find(&wants[b], fd);
        switch (random() % 16) {
        case 0: case 1: case 2: case 3: set_eof(fd, eof[i] = !eof[i]); break;
        case 4: case 5: case 6: set_full(fd, full[i] = !full[i]); break;
        case 7: case 8: case 9:
            if (!events) break;
            assert(!lem_backend_add(&bases[b], fd, 0, events, NULL));
            if (w == wants[b].n) wants[b].e[wants[b].n++] = (struct event){fd, 0};
            wants[b].e[w].events |= events;
            break;
        case 10: case 11:
            assert(!lem_backend_del(&bases[b], fd, 0, events, NULL));
            if (w < wants[b].n && !(wants[b].e[w].events &= (short)~events)) erase(&wants[b], w);
            break;
        case 12:
            close_connection(fd);
            for (int k = 0; k < BASES; ++k) {
                int at = find(&wants[k], fd);
                if (at < wants[k].n) erase(&wants[k], at);
            }
            follow(fd, 0);
            fd = fds[i] = open_connection();
            eof[i] = full[i] = false;
            break;
        case 13:
            if (random() % 20) break;
            lem_backend_dealloc(&bases[b]);
            assert((bases[b].evbase = lem_backend_init(&bases[b])));
            wants[b].n = model[b].n = 0;
            break;
        default: break;
        }
        follow(fd, (short)((eof[i] ? EV_READ : 0) | (full[i] ? 0 : EV_WRITE)));
        dispatch(b);
        assert(active[b].n == model[b].n);
        for (int k = 0; k < model[b].n; ++k)
            assert(active[b].e[k].fd == model[b].e[k].fd && active[b].e[k].events == model[b].e[k].events);
        reported += active[b].n;
    }
    stop();
    return reported;
}

int main(int argc, char **argv)
{
    setvbuf(stdout, NULL, _IOLBF, 0);
    unsigned seeds = argc > 1 ? (unsigned)strtoul(argv[1], NULL, 0) : 200;
    first_come_first_served();
    puts("first_come_first_served: pass");
    static const char *const places[] = {"head", "middle", "tail"};
    static const char *const ways[] = {"drained", "deleted", "closed", "found by the dispatch"};
    for (int at = 0; at < 3; ++at) for (int way = 0; way < 4; ++way) {
        unlink_one(at, way);
        printf("unlink_one, %s, %s: pass\n", places[at], ways[way]);
    }
    long reported = 0;
    for (unsigned seed = 1; seed <= seeds; ++seed) reported += random_calls(seed);
    printf("random_calls: pass, %u seeds, %ld events\n", seeds, reported);
    assert(!seeds || reported);
}
