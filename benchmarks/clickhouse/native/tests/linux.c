#define _GNU_SOURCE
#include "owner.h"
#include <assert.h>
#include <errno.h>
#include <netinet/in.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <unistd.h>
#include <time.h>
#include <signal.h>

static void *blocked_read(void *arg)
{
    char byte;
    assert(ch_conn_recv(arg, &byte, 1, 0, -1) == -ECANCELED);
    return NULL;
}
static double seconds(void)
{
    struct timespec t; clock_gettime(CLOCK_MONOTONIC, &t);
    return t.tv_sec + t.tv_nsec / 1e9;
}
static int compare_double(const void *a, const void *b)
{
    double x = *(const double *)a, y = *(const double *)b;
    return (x > y) - (x < y);
}
static void dispatch_measure(struct ch_conn *c, int peer, unsigned workers, int wait_ms)
{
    enum { SAMPLES = 1000 };
    double samples[SAMPLES], direct[SAMPLES];
    struct timespec before, after;
    clock_gettime(CLOCK_PROCESS_CPUTIME_ID, &before);
    for (unsigned i = 0; i < SAMPLES; ++i) {
        int value; socklen_t length = sizeof(value);
        double start = seconds();
        assert(ch_conn_getsockopt(c, SOL_SOCKET, SO_SNDBUF, &value, &length) == 0);
        samples[i] = (seconds() - start) * 1e6;
        start = seconds(); length = sizeof(value);
        assert(getsockopt(peer, SOL_SOCKET, SO_SNDBUF, &value, &length) == 0);
        direct[i] = (seconds() - start) * 1e6;
    }
    clock_gettime(CLOCK_PROCESS_CPUTIME_ID, &after);
    double cpu_us = ((after.tv_sec - before.tv_sec) * 1e9 + after.tv_nsec - before.tv_nsec) / 1000.0 / SAMPLES;
    qsort(samples, SAMPLES, sizeof(double), compare_double);
    qsort(direct, SAMPLES, sizeof(double), compare_double);
    printf("MEASURE owners=%u operation=getsockopt samples=%u owner_queue_futex_p50_us=%.3f owner_queue_futex_p95_us=%.3f direct_linux_p50_us=%.3f process_cpu_us_per_pair=%.3f wait_ms=%d\n",
           workers, SAMPLES, samples[SAMPLES / 2], samples[SAMPLES * 95 / 100], direct[SAMPLES / 2], cpu_us, wait_ms);
}
static int entry(int argc, char **argv)
{
    unsigned workers = argc > 1 ? (unsigned)atoi(argv[1]) : 2;
    struct ch_net_config cfg = { .workers = workers, .max_connections = 256,
        .backlog = 256, .cpu_base = -1, .wait_ms = argc > 2 ? atoi(argv[2]) : 0,
        .address_length = sizeof(struct sockaddr_in) };
    struct sockaddr_in *addr = (void *)&cfg.address;
    *addr = (struct sockaddr_in){ .sin_family = AF_INET, .sin_port = htons(19472), .sin_addr.s_addr = htonl(INADDR_LOOPBACK) };
    struct ch_net *net;
    assert(ch_net_create(&net, &cfg) == 0);
    struct ch_net *bad;
    struct ch_net_config badcfg = cfg; badcfg.address.ss_family = AF_UNSPEC;
    assert(ch_net_create(&bad, &badcfg) < 0 && !bad);
    int occupied = socket(AF_INET, SOCK_STREAM, 0); assert(occupied >= 0);
    badcfg = cfg;
    ((struct sockaddr_in *)&badcfg.address)->sin_port = htons(19473);
    assert(bind(occupied, (void *)&badcfg.address, badcfg.address_length) == 0);
    assert(listen(occupied, 16) == 0);
    for (unsigned i = 0; i < 2; ++i) assert(ch_net_create(&bad, &badcfg) == -EADDRINUSE && !bad);
    close(occupied);
    unsigned seen = 0;
    double start = seconds();
    for (unsigned round = 0; round < 4; ++round) {
        enum { COUNT = 80 };
        int peers[COUNT]; struct ch_conn *conns[COUNT];
        for (unsigned i = 0; i < COUNT; ++i) {
            peers[i] = socket(AF_INET, SOCK_STREAM, 0); assert(peers[i] >= 0);
            assert(connect(peers[i], (void *)addr, sizeof(*addr)) == 0);
            assert(send(peers[i], &i, sizeof(i), MSG_NOSIGNAL) == sizeof(i));
        }
        for (unsigned i = 0; i < COUNT; ++i) {
            struct ch_conn_info info;
            assert(ch_net_accept(net, &conns[i], &info, 5000) == 0);
            seen |= 1u << info.owner;
            assert(info.native_fd >= 0 && info.owner < workers);
            assert(ch_conn_poll(conns[i], EPOLLIN, 1000) & EPOLLIN);
            assert(ch_conn_poll(conns[i], EPOLLIN, 0) & EPOLLIN);
            unsigned value;
            assert(ch_conn_recv(conns[i], &value, sizeof(value), 0, 1000) == sizeof(value));
            assert(value < COUNT);
            /* Accepted order differs from connect order. */
            int peer = peers[value];
            assert(ch_conn_recv(conns[i], &value, 1, 0, 2) == -EAGAIN);
            assert(ch_conn_poll(conns[i], EPOLLIN, 0) == 0);
            assert(ch_conn_send(conns[i], "hello", 5, MSG_NOSIGNAL, 1000) == 5);
            char result[5]; assert(recv(peer, result, 5, MSG_WAITALL) == 5);
            assert(!memcmp(result, "hello", 5));
            int size = 4096;
            assert(ch_conn_setsockopt(conns[i], SOL_SOCKET, SO_SNDBUF, &size, sizeof(size)) == 0);
            socklen_t len = sizeof(size);
            assert(ch_conn_getsockopt(conns[i], SOL_SOCKET, SO_SNDBUF, &size, &len) == 0 && size >= 4096);
            assert(ch_conn_setsockopt(conns[i], SOL_SOCKET, 0x7fffffff, &size, sizeof(size)) < 0);
            if (i == 0) {
                size_t bytes = 4 * 1024 * 1024;
                char *payload = malloc(bytes); assert(payload); memset(payload, 0x5a, bytes);
                ssize_t prefix = ch_conn_send(conns[i], payload, bytes, MSG_NOSIGNAL, 1000);
                assert(prefix > 0 && (size_t)prefix < bytes);
                char *received = malloc((size_t)prefix); assert(received);
                assert(recv(peer, received, (size_t)prefix, MSG_WAITALL) == prefix);
                assert(!memcmp(received, payload, (size_t)prefix));
                free(payload); free(received);
            }
            assert(shutdown(peer, SHUT_WR) == 0);
            assert(ch_conn_recv(conns[i], result, 5, 0, 1000) == 0);
            assert(ch_conn_shutdown(conns[i], SHUT_WR) == 0);
            assert(recv(peer, result, 1, 0) == 0);
            assert(ch_conn_close(conns[i]) == 0);
            assert(ch_conn_close(conns[i]) == 0);
            assert(ch_conn_recv(conns[i], result, 1, 0, 0) == -EBADF);
            assert(ch_conn_release(conns[i]) == 0);
            close(peer);
        }
    }
    assert(seen == (1u << workers) - 1);
    int peer = socket(AF_INET, SOCK_STREAM, 0); assert(peer >= 0);
    assert(connect(peer, (void *)addr, sizeof(*addr)) == 0);
    struct ch_conn *c; assert(ch_net_accept(net, &c, NULL, 5000) == 0);
    dispatch_measure(c, peer, workers, cfg.wait_ms);
    pthread_t reader; assert(!pthread_create(&reader, NULL, blocked_read, c));
    usleep(10000);
    char byte;
    assert(ch_conn_recv(c, &byte, 1, 0, 0) == -EBUSY);
    assert(ch_net_stop_accept(net) == 0);
    assert(ch_conn_send(c, "q", 1, MSG_NOSIGNAL, 1000) == 1);
    assert(recv(peer, &byte, 1, 0) == 1 && byte == 'q');
    assert(ch_net_close_clients(net) == 0);
    assert(!pthread_join(reader, NULL));
    assert(ch_net_destroy(net) == -EBUSY);
    assert(ch_conn_release(c) == 0);
    assert(ch_net_destroy(net) == 0); close(peer);
    printf("PASS linux owners=%u connections=321 owner_mask=%x elapsed_s=%.6f\n", workers, seen, seconds() - start);
    return 0;
}
int main(int argc, char **argv)
{
    alarm(90); signal(SIGPIPE, SIG_IGN);
    return ch_backend_run(argc, argv, entry);
}
