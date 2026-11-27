#define _GNU_SOURCE
#include <arpa/inet.h>
#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

/* Included (not linked) so static helpers such as parse_ring_mb() are testable. */
#include "mux_trace.c"

static void spin_cycles(uint64_t min_cycles)
{
    uint64_t start = mux_trace_rdtsc();
    while (mux_trace_rdtsc() - start < min_cycles) {
        __asm__ __volatile__("" ::: "memory");
    }
}

static struct sb_trace_ctrl *map_ctrl(const char *dir)
{
    char path[512];
    int n = snprintf(path, sizeof(path), "%s/ctrl", dir);
    assert(n > 0 && (size_t)n < sizeof(path));
    int fd = open(path, O_RDWR);
    assert(fd >= 0);
    struct stat st;
    assert(fstat(fd, &st) == 0);
    assert((size_t)st.st_size >= sizeof(struct sb_trace_ctrl));
    void *p = mmap(NULL, sizeof(struct sb_trace_ctrl), PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    close(fd);
    assert(p != MAP_FAILED);
    return (struct sb_trace_ctrl *)p;
}

static void *map_ring(const char *dir, uint32_t wid, size_t *size_out)
{
    char path[512];
    int n = snprintf(path, sizeof(path), "%s/mux_%u_w%u.ring", dir, (unsigned)getpid(), wid);
    assert(n > 0 && (size_t)n < sizeof(path));
    int fd = open(path, O_RDONLY);
    assert(fd >= 0);
    struct stat st;
    assert(fstat(fd, &st) == 0);
    *size_out = (size_t)st.st_size;
    void *p = mmap(NULL, *size_out, PROT_READ, MAP_SHARED, fd, 0);
    close(fd);
    assert(p != MAP_FAILED);
    return p;
}

static void test_wire_layout(void)
{
    assert(sizeof(struct sb_trace_ctrl) == 64);
    assert(sizeof(struct sb_ring_header) == 128);
    assert(sizeof(struct sb_rec_clock_sync) == 64);
    assert(sizeof(struct sb_rec_idle_edge) == 64);
    assert(sizeof(struct sb_rec_mux_req) == 64);
    assert(sizeof(struct sb_rec_tx_submit) == 64);
    assert(sizeof(union sb_trace_rec) == 64);

    /* Exact field offsets for sb_ring_header */
    assert(offsetof(struct sb_ring_header, magic) == 0);
    assert(offsetof(struct sb_ring_header, version) == 4);
    assert(offsetof(struct sb_ring_header, kind) == 8);
    assert(offsetof(struct sb_ring_header, pid) == 12);
    assert(offsetof(struct sb_ring_header, tid) == 16);
    assert(offsetof(struct sb_ring_header, port_or_worker) == 20);
    assert(offsetof(struct sb_ring_header, queue_id) == 24);
    assert(offsetof(struct sb_ring_header, hw_rx_ts) == 28);
    assert(offsetof(struct sb_ring_header, capacity) == 32);
    assert(offsetof(struct sb_ring_header, write_idx) == 40);
    assert(offsetof(struct sb_ring_header, dropped) == 48);
    assert(offsetof(struct sb_ring_header, tsc_hz_hint) == 56);
    assert(offsetof(struct sb_ring_header, driver_name) == 64);
    assert(offsetof(struct sb_ring_header, reserved) == 96);

    /* Exact field offsets for sb_rec_mux_req */
    assert(offsetof(struct sb_rec_mux_req, type) == 0);
    assert(offsetof(struct sb_rec_mux_req, flags) == 1);
    assert(offsetof(struct sb_rec_mux_req, cpu) == 2);
    assert(offsetof(struct sb_rec_mux_req, tid) == 4);
    assert(offsetof(struct sb_rec_mux_req, t5_send_exit) == 8);
    assert(offsetof(struct sb_rec_mux_req, dt3_epoll_ret) == 16);
    assert(offsetof(struct sb_rec_mux_req, dt4_recv_enter) == 20);
    assert(offsetof(struct sb_rec_mux_req, dt4_recv_exit) == 24);
    assert(offsetof(struct sb_rec_mux_req, dt5_send_enter) == 28);
    assert(offsetof(struct sb_rec_mux_req, cli_ip) == 32);
    assert(offsetof(struct sb_rec_mux_req, srv_ip) == 36);
    assert(offsetof(struct sb_rec_mux_req, cli_port) == 40);
    assert(offsetof(struct sb_rec_mux_req, srv_port) == 42);
    assert(offsetof(struct sb_rec_mux_req, rx_bytes_end) == 44);
    assert(offsetof(struct sb_rec_mux_req, tx_bytes_end) == 48);
    assert(offsetof(struct sb_rec_mux_req, rx_len) == 52);
    assert(offsetof(struct sb_rec_mux_req, tx_len) == 56);
    assert(offsetof(struct sb_rec_mux_req, worker_id) == 60);

    /* Exact field offsets for sb_rec_idle_edge */
    assert(offsetof(struct sb_rec_idle_edge, type) == 0);
    assert(offsetof(struct sb_rec_idle_edge, layer) == 1);
    assert(offsetof(struct sb_rec_idle_edge, state) == 2);
    assert(offsetof(struct sb_rec_idle_edge, cpu) == 4);
    assert(offsetof(struct sb_rec_idle_edge, ts) == 8);
    assert(offsetof(struct sb_rec_idle_edge, tid) == 16);
    assert(offsetof(struct sb_rec_idle_edge, port_or_worker) == 20);
    assert(offsetof(struct sb_rec_idle_edge, queue_id) == 24);
    assert(offsetof(struct sb_rec_idle_edge, enter_ts) == 32);
    assert(offsetof(struct sb_rec_idle_edge, pad) == 40);

    /* Exact field offsets for sb_rec_tx_submit */
    assert(offsetof(struct sb_rec_tx_submit, type) == 0);
    assert(offsetof(struct sb_rec_tx_submit, flags) == 1);
    assert(offsetof(struct sb_rec_tx_submit, cpu) == 2);
    assert(offsetof(struct sb_rec_tx_submit, tid) == 4);
    assert(offsetof(struct sb_rec_tx_submit, enter_ts) == 8);
    assert(offsetof(struct sb_rec_tx_submit, exit_ts) == 16);
    assert(offsetof(struct sb_rec_tx_submit, worker_id) == 24);
    assert(offsetof(struct sb_rec_tx_submit, submitted) == 28);
    assert(offsetof(struct sb_rec_tx_submit, pad) == 32);
}

static void test_disabled_without_env(void)
{
    unsetenv("STACKBENCH_TRACE_DIR");
    assert(mux_trace_enabled() == 0);
    assert(mux_trace_worker_init(0, "linux") == NULL);

    setenv("STACKBENCH_TRACE_DIR", "", 1);
    assert(mux_trace_enabled() == 0);
    assert(mux_trace_worker_init(0, "linux") == NULL);
}

static void test_ring_mb_env_and_ceiling(void)
{
    char dir_tmpl[] = "/tmp/mux_trace_ringmb_XXXXXX";
    char *dir = mkdtemp(dir_tmpl);
    assert(dir != NULL);

    setenv("STACKBENCH_TRACE_DIR", dir, 1);

    /* 1. STACKBENCH_MUX_RING_MB overrides STACKBENCH_TRACE_RING_MB. */
    setenv("STACKBENCH_TRACE_RING_MB", "1", 1);
    setenv("STACKBENCH_MUX_RING_MB", "2", 1);
    struct mux_trace_worker *w1 = mux_trace_worker_init(10, "linux");
    assert(w1 != NULL);
    size_t sz1 = 0;
    void *m1 = map_ring(dir, 10, &sz1);
    assert(sz1 == 2ULL * 1024ULL * 1024ULL);
    munmap(m1, sz1);
    mux_trace_worker_fini(w1);

    char path[512];
    snprintf(path, sizeof(path), "%s/mux_%u_w10.ring", dir, (unsigned)getpid());
    unlink(path);

    /* 2. Values > 256 MiB are accepted (256 MiB cap lifted to 4096 MiB). */
    setenv("STACKBENCH_MUX_RING_MB", "260", 1);
    struct mux_trace_worker *w2 = mux_trace_worker_init(11, "linux");
    assert(w2 != NULL);
    size_t sz2 = 0;
    void *m2 = map_ring(dir, 11, &sz2);
    assert(sz2 == 260ULL * 1024ULL * 1024ULL);
    munmap(m2, sz2);
    mux_trace_worker_fini(w2);

    snprintf(path, sizeof(path), "%s/mux_%u_w11.ring", dir, (unsigned)getpid());
    unlink(path);

    /* 3. Parser limits without allocating multi-GiB rings. */
    unsetenv("STACKBENCH_MUX_RING_MB");
    unsetenv("STACKBENCH_TRACE_RING_MB");
    assert(parse_ring_mb() == 16L);
    setenv("STACKBENCH_MUX_RING_MB", "1536", 1);
    assert(parse_ring_mb() == 1536L);
    setenv("STACKBENCH_MUX_RING_MB", "4096", 1);
    assert(parse_ring_mb() == 4096L);
    setenv("STACKBENCH_MUX_RING_MB", "8192", 1);
    assert(parse_ring_mb() == 4096L);
    setenv("STACKBENCH_MUX_RING_MB", "99999999999999999999", 1);
    assert(parse_ring_mb() == 4096L);
    setenv("STACKBENCH_MUX_RING_MB", "1536", 1);
    setenv("STACKBENCH_TRACE_RING_MB", "512", 1);
    assert(parse_ring_mb() == 1536L);
    setenv("STACKBENCH_MUX_RING_MB", "", 1);
    assert(parse_ring_mb() == 512L);
    unsetenv("STACKBENCH_MUX_RING_MB");
    assert(parse_ring_mb() == 512L);
    setenv("STACKBENCH_TRACE_RING_MB", "8192", 1);
    assert(parse_ring_mb() == 4096L);

    snprintf(path, sizeof(path), "%s/ctrl", dir);
    unlink(path);
    rmdir(dir);

    unsetenv("STACKBENCH_MUX_RING_MB");
    unsetenv("STACKBENCH_TRACE_RING_MB");
    unsetenv("STACKBENCH_TRACE_DIR");
}

/* Cut 3: the per-thread CPU cache serves rdtsc + cached CPU only while the
 * thread's affinity is that single CPU, and re-checks after the interval. */
static void test_cpu_cache(void)
{
    cpu_set_t orig, one;
    uint16_t cpu = 0xFFFF;
    assert(sched_getaffinity(0, sizeof(orig), &orig) == 0);
    __atomic_store_n(&cpu_check_interval_tsc, 200000ULL, __ATOMIC_RELAXED);
    memset(&mux_trace_tls_cpu, 0, sizeof(mux_trace_tls_cpu));

    int c0 = sched_getcpu();
    assert(c0 >= 0 && CPU_ISSET(c0, &orig));
    CPU_ZERO(&one);
    CPU_SET(c0, &one);
    assert(sched_setaffinity(0, sizeof(one), &one) == 0);

    uint64_t t = mux_trace_tsc_cpu(&cpu);
    assert(cpu == (uint16_t)c0);
    assert(mux_trace_tls_cpu.pinned == 1 && mux_trace_tls_cpu.cpu == (uint16_t)c0);
    assert(mux_trace_tls_cpu.check_tsc == t + 200000ULL);
    uint64_t check = mux_trace_tls_cpu.check_tsc;
    cpu = 0xFFFF;
    t = mux_trace_tsc_cpu(&cpu);
    assert(t < check && cpu == (uint16_t)c0 && mux_trace_tls_cpu.check_tsc == check);

    int c1 = -1;
    for (int i = 0; i < CPU_SETSIZE; i++) {
        if (i != c0 && CPU_ISSET(i, &orig)) {
            c1 = i;
            break;
        }
    }
    if (c1 >= 0) {
        /* Re-pinned to c1: picked up at the first hook after the deadline. */
        CPU_ZERO(&one);
        CPU_SET(c1, &one);
        assert(sched_setaffinity(0, sizeof(one), &one) == 0);
        while (mux_trace_rdtsc() < check)
            __asm__ __volatile__("" ::: "memory");
        t = mux_trace_tsc_cpu(&cpu);
        assert(cpu == (uint16_t)c1);
        assert(mux_trace_tls_cpu.pinned == 1 && mux_trace_tls_cpu.cpu == (uint16_t)c1);

        /* Several CPUs allowed: not pinned, rdtscp until the next check. */
        assert(sched_setaffinity(0, sizeof(orig), &orig) == 0);
        check = mux_trace_tls_cpu.check_tsc;
        while (mux_trace_rdtsc() < check)
            __asm__ __volatile__("" ::: "memory");
        t = mux_trace_tsc_cpu(&cpu);
        assert(mux_trace_tls_cpu.pinned == 0 && CPU_ISSET(cpu, &orig));
        assert(mux_trace_tls_cpu.check_tsc == t + 200000ULL);
    } else {
        printf("test_cpu_cache: one allowed CPU, re-pin and unpinned cases skipped\n");
    }

    assert(sched_setaffinity(0, sizeof(orig), &orig) == 0);
    memset(&mux_trace_tls_cpu, 0, sizeof(mux_trace_tls_cpu));
    __atomic_store_n(&cpu_check_interval_tsc, 1ULL, __ATOMIC_RELAXED);
}

int main(void)
{
    test_wire_layout();
    test_disabled_without_env();
    test_ring_mb_env_and_ceiling();
    test_cpu_cache();

    char dir_tmpl[] = "/tmp/mux_trace_test_XXXXXX";
    char *dir = mkdtemp(dir_tmpl);
    assert(dir != NULL);

    setenv("STACKBENCH_TRACE_DIR", dir, 1);
    setenv("STACKBENCH_TRACE_RING_MB", "1", 1);
    assert(mux_trace_enabled() == 1);

    const uint32_t wid = 3;
    struct mux_trace_worker *w = mux_trace_worker_init(wid, "ntcp");
    assert(w != NULL);

    struct sb_trace_ctrl *ctrl = map_ctrl(dir);
    assert(ctrl->magic == SB_CTRL_MAGIC);
    assert(ctrl->version == SB_CTRL_VERSION);
    assert(ctrl->active == 0);

    size_t ring_sz = 0;
    void *ring_mem = map_ring(dir, wid, &ring_sz);
    assert(ring_sz == 1024U * 1024U);

    const struct sb_ring_header *hdr = (const struct sb_ring_header *)ring_mem;
    const union sb_trace_rec *recs =
        (const union sb_trace_rec *)((const uint8_t *)ring_mem + sizeof(struct sb_ring_header));

    assert(hdr->magic == SB_RING_MAGIC);
    assert(hdr->version == SB_RING_VERSION);
    assert(hdr->kind == SB_RING_MUX);
    assert(hdr->pid == (uint32_t)getpid());
    assert(hdr->port_or_worker == wid);
    assert(hdr->queue_id == 0);
    assert(hdr->hw_rx_ts == 0);
    assert(hdr->capacity == (ring_sz - sizeof(struct sb_ring_header)) / sizeof(union sb_trace_rec));
    assert(hdr->dropped == 0);
    assert(strcmp(hdr->driver_name, "ntcp") == 0);

    /* Initial CLOCK_SYNC emitted at worker init. */
    assert(hdr->write_idx == 1);
    assert(recs[0].type == SB_REC_CLOCK_SYNC);
    assert(recs[0].clock_sync.flags == 0);
    assert(recs[0].clock_sync.rdtsc_lo <= recs[0].clock_sync.rdtsc_mid);
    assert(recs[0].clock_sync.rdtsc_hi == recs[0].clock_sync.rdtsc_mid);
    assert(recs[0].clock_sync.mono_ns > 0);
    assert(recs[0].clock_sync.nic_clk_ticks == 0);
    assert(recs[0].clock_sync.aux == 0);

    /* Bind listener (tests host-byte-order conversion and listen_fd fallback). */
    struct sockaddr_in srv_sa;
    memset(&srv_sa, 0, sizeof(srv_sa));
    srv_sa.sin_family = AF_INET;
    srv_sa.sin_port = htons(2117);
    assert(inet_pton(AF_INET, "10.0.0.2", &srv_sa.sin_addr) == 1);
    mux_trace_on_bind(w, 10, (const struct sockaddr *)&srv_sa, sizeof(srv_sa));

    struct sockaddr_in cli_sa;
    memset(&cli_sa, 0, sizeof(cli_sa));
    cli_sa.sin_family = AF_INET;
    cli_sa.sin_port = htons(45678);
    assert(inet_pton(AF_INET, "10.0.0.1", &cli_sa.sin_addr) == 1);
    /* Pass local_addr=NULL to verify listener bind fallback. */
    mux_trace_on_accept(w, 10, 42, (const struct sockaddr *)&cli_sa, sizeof(cli_sa), NULL, 0);

    /* (a) ctrl->active == 0: warmup traffic updates cumulative byte offsets without emitting MUX_REQ. */
    uint64_t t_w = mux_trace_rdtsc();
    mux_trace_on_recv(w, 42, 100, t_w);
    mux_trace_on_send(w, 42, 60, mux_trace_rdtsc());
    mux_trace_on_recv(w, 42, 25, mux_trace_rdtsc());
    mux_trace_on_send(w, 42, 15, mux_trace_rdtsc());
    assert(hdr->write_idx == 1); /* Still only the initial CLOCK_SYNC. */

    /* Open measurement window (0 -> 1). */
    __atomic_store_n(&ctrl->active, 1U, __ATOMIC_RELEASE);

    /* (d) Idle coalescing: consecutive empty spins with < 2 us gap merge into 1 IDLE_EDGE SPAN record. */
    uint64_t t_idle_first = mux_trace_rdtsc();
    mux_trace_idle_enter(w); /* triggers 0->1 CLOCK_SYNC + starts pending idle (0 IDLE_EDGE yet) */
    assert(hdr->write_idx == 2);
    assert(recs[1].type == SB_REC_CLOCK_SYNC);
    assert(recs[1].clock_sync.mono_ns >= recs[0].clock_sync.mono_ns);
    assert(recs[1].clock_sync.rdtsc_lo <= recs[1].clock_sync.rdtsc_mid);

    spin_cycles(5000);
    mux_trace_idle_exit(w);  /* defers emit so next spin can coalesce */
    assert(hdr->write_idx == 2);

    mux_trace_on_epoll_poll_ret(w, 0); /* < 2 us gap: coalesces with pending idle (still 0 writes) */
    assert(hdr->write_idx == 2);

    spin_cycles(5000);
    mux_trace_on_epoll_poll_ret(w, 1); /* real event: flushes 1 merged span + records last_epoll_ret (t3) */

    assert(hdr->write_idx == 3);
    assert(recs[2].type == SB_REC_IDLE_EDGE);
    assert(recs[2].idle_edge.layer == SB_IDLE_LAYER_MUX_EPOLL);
    assert(recs[2].idle_edge.state == SB_IDLE_STATE_SPAN);
    assert(recs[2].idle_edge.port_or_worker == wid);
    assert(recs[2].idle_edge.enter_ts >= t_idle_first);
    assert(recs[2].idle_edge.ts > recs[2].idle_edge.enter_ts);
    assert(recs[2].idle_edge.ts - recs[2].idle_edge.enter_ts >= 10000ULL);

    /* (d2) Idle separation when epoll_ret intervenes -> 2 distinct spans. */
    uint64_t idx_sep_epoll = hdr->write_idx;
    mux_trace_idle_enter(w);
    spin_cycles(5000);
    mux_trace_idle_exit(w);
    mux_trace_on_epoll_ret(w, 1); /* flushes span 1 */
    assert(hdr->write_idx == idx_sep_epoll + 1);
    mux_trace_idle_enter(w);
    spin_cycles(5000);
    mux_trace_idle_exit(w);
    mux_trace_on_epoll_ret(w, 1); /* flushes span 2 */
    assert(hdr->write_idx == idx_sep_epoll + 2);
    assert(recs[idx_sep_epoll + 0].type == SB_REC_IDLE_EDGE &&
           recs[idx_sep_epoll + 0].idle_edge.state == SB_IDLE_STATE_SPAN &&
           recs[idx_sep_epoll + 0].idle_edge.enter_ts < recs[idx_sep_epoll + 0].idle_edge.ts);
    assert(recs[idx_sep_epoll + 1].type == SB_REC_IDLE_EDGE &&
           recs[idx_sep_epoll + 1].idle_edge.state == SB_IDLE_STATE_SPAN &&
           recs[idx_sep_epoll + 1].idle_edge.enter_ts < recs[idx_sep_epoll + 1].idle_edge.ts);
    assert(recs[idx_sep_epoll + 1].idle_edge.enter_ts > recs[idx_sep_epoll + 0].idle_edge.ts);

    /* (d3) Idle separation when gap > 2 us (no intervening epoll_ret) -> 2 distinct spans. */
    uint64_t idx_sep_gap = hdr->write_idx;
    uint64_t long_gap_cycles = (hdr->tsc_hz_hint >= 500000ULL)
        ? (hdr->tsc_hz_hint / 100000ULL) /* 10 us > 2 us coalesce threshold */
        : 40000ULL;
    mux_trace_idle_enter(w);
    spin_cycles(5000);
    mux_trace_idle_exit(w);
    assert(hdr->write_idx == idx_sep_gap); /* still deferred */
    spin_cycles(long_gap_cycles);
    mux_trace_on_epoll_poll_ret(w, 0); /* gap > 2 us -> flushes span 1, starts span 2 */
    assert(hdr->write_idx == idx_sep_gap + 1);
    spin_cycles(5000);
    mux_trace_on_epoll_poll_ret(w, 1); /* flushes span 2 + updates last_epoll_ret (t3) */
    assert(hdr->write_idx == idx_sep_gap + 2);
    assert(recs[idx_sep_gap + 0].type == SB_REC_IDLE_EDGE &&
           recs[idx_sep_gap + 0].idle_edge.state == SB_IDLE_STATE_SPAN &&
           recs[idx_sep_gap + 0].idle_edge.enter_ts < recs[idx_sep_gap + 0].idle_edge.ts);
    assert(recs[idx_sep_gap + 1].type == SB_REC_IDLE_EDGE &&
           recs[idx_sep_gap + 1].idle_edge.state == SB_IDLE_STATE_SPAN &&
           recs[idx_sep_gap + 1].idle_edge.enter_ts < recs[idx_sep_gap + 1].idle_edge.ts);
    assert(recs[idx_sep_gap + 1].idle_edge.enter_ts > recs[idx_sep_gap + 0].idle_edge.ts);

    uint64_t idx_before_req = hdr->write_idx;

    /* (b) + (c) Multi-read request assembly + EAGAIN guard. */
    spin_cycles(5000);
    uint64_t t4_enter_first = mux_trace_rdtsc();
    spin_cycles(5000);
    mux_trace_on_recv(w, 42, 30, t4_enter_first);

    spin_cycles(10000);
    uint64_t t4_enter_second = mux_trace_rdtsc();
    spin_cycles(5000);
    mux_trace_on_recv(w, 42, 40, t4_enter_second);

    /* Simulate EAGAIN (n == -1) and EOF (n == 0) after full read: must NOT overwrite t4_recv_exit! */
    spin_cycles(30000);
    mux_trace_on_recv(w, 42, -1, mux_trace_rdtsc());
    mux_trace_on_recv(w, 42, 0, mux_trace_rdtsc());

    spin_cycles(5000);
    uint64_t t5_enter = mux_trace_rdtsc();
    spin_cycles(5000);
    mux_trace_on_send(w, 42, 50, t5_enter);

    assert(hdr->write_idx == idx_before_req + 1);
    const struct sb_rec_mux_req *req = &recs[idx_before_req].mux_req;
    assert(req->type == SB_REC_MUX_REQ);
    assert((req->flags & SB_MUX_FLAG_T3) != 0);
    assert(req->worker_id == wid);

    /* Server-centric host byte order IPs and ports */
    assert(req->cli_ip == 0x0A000001U); /* 10.0.0.1 */
    assert(req->srv_ip == 0x0A000002U); /* 10.0.0.2 */
    assert(req->cli_port == 45678U);
    assert(req->srv_port == 2117U);

    /* Cumulative byte offsets include warmup (100+25=125 RX, 60+15=75 TX) + this req (30+40=70 RX, 50 TX) */
    assert(req->rx_bytes_end == 195U);
    assert(req->tx_bytes_end == 125U);
    /* rx_len/tx_len are not written (bytes stay zero). */
    assert(req->rx_len == 0U);
    assert(req->tx_len == 0U);

    /* Monotonic delta ordering: dt3 > dt4_enter > dt4_exit > dt5_enter > 0 */
    assert(req->dt3_epoll_ret != SB_DELTA_NONE);
    assert(req->dt3_epoll_ret > req->dt4_recv_enter);
    assert(req->dt4_recv_enter > req->dt4_recv_exit);
    assert(req->dt4_recv_exit > req->dt5_send_enter);
    assert(req->dt5_send_enter > 0);

    /* Verify EAGAIN guard: t4_recv_exit must be BEFORE the 30000-cycle EAGAIN spin,
     * so dt4_recv_exit - dt5_send_enter >= 30000. */
    assert(req->dt4_recv_exit - req->dt5_send_enter >= 30000U);

    /* Verify earliest t4_recv_enter kept across the two reads:
     * t5_send_exit - dt4_recv_enter == t4_enter_first */
    assert(req->t5_send_exit - (uint64_t)req->dt4_recv_enter == t4_enter_first);

    /* Close and reuse fd 42: counters must reset to 0. */
    mux_trace_on_close(w, 42);
    mux_trace_on_accept_ip4(w, 10, 42, 0x0A000003U, 50000, 0, 0);
    mux_trace_on_recv(w, 42, 16, mux_trace_rdtsc());
    mux_trace_on_send(w, 42, 24, mux_trace_rdtsc());
    assert(hdr->write_idx == idx_before_req + 2);
    const struct sb_rec_mux_req *req2 = &recs[idx_before_req + 1].mux_req;
    assert(req2->type == SB_REC_MUX_REQ);
    assert(req2->cli_ip == 0x0A000003U);
    assert(req2->srv_ip == 0x0A000002U);
    assert(req2->cli_port == 50000U);
    assert(req2->srv_port == 2117U);
    assert(req2->rx_bytes_end == 16U);
    assert(req2->tx_bytes_end == 24U);
    assert(req2->rx_len == 0U);
    assert(req2->tx_len == 0U);

    /* Exercise hash table rehash (> 4096 active fds). */
    for (int fd = 1000; fd < 6000; fd++) {
        mux_trace_on_accept_ip4(w, 10, fd, 0x0A000010U, (uint16_t)(10000 + (fd % 50000)), 0, 0);
    }
    mux_trace_on_recv(w, 5999, 8, mux_trace_rdtsc());
    mux_trace_on_send(w, 5999, 9, mux_trace_rdtsc());
    assert(hdr->write_idx == idx_before_req + 3);
    const struct sb_rec_mux_req *req3 = &recs[idx_before_req + 2].mux_req;
    assert(req3->type == SB_REC_MUX_REQ);
    assert(req3->rx_bytes_end == 8U);
    assert(req3->tx_bytes_end == 9U);

    /* (e) SB_REC_TX_SUBMIT while active (+ pending idle flush ordering). */
    uint64_t idx_before_tx_sub = hdr->write_idx;
    mux_trace_idle_enter(w);
    spin_cycles(2000);
    mux_trace_idle_exit(w);
    assert(hdr->write_idx == idx_before_tx_sub); /* deferred */

    /* submitted == 0 must emit nothing */
    mux_trace_on_tx_submit(w, mux_trace_rdtsc(), 0U);
    assert(hdr->write_idx == idx_before_tx_sub);

    uint64_t tx_sub_enter = mux_trace_rdtsc();
    spin_cycles(5000);
    mux_trace_on_tx_submit(w, tx_sub_enter, 4U);
    /* Must flush pending idle span BEFORE SB_REC_TX_SUBMIT. */
    assert(hdr->write_idx == idx_before_tx_sub + 2);
    assert(recs[idx_before_tx_sub + 0].type == SB_REC_IDLE_EDGE &&
           recs[idx_before_tx_sub + 0].idle_edge.state == SB_IDLE_STATE_SPAN &&
           recs[idx_before_tx_sub + 0].idle_edge.enter_ts <= recs[idx_before_tx_sub + 0].idle_edge.ts);
    const struct sb_rec_tx_submit *txs = &recs[idx_before_tx_sub + 1].tx_submit;
    assert(txs->type == SB_REC_TX_SUBMIT);
    assert(txs->flags == 0);
    assert(txs->tid == hdr->tid);
    assert(txs->worker_id == wid);
    assert(txs->submitted == 4U);
    assert(txs->enter_ts == tx_sub_enter);
    assert(txs->exit_ts >= txs->enter_ts + 5000ULL);

    /* (f) Window-close flush with pending coalesced idle span (1 -> 0):
     * pending idle must be flushed BEFORE closing CLOCK_SYNC, and paused hooks emit nothing. */
    uint64_t idx_before_close = hdr->write_idx;
    mux_trace_idle_enter(w);
    spin_cycles(3000);
    mux_trace_idle_exit(w); /* pending idle (not yet written) */
    assert(hdr->write_idx == idx_before_close);

    __atomic_store_n(&ctrl->active, 0U, __ATOMIC_RELEASE);
    mux_trace_on_recv(w, 5999, 10, mux_trace_rdtsc());
    mux_trace_on_send(w, 5999, 11, mux_trace_rdtsc());
    mux_trace_on_tx_submit(w, mux_trace_rdtsc(), 3U); /* paused: must emit nothing */
    assert(hdr->write_idx == idx_before_close + 2);
    assert(recs[idx_before_close + 0].type == SB_REC_IDLE_EDGE &&
           recs[idx_before_close + 0].idle_edge.state == SB_IDLE_STATE_SPAN &&
           recs[idx_before_close + 0].idle_edge.ts > recs[idx_before_close + 0].idle_edge.enter_ts);
    assert(recs[idx_before_close + 1].type == SB_REC_CLOCK_SYNC);

    /* Re-open window (0 -> 1) and verify fd 5999 still accumulated the 10 RX / 11 TX bytes while paused. */
    uint64_t idx_before_reopen = hdr->write_idx;
    __atomic_store_n(&ctrl->active, 1U, __ATOMIC_RELEASE);
    mux_trace_on_recv(w, 5999, 5, mux_trace_rdtsc());
    mux_trace_on_send(w, 5999, 6, mux_trace_rdtsc());
    /* One CLOCK_SYNC for 0->1 + one MUX_REQ */
    assert(hdr->write_idx == idx_before_reopen + 2);
    assert(recs[idx_before_reopen + 0].type == SB_REC_CLOCK_SYNC);
    const struct sb_rec_mux_req *req4 = &recs[idx_before_reopen + 1].mux_req;
    assert(req4->type == SB_REC_MUX_REQ);
    assert(req4->rx_bytes_end == 8U + 10U + 5U);
    assert(req4->tx_bytes_end == 9U + 11U + 6U);
    assert(req4->rx_len == 0U);
    assert(req4->tx_len == 0U);

    /* (g) Window-close flush with OPEN in_idle (1 -> 0) on next hook call. */
    uint64_t idx_open_close = hdr->write_idx;
    mux_trace_idle_enter(w);
    spin_cycles(3000);
    assert(hdr->write_idx == idx_open_close);
    __atomic_store_n(&ctrl->active, 0U, __ATOMIC_RELEASE);
    mux_trace_idle_exit(w); /* closes open in_idle + flushes + emits closing CLOCK_SYNC */
    assert(hdr->write_idx == idx_open_close + 2);
    assert(recs[idx_open_close + 0].type == SB_REC_IDLE_EDGE &&
           recs[idx_open_close + 0].idle_edge.state == SB_IDLE_STATE_SPAN &&
           recs[idx_open_close + 0].idle_edge.ts >= recs[idx_open_close + 0].idle_edge.enter_ts + 3000ULL);
    assert(recs[idx_open_close + 1].type == SB_REC_CLOCK_SYNC);

    /* (h) worker_fini flushes open in_idle before unmapping. */
    __atomic_store_n(&ctrl->active, 1U, __ATOMIC_RELEASE);
    uint64_t idx_before_fini = hdr->write_idx;
    mux_trace_idle_enter(w); /* emits 0->1 CLOCK_SYNC + starts open in_idle */
    spin_cycles(3000);
    assert(hdr->write_idx == idx_before_fini + 1);
    mux_trace_worker_fini(w);
    assert(hdr->write_idx == idx_before_fini + 2);
    assert(recs[idx_before_fini + 0].type == SB_REC_CLOCK_SYNC);
    assert(recs[idx_before_fini + 1].type == SB_REC_IDLE_EDGE &&
           recs[idx_before_fini + 1].idle_edge.state == SB_IDLE_STATE_SPAN &&
           recs[idx_before_fini + 1].idle_edge.ts >= recs[idx_before_fini + 1].idle_edge.enter_ts + 3000ULL);

    munmap((void *)ring_mem, ring_sz);
    munmap(ctrl, sizeof(struct sb_trace_ctrl));

    /* Cleanup temp directory. */
    char path[512];
    snprintf(path, sizeof(path), "%s/ctrl", dir);
    unlink(path);
    snprintf(path, sizeof(path), "%s/mux_%u_w%u.ring", dir, (unsigned)getpid(), wid);
    unlink(path);
    rmdir(dir);

    printf("mux_trace_test: all cases passed\n");
    return 0;
}
