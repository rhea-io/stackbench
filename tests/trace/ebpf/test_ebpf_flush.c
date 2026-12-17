/*
 * test_ebpf_flush.c - offline check of stackbench-ebpf-trace's window flush: no BPF, no root. The
 * collector's source is compiled in with its main renamed; a fake skeleton .bss stands in for the
 * loaded program's partitions. Each flush must leave the ring header's `dropped` at every record
 * BPF dropped so far (full log partitions and the full isn_map), the count ebpf_meta.json reports
 * as bpf_dropped, and `write_idx` at the records written.
 */
#define main stackbench_ebpf_trace_main
#include "stackbench_ebpf_trace.c"
#undef main

static int failures;

static void expect_u64(const char *what, uint64_t got, uint64_t want)
{
    if (got != want) {
        fprintf(stderr, "test_ebpf_flush: %s = %llu, want %llu\n", what,
                (unsigned long long)got, (unsigned long long)want);
        failures++;
    }
}

static struct sb_ring_header read_header(int fd)
{
    struct sb_ring_header hdr;
    if (pread(fd, &hdr, sizeof(hdr), 0) != (ssize_t)sizeof(hdr)) {
        perror("test_ebpf_flush: pread header");
        exit(1);
    }
    return hdr;
}

/* A partition's records: sched switches, written by BPF from slot base on */
static void fill_part(union sb_trace_rec *log, struct sb_log_part *part, uint32_t base, uint32_t cap,
                      uint32_t used, uint32_t dropped)
{
    part->base = base;
    part->cap = cap;
    part->write_idx = used;
    part->dropped = dropped;
    for (uint32_t j = 0; j < used; j++) {
        memset(&log[base + j], 0, sizeof(log[base + j]));
        log[base + j].ebpf_sched.type = SB_REC_EBPF_SCHED;
        log[base + j].ebpf_sched.subtype = SB_SCHED_SWITCH;
        log[base + j].ebpf_sched.mono_ns = 1000U + base + j;
    }
}

int main(void)
{
    const char *tmp = getenv("TMPDIR");
    char dir[PATH_MAX];
    snprintf(dir, sizeof(dir), "%s/sb_ebpf_flush_XXXXXX", tmp && tmp[0] ? tmp : "/tmp");
    if (!mkdtemp(dir)) {
        perror("test_ebpf_flush: mkdtemp");
        return 1;
    }

    struct ring_file_writer rw;
    memset(&rw, 0, sizeof(rw));
    if (!init_ring_file(&rw, dir, "ebpf", SB_RING_EBPF, SB_RING_CLOCK_MONO_NS, 0, 4242U, 0U, 0U, "test"))
        return 1;
    expect_u64("dropped after init", read_header(rw.fd).dropped, 0);

    static struct collector_bpf__bss bss;
    struct collector_bpf skel;
    memset(&skel, 0, sizeof(skel));
    skel.bss = &bss;
    static union sb_trace_rec log[16];
    static union sb_trace_rec isn[SB_ISN_MAP_CAP];
    uint32_t last_isn = 0;
    uint64_t total_log_dropped = 0;

    /* Window 1: partition 0 filled (4 kept, 3 dropped), partition 1 did not; 2 ISNs dropped */
    fill_part(log, &bss.g_log_parts[0], 0, 4, 4, 3);
    fill_part(log, &bss.g_log_parts[1], 4, 4, 1, 0);
    bss.g_isn_dropped = 2;
    if (flush_ebpf_logs(&rw, &skel, log, 16, isn, 2, &last_isn, &total_log_dropped) != 0)
        return 1;
    struct sb_ring_header hdr = read_header(rw.fd);
    expect_u64("window 1 write_idx", hdr.write_idx, 5);
    expect_u64("window 1 dropped", hdr.dropped, 3 + 2);
    expect_u64("window 1 total_log_dropped", total_log_dropped, 3);

    /* Window 2: partition 1 fills (1 dropped): the header keeps window 1's drops */
    fill_part(log, &bss.g_log_parts[0], 0, 4, 2, 0);
    fill_part(log, &bss.g_log_parts[1], 4, 4, 4, 1);
    if (flush_ebpf_logs(&rw, &skel, log, 16, isn, 2, &last_isn, &total_log_dropped) != 0)
        return 1;
    hdr = read_header(rw.fd);
    expect_u64("window 2 write_idx", hdr.write_idx, 5 + 6);
    expect_u64("window 2 dropped", hdr.dropped, 3 + 1 + 2);

    /* Control: a window that drops nothing adds nothing */
    fill_part(log, &bss.g_log_parts[0], 0, 4, 1, 0);
    fill_part(log, &bss.g_log_parts[1], 4, 4, 0, 0);
    if (flush_ebpf_logs(&rw, &skel, log, 16, isn, 2, &last_isn, &total_log_dropped) != 0)
        return 1;
    hdr = read_header(rw.fd);
    expect_u64("window 3 write_idx", hdr.write_idx, 5 + 6 + 1);
    expect_u64("window 3 dropped", hdr.dropped, 6);

    char path[PATH_MAX + 32];
    snprintf(path, sizeof(path), "%s/ebpf_4242.ring", dir);
    close(rw.fd);
    unlink(path);
    rmdir(dir);
    if (failures) {
        fprintf(stderr, "test_ebpf_flush: %d failure(s)\n", failures);
        return 1;
    }
    printf("test_ebpf_flush: ok\n");
    return 0;
}
