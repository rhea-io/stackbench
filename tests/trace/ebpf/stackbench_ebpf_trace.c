#define _GNU_SOURCE

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <getopt.h>
#include <limits.h>
#include <linux/ethtool.h>
#include <linux/futex.h>
#include <linux/net_tstamp.h>
#include <linux/ptp_clock.h>
#include <linux/sockios.h>
#include <net/if.h>
#include <sched.h>
#include <signal.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

#include <bpf/bpf.h>
#include <bpf/libbpf.h>

#include "sb_trace_wire.h"
#include "collector.skel.h"

#ifndef CLOCKFD
#define CLOCKFD 3
#endif
#ifndef FD_TO_CLOCKID
#define FD_TO_CLOCKID(fd) ((clockid_t)((~(clockid_t)(fd) << 3) | CLOCKFD))
#endif

#define MAX_PHC_SYNC_SAMPLES 4096
/* The log_map: 64-byte slots, 9/10 of them split evenly over the k --cpus partitions. Sized for mtcp
 * l50, the heaviest sched-event producer: at 384 MiB every monitored partition filled (5.663 M records)
 * and BPF dropped up to 0.74 M more a window, 6.40 M in all. Were all 0.74 M one partition's, it would
 * need 5.663/k + 0.74 M slots: 1024 MiB (15.1 M monitored) covers that for k <= 12 (1.23x at the VM's 9
 * server CPUs) and is 2.36x the 6.40 M. Cost: 1 GiB of kernel memory (the BPF array), up from 384 MiB. */
#define DEFAULT_EBPF_RING_MB 1024U
#define FLUSH_BATCH_RECS     16384U /* 1 MiB staging buffer */

struct phc_sync_sample {
    uint64_t phc_ns;
    uint64_t mono_ns;
    int64_t  bracket_ns;
    const char *method;
};

struct ring_file_writer {
    int fd;
    uint64_t write_idx;
    uint64_t capacity;
    struct sb_ring_header hdr;
};

static volatile sig_atomic_t g_stop = 0;
static struct sb_trace_ctrl *g_ctrl_ptr = NULL;

static void on_signal(int sig)
{
    (void)sig;
    g_stop = 1;
    struct sb_trace_ctrl *ctrl = g_ctrl_ptr;
    if (ctrl) {
        __atomic_fetch_or(&ctrl->ebpf_req, SB_EBPF_REQ_STOP_BIT, __ATOMIC_RELEASE);
        (void)syscall(SYS_futex, &ctrl->ebpf_req, FUTEX_WAKE, INT_MAX, NULL, NULL, 0);
    }
}

static void sleep_us(uint64_t us)
{
    struct timespec req, rem;
    req.tv_sec = (time_t)(us / 1000000ULL);
    req.tv_nsec = (long)((us % 1000000ULL) * 1000ULL);
    while (nanosleep(&req, &rem) != 0 && errno == EINTR) {
        req = rem;
    }
}

static uint64_t clock_ns(clockid_t cid)
{
    struct timespec ts;
    if (clock_gettime(cid, &ts) != 0)
        return 0;
    return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

static int64_t measure_mono_minus_realtime_ns(void)
{
    int64_t best_bracket = INT64_MAX;
    int64_t best_delta = 0;

    for (int i = 0; i < 5; i++) {
        uint64_t m0 = clock_ns(CLOCK_MONOTONIC);
        uint64_t rt = clock_ns(CLOCK_REALTIME);
        uint64_t m1 = clock_ns(CLOCK_MONOTONIC);
        if (m1 < m0)
            continue;
        int64_t br = (int64_t)(m1 - m0);
        if (br < best_bracket) {
            best_bracket = br;
            uint64_t m_mid = m0 + (m1 - m0) / 2ULL;
            best_delta = (int64_t)m_mid - (int64_t)rt;
        }
    }
    return best_delta;
}

static uint64_t ptp_time_to_ns(const struct ptp_clock_time *t)
{
    return (uint64_t)t->sec * 1000000000ULL + (uint64_t)t->nsec;
}

static bool sample_phc_sync(int ptp_fd, struct phc_sync_sample *out, int64_t *mono_minus_rt_out)
{
    if (ptp_fd < 0)
        return false;

    int64_t mono_minus_rt = measure_mono_minus_realtime_ns();
    if (mono_minus_rt_out)
        *mono_minus_rt_out = mono_minus_rt;

#ifdef PTP_SYS_OFFSET_EXTENDED
    {
        struct ptp_sys_offset_extended ext;
        memset(&ext, 0, sizeof(ext));
        ext.n_samples = 5;
        if (ioctl(ptp_fd, PTP_SYS_OFFSET_EXTENDED, &ext) == 0) {
            int64_t best_br = INT64_MAX;
            uint64_t best_phc = 0;
            uint64_t best_rt = 0;
            for (unsigned int i = 0; i < ext.n_samples; i++) {
                uint64_t s1 = ptp_time_to_ns(&ext.ts[i][0]);
                uint64_t phc = ptp_time_to_ns(&ext.ts[i][1]);
                uint64_t s2 = ptp_time_to_ns(&ext.ts[i][2]);
                if (s2 < s1)
                    continue;
                int64_t br = (int64_t)(s2 - s1);
                if (br < best_br) {
                    best_br = br;
                    best_phc = phc;
                    best_rt = s1 + (s2 - s1) / 2ULL;
                }
            }
            if (best_br < INT64_MAX) {
                int64_t mono_signed = (int64_t)best_rt + mono_minus_rt;
                if (mono_signed > 0) {
                    out->phc_ns = best_phc;
                    out->mono_ns = (uint64_t)mono_signed;
                    out->bracket_ns = best_br;
                    out->method = "ptp_sys_offset_extended";
                    return true;
                }
            }
        }
    }
#endif

#ifdef PTP_SYS_OFFSET
    {
        struct ptp_sys_offset off;
        memset(&off, 0, sizeof(off));
        off.n_samples = 5;
        if (ioctl(ptp_fd, PTP_SYS_OFFSET, &off) == 0) {
            int64_t best_br = INT64_MAX;
            uint64_t best_phc = 0;
            uint64_t best_rt = 0;
            for (unsigned int i = 0; i < off.n_samples; i++) {
                uint64_t s1 = ptp_time_to_ns(&off.ts[2 * i]);
                uint64_t phc = ptp_time_to_ns(&off.ts[2 * i + 1]);
                uint64_t s2 = ptp_time_to_ns(&off.ts[2 * i + 2]);
                if (s2 < s1)
                    continue;
                int64_t br = (int64_t)(s2 - s1);
                if (br < best_br) {
                    best_br = br;
                    best_phc = phc;
                    best_rt = s1 + (s2 - s1) / 2ULL;
                }
            }
            if (best_br < INT64_MAX) {
                int64_t mono_signed = (int64_t)best_rt + mono_minus_rt;
                if (mono_signed > 0) {
                    out->phc_ns = best_phc;
                    out->mono_ns = (uint64_t)mono_signed;
                    out->bracket_ns = best_br;
                    out->method = "ptp_sys_offset";
                    return true;
                }
            }
        }
    }
#endif

    /* Fallback: userspace bracketed (CLOCK_MONOTONIC, PHC, CLOCK_MONOTONIC) */
    {
        clockid_t phc_cid = FD_TO_CLOCKID(ptp_fd);
        int64_t best_br = INT64_MAX;
        uint64_t best_phc = 0;
        uint64_t best_mono = 0;
        for (int i = 0; i < 5; i++) {
            uint64_t m0 = clock_ns(CLOCK_MONOTONIC);
            struct timespec pts;
            if (clock_gettime(phc_cid, &pts) != 0)
                return false;
            uint64_t m1 = clock_ns(CLOCK_MONOTONIC);
            if (m1 < m0)
                continue;
            int64_t br = (int64_t)(m1 - m0);
            if (br < best_br) {
                best_br = br;
                best_phc = (uint64_t)pts.tv_sec * 1000000000ULL + (uint64_t)pts.tv_nsec;
                best_mono = m0 + (m1 - m0) / 2ULL;
            }
        }
        if (best_br < INT64_MAX) {
            out->phc_ns = best_phc;
            out->mono_ns = best_mono;
            out->bracket_ns = best_br;
            out->method = "userspace_bracket";
            return true;
        }
    }
    return false;
}

static bool parse_cpulist(const char *spec, struct sb_ebpf_cfg *cfg)
{
    if (!spec || *spec == '\0')
        return true;

    const char *p = spec;
    bool any = false;
    while (*p) {
        char *end = NULL;
        unsigned long a = strtoul(p, &end, 10);
        if (end == p)
            return false;
        unsigned long b = a;
        if (*end == '-') {
            p = end + 1;
            b = strtoul(p, &end, 10);
            if (end == p || b < a)
                return false;
        }
        if (b >= SB_EBPF_CPU_MASK_WORDS * 64UL)
            return false;
        for (unsigned long c = a; c <= b; c++) {
            cfg->cpu_mask[c >> 6] |= (1ULL << (c & 63UL));
            any = true;
        }
        if (*end == ',') {
            p = end + 1;
        } else if (*end == '\0') {
            break;
        } else {
            return false;
        }
    }
    cfg->filter_cpus = any ? 1U : 0U;
    return true;
}

static int ensure_dir(const char *path)
{
    struct stat st;
    if (stat(path, &st) == 0) {
        if (S_ISDIR(st.st_mode))
            return 0;
        errno = ENOTDIR;
        return -1;
    }
    return mkdir(path, 0755);
}

static struct sb_trace_ctrl *open_or_create_ctrl(const char *trace_dir, int *fd_out)
{
    char path[PATH_MAX];
    int n = snprintf(path, sizeof(path), "%s/ctrl", trace_dir);
    if (n < 0 || (size_t)n >= sizeof(path)) {
        errno = ENAMETOOLONG;
        return NULL;
    }

    int fd = open(path, O_RDWR | O_CREAT, 0644);
    if (fd < 0)
        return NULL;

    struct stat st;
    if (fstat(fd, &st) != 0) {
        close(fd);
        return NULL;
    }

    bool init_needed = (st.st_size < (off_t)sizeof(struct sb_trace_ctrl));
    if (init_needed) {
        if (ftruncate(fd, (off_t)sizeof(struct sb_trace_ctrl)) != 0) {
            close(fd);
            return NULL;
        }
        (void)posix_fallocate(fd, 0, (off_t)sizeof(struct sb_trace_ctrl));
    }

    void *mem = mmap(NULL, sizeof(struct sb_trace_ctrl), PROT_READ | PROT_WRITE,
                     MAP_SHARED | MAP_POPULATE, fd, 0);
    if (mem == MAP_FAILED) {
        mem = mmap(NULL, sizeof(struct sb_trace_ctrl), PROT_READ | PROT_WRITE,
                   MAP_SHARED, fd, 0);
    }
    if (mem == MAP_FAILED) {
        close(fd);
        return NULL;
    }

    struct sb_trace_ctrl *ctrl = (struct sb_trace_ctrl *)mem;
    if (init_needed || ctrl->magic != SB_CTRL_MAGIC) {
        memset(ctrl, 0, sizeof(*ctrl));
        ctrl->magic = SB_CTRL_MAGIC;
        ctrl->version = SB_CTRL_VERSION;
        __atomic_store_n(&ctrl->active, 0U, __ATOMIC_RELEASE);
    }

    *fd_out = fd;
    return ctrl;
}

static int pwrite_all(int fd, const void *buf, size_t len, off_t off)
{
    const uint8_t *p = (const uint8_t *)buf;
    size_t done = 0;
    while (done < len) {
        ssize_t w = pwrite(fd, p + done, len - done, off + (off_t)done);
        if (w < 0) {
            if (errno == EINTR)
                continue;
            return errno ? errno : EIO;
        }
        if (w == 0)
            return EIO;
        done += (size_t)w;
    }
    return 0;
}

static bool init_ring_file(struct ring_file_writer *rw,
                           const char *trace_dir,
                           const char *prefix,
                           uint32_t kind,
                           uint32_t clock_domain,
                           uint64_t tsc_hz_hint,
                           uint32_t pid,
                           uint32_t ifindex,
                           uint32_t hw_rx_ts,
                           const char *driver_name)
{
    char path[PATH_MAX];
    int n = snprintf(path, sizeof(path), "%s/%s_%u.ring", trace_dir, prefix, pid);
    if (n < 0 || (size_t)n >= sizeof(path))
        return false;

    int fd = open(path, O_RDWR | O_CREAT | O_TRUNC, 0644);
    if (fd < 0) {
        fprintf(stderr, "stackbench-ebpf-trace: open(%s) failed: %s\n", path, strerror(errno));
        return false;
    }

    memset(&rw->hdr, 0, sizeof(rw->hdr));
    rw->hdr.magic = SB_RING_MAGIC;
    rw->hdr.version = SB_RING_VERSION;
    rw->hdr.kind = kind;
    rw->hdr.pid = pid;
    rw->hdr.tid = (uint32_t)syscall(SYS_gettid);
    rw->hdr.port_or_worker = ifindex;
    rw->hdr.queue_id = 0;
    rw->hdr.hw_rx_ts = hw_rx_ts;
    rw->hdr.capacity = 0;
    rw->hdr.write_idx = 0;
    rw->hdr.dropped = 0;
    rw->hdr.tsc_hz_hint = tsc_hz_hint;
    memcpy(rw->hdr.reserved, &clock_domain, sizeof(clock_domain));
    if (driver_name && driver_name[0] != '\0') {
        snprintf(rw->hdr.driver_name, sizeof(rw->hdr.driver_name), "%s", driver_name);
    }

    int err = pwrite_all(fd, &rw->hdr, sizeof(rw->hdr), 0);
    if (err != 0) {
        fprintf(stderr, "stackbench-ebpf-trace: write header to %s failed: %s\n",
                path, strerror(err));
        close(fd);
        return false;
    }

    rw->fd = fd;
    rw->write_idx = 0;
    rw->capacity = 0;
    return true;
}

struct flush_buf_ctx {
    struct ring_file_writer *rw;
    union sb_trace_rec *buf;
    size_t count;
    int err;
};

static void flush_buf_drain(struct flush_buf_ctx *fb)
{
    if (fb->count == 0 || fb->err != 0)
        return;
    off_t off = (off_t)(sizeof(struct sb_ring_header) +
                        fb->rw->write_idx * sizeof(union sb_trace_rec));
    int err = pwrite_all(fb->rw->fd, fb->buf, fb->count * sizeof(union sb_trace_rec), off);
    if (err != 0) {
        fb->err = err;
        return;
    }
    fb->rw->write_idx += fb->count;
    fb->count = 0;
}

static void flush_buf_push(struct flush_buf_ctx *fb, const union sb_trace_rec *rec)
{
    if (fb->err != 0)
        return;
    fb->buf[fb->count++] = *rec;
    if (fb->count == FLUSH_BATCH_RECS)
        flush_buf_drain(fb);
}

static void flush_emit_record(struct flush_buf_ctx *fb, const union sb_trace_rec *rec)
{
    if (rec->type == 0)
        return;

    if (rec->type == SB_REC_EBPF_SCHED &&
        (rec->ebpf_sched.subtype == SB_SCHED_IRQ_SPAN ||
         rec->ebpf_sched.subtype == SB_SCHED_SOFTIRQ_SPAN)) {
        bool is_irq = (rec->ebpf_sched.subtype == SB_SCHED_IRQ_SPAN);
        union sb_trace_rec entry_rec;
        union sb_trace_rec exit_rec;

        memset(&entry_rec, 0, sizeof(entry_rec));
        entry_rec.ebpf_sched.type = SB_REC_EBPF_SCHED;
        entry_rec.ebpf_sched.subtype = is_irq ? SB_SCHED_IRQ_ENTRY : SB_SCHED_SOFTIRQ_ENTRY;
        entry_rec.ebpf_sched.cpu = rec->ebpf_sched.cpu;
        entry_rec.ebpf_sched.tid = 0U;
        entry_rec.ebpf_sched.mono_ns = rec->ebpf_sched.prev_state; /* enter_ns */
        entry_rec.ebpf_sched.prev_pid = rec->ebpf_sched.prev_pid;  /* irq/softirq vec */

        memset(&exit_rec, 0, sizeof(exit_rec));
        exit_rec.ebpf_sched.type = SB_REC_EBPF_SCHED;
        exit_rec.ebpf_sched.subtype = is_irq ? SB_SCHED_IRQ_EXIT : SB_SCHED_SOFTIRQ_EXIT;
        exit_rec.ebpf_sched.cpu = rec->ebpf_sched.cpu;
        exit_rec.ebpf_sched.tid = 0U;
        exit_rec.ebpf_sched.mono_ns = rec->ebpf_sched.mono_ns;    /* exit_ns */
        exit_rec.ebpf_sched.prev_pid = rec->ebpf_sched.prev_pid;  /* irq/softirq vec */

        flush_buf_push(fb, &entry_rec);
        flush_buf_push(fb, &exit_rec);
        return;
    }

    flush_buf_push(fb, rec);
}

static int flush_ebpf_logs(struct ring_file_writer *rw,
                           struct collector_bpf *skel,
                           const union sb_trace_rec *log_recs,
                           uint64_t log_total_slots,
                           const union sb_trace_rec *isn_recs,
                           uint32_t n_parts,
                           uint32_t *last_isn_flushed,
                           uint64_t *total_log_dropped)
{
    union sb_trace_rec *staging = malloc(FLUSH_BATCH_RECS * sizeof(union sb_trace_rec));
    if (!staging)
        return ENOMEM;

    struct flush_buf_ctx fb = {
        .rw = rw,
        .buf = staging,
        .count = 0,
        .err = 0,
    };

    /* 1. Flush new CONN_ISN entries from dedicated isn_map */
    uint32_t cur_isn = __atomic_load_n(&skel->bss->g_isn_write_idx, __ATOMIC_ACQUIRE);
    if (cur_isn > SB_ISN_MAP_CAP)
        cur_isn = SB_ISN_MAP_CAP;

    uint32_t isn_i = *last_isn_flushed;
    for (; isn_i < cur_isn; isn_i++) {
        uint8_t rtype = __atomic_load_n(&isn_recs[isn_i].type, __ATOMIC_ACQUIRE);
        if (rtype == 0)
            break; /* concurrent cold-path writer still populating this slot */
        flush_emit_record(&fb, &isn_recs[isn_i]);
        if (fb.err != 0)
            break;
    }
    if (fb.err == 0)
        *last_isn_flushed = isn_i;

    /* 2. Flush all per-CPU log_map partitions (expanding IRQ/SOFTIRQ spans) */
    for (uint32_t p = 0; p < n_parts && fb.err == 0; p++) {
        uint32_t base = skel->bss->g_log_parts[p].base;
        uint32_t cap = skel->bss->g_log_parts[p].cap;
        uint32_t used = __atomic_load_n(&skel->bss->g_log_parts[p].write_idx, __ATOMIC_ACQUIRE);
        uint32_t dropped = __atomic_load_n(&skel->bss->g_log_parts[p].dropped, __ATOMIC_ACQUIRE);

        if (used > cap)
            used = cap;
        if ((uint64_t)base + (uint64_t)used > log_total_slots) {
            used = (base < log_total_slots) ? (uint32_t)(log_total_slots - base) : 0U;
        }

        for (uint32_t j = 0; j < used && fb.err == 0; j++) {
            flush_emit_record(&fb, &log_recs[base + j]);
        }

        *total_log_dropped += (uint64_t)dropped;
        skel->bss->g_log_parts[p].write_idx = 0U;
        skel->bss->g_log_parts[p].dropped = 0U;
    }

    flush_buf_drain(&fb);
    free(staging);

    if (fb.err != 0) {
        fprintf(stderr, "stackbench-ebpf-trace: flush write error: %s\n", strerror(fb.err));
        return fb.err;
    }

    rw->capacity = rw->write_idx;
    rw->hdr.capacity = rw->capacity;
    rw->hdr.write_idx = rw->write_idx;
    /* Every record BPF dropped so far (full log partitions, full isn_map): the ring's own count */
    rw->hdr.dropped = *total_log_dropped +
        (uint64_t)__atomic_load_n(&skel->bss->g_isn_dropped, __ATOMIC_ACQUIRE);
    int hdr_err = pwrite_all(rw->fd, &rw->hdr, sizeof(rw->hdr), 0);
    if (hdr_err != 0) {
        fprintf(stderr, "stackbench-ebpf-trace: header update failed: %s\n", strerror(hdr_err));
        return hdr_err;
    }
    return 0;
}

/* ============================================================================
 * In-kernel tracer (/dev/sb_ktrace, tests/trace/kernel): configured at start,
 * started on window open, stopped on window close, its per-CPU parts appended
 * to ktrace_<pid>.ring (SB_RING_CLOCK_TSC) with CLOCK_SYNC anchors taken right
 * before START and right after STOP (and every --phc-sync-ms in a window). With
 * hw_rx_ts each anchor also maps the NIC's PHC to TSC (SB_CLOCK_SYNC_HAS_PHC_NS),
 * for the t0_hw of the RX records.
 * ============================================================================ */

#define KTRACE_SYNC_TRIES 8
#define PHC_SYNC_SAMPLES  25   /* PTP_MAX_SAMPLES */

struct ktrace_state {
    int fd;
    struct sb_ktrace_shm *shm;
    size_t map_bytes;
    const union sb_trace_rec *recs;
    struct ring_file_writer rw;
    uint64_t dropped;
    uint64_t netif_stamps;
    uint64_t rx_tstamp_overwritten;
    uint64_t rx_hwtstamp_seen;
    uint64_t rx_no_t1;
    uint32_t flags;
    uint32_t windows;
    int ptp_fd;                 /* the port's PHC with hw_rx_ts, else -1 */
    uint64_t *phc_widths;       /* width_ns of every PHC anchor */
    size_t n_phc, cap_phc;
};

static inline uint64_t rdtsc_ordered(void)
{
    uint32_t lo, hi;
    __asm__ volatile("lfence; rdtsc; lfence" : "=a"(lo), "=d"(hi) : : "memory");
    return ((uint64_t)hi << 32) | lo;
}

/* netif_rx (afpacket): the kernel writes the RX records at netif_receive_skb too. */
static int ktrace_open(struct ktrace_state *kt, const struct sb_ebpf_cfg *cfg, uint32_t mb, bool netif_rx)
{
    memset(kt, 0, sizeof(*kt));
    kt->ptp_fd = -1;
    kt->fd = open("/dev/sb_ktrace", O_RDWR | O_CLOEXEC);
    if (kt->fd < 0) {
        fprintf(stderr, "stackbench-ebpf-trace: open(/dev/sb_ktrace) failed: %s "
                "(--ktrace needs a guest kernel with tests/trace/kernel's patches)\n", strerror(errno));
        return -1;
    }
    struct sb_ktrace_cfg kc;
    memset(&kc, 0, sizeof(kc));
    kc.abi_version = SB_KTRACE_ABI_VERSION;
    kc.flags = SB_KTRACE_F_RX_TSC | (netif_rx ? SB_KTRACE_F_NETIF_RX : 0U);
    kt->flags = kc.flags;
    kc.target_ifindex = cfg->target_ifindex;
    kc.target_srv_port = cfg->target_srv_port;
    for (uint32_t w = 0; w < SB_KTRACE_CPU_MASK_WORDS; w++)
        kc.cpu_mask[w] = cfg->filter_cpus ? cfg->cpu_mask[w] : ~0ULL;
    kc.buf_bytes = (uint64_t)mb * 1024ULL * 1024ULL;
    if (ioctl(kt->fd, SB_KTRACE_IOC_CONFIG, &kc) != 0) {
        int e = errno;
        fprintf(stderr, "stackbench-ebpf-trace: SB_KTRACE_IOC_CONFIG (flags 0x%x) failed: %s%s\n", kc.flags,
                strerror(e), netif_rx && e == EINVAL ?
                " (--mode afpacket needs a kernel with SB_KTRACE_F_NETIF_RX, tests/trace/kernel's 0003 patch)" : "");
        return -1;
    }
    long page = sysconf(_SC_PAGESIZE);
    size_t hdr_bytes = (sizeof(struct sb_ktrace_shm) + (size_t)page - 1) & ~((size_t)page - 1);
    void *hdr = mmap(NULL, hdr_bytes, PROT_READ, MAP_SHARED, kt->fd, 0);
    if (hdr == MAP_FAILED) {
        fprintf(stderr, "stackbench-ebpf-trace: mmap(/dev/sb_ktrace header) failed: %s\n", strerror(errno));
        return -1;
    }
    const struct sb_ktrace_shm *h = hdr;
    if (h->magic != SB_KTRACE_SHM_MAGIC || h->abi_version != SB_KTRACE_ABI_VERSION ||
        h->rec_size != sizeof(union sb_trace_rec) || h->n_parts > SB_KTRACE_MAX_PARTS ||
        h->rec_offset != hdr_bytes) {
        fprintf(stderr, "stackbench-ebpf-trace: /dev/sb_ktrace: unexpected header (magic 0x%08x abi %u "
                "rec_size %u n_parts %u rec_offset %llu)\n", h->magic, h->abi_version, h->rec_size,
                h->n_parts, (unsigned long long)h->rec_offset);
        munmap(hdr, hdr_bytes);
        errno = EPROTO;
        return -1;
    }
    kt->map_bytes = (size_t)h->rec_offset + (size_t)h->n_recs * sizeof(union sb_trace_rec);
    munmap(hdr, hdr_bytes);
    void *mem = mmap(NULL, kt->map_bytes, PROT_READ, MAP_SHARED, kt->fd, 0);
    if (mem == MAP_FAILED) {
        fprintf(stderr, "stackbench-ebpf-trace: mmap(/dev/sb_ktrace, %zu bytes) failed: %s\n",
                kt->map_bytes, strerror(errno));
        return -1;
    }
    kt->shm = mem;
    kt->recs = (const union sb_trace_rec *)((const uint8_t *)mem + kt->shm->rec_offset);
    return 0;
}

static void ktrace_close(struct ktrace_state *kt)
{
    if (kt->shm)
        munmap(kt->shm, kt->map_bytes);
    if (kt->fd >= 0)
        close(kt->fd);
    if (kt->rw.fd > 0)
        close(kt->rw.fd);
    free(kt->phc_widths);
    kt->phc_widths = NULL;
    kt->shm = NULL;
    kt->fd = -1;
}

static int ktrace_append(struct ktrace_state *kt, const union sb_trace_rec *recs, uint64_t n)
{
    if (n == 0)
        return 0;
    off_t off = (off_t)(sizeof(struct sb_ring_header) + kt->rw.write_idx * sizeof(union sb_trace_rec));
    int err = pwrite_all(kt->rw.fd, recs, (size_t)n * sizeof(union sb_trace_rec), off);
    if (err == 0)
        kt->rw.write_idx += n;
    return err;
}

/* The tightest of KTRACE_SYNC_TRIES rdtsc / clock / rdtsc brackets: *tsc = its rdtsc midpoint. */
static uint64_t tsc_bracket(clockid_t cid, uint64_t *tsc, uint64_t *lo_out, uint64_t *mid_out)
{
    uint64_t best = UINT64_MAX, ns = 0;
    for (int i = 0; i < KTRACE_SYNC_TRIES; i++) {
        struct timespec ts;
        uint64_t lo = rdtsc_ordered();
        clock_gettime(cid, &ts);
        uint64_t mid = rdtsc_ordered();
        if (mid - lo < best) {
            best = mid - lo;
            ns = (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
            *tsc = lo + (mid - lo) / 2;
            if (lo_out)
                *lo_out = lo;
            if (mid_out)
                *mid_out = mid;
        }
    }
    return ns;
}

/*
 * PHC -> TSC: PTP_SYS_OFFSET_EXTENDED with PHC_SYNC_SAMPLES (CLOCK_REALTIME,
 * PHC, CLOCK_REALTIME) samples between two rdtsc / CLOCK_REALTIME / rdtsc
 * brackets; the narrowest sample's REALTIME midpoint goes to TSC on the line
 * through the two brackets. *phc_ns = its PHC reading, *width_ns = its width.
 */
static int sample_phc_tsc(int ptp_fd, uint64_t *phc_ns, uint64_t *tsc, uint64_t *width_ns)
{
    struct ptp_sys_offset_extended ext;
    uint64_t tsc_a, tsc_b;
    memset(&ext, 0, sizeof(ext));
    ext.n_samples = PHC_SYNC_SAMPLES;
    uint64_t rt_a = tsc_bracket(CLOCK_REALTIME, &tsc_a, NULL, NULL);
    int rc = ioctl(ptp_fd, PTP_SYS_OFFSET_EXTENDED, &ext);
    int e = errno;
    uint64_t rt_b = tsc_bracket(CLOCK_REALTIME, &tsc_b, NULL, NULL);
    if (rc != 0)
        return e;
    if (rt_b <= rt_a || tsc_b <= tsc_a)
        return ERANGE;
    uint64_t best = UINT64_MAX, best_rt = 0, best_phc = 0;
    for (unsigned int i = 0; i < ext.n_samples; i++) {
        uint64_t pre = ptp_time_to_ns(&ext.ts[i][0]);
        uint64_t post = ptp_time_to_ns(&ext.ts[i][2]);
        if (post < pre || post - pre >= best)
            continue;
        best = post - pre;
        best_rt = pre + best / 2;
        best_phc = ptp_time_to_ns(&ext.ts[i][1]);
    }
    if (best == UINT64_MAX || best_rt < rt_a || best_rt > rt_b)
        return ERANGE;
    *phc_ns = best_phc;
    *tsc = tsc_a + (uint64_t)((long double)(best_rt - rt_a) * (long double)(tsc_b - tsc_a) /
                              (long double)(rt_b - rt_a));
    *width_ns = best;
    return 0;
}

/* One CLOCK_SYNC: the TSC/MONO anchor, plus the PHC anchor when the port's PHC is open. */
static int ktrace_clock_sync(struct ktrace_state *kt)
{
    union sb_trace_rec rec;
    uint64_t tsc_mono, lo = 0, mid = 0;
    memset(&rec, 0, sizeof(rec));
    rec.clock_sync.type = SB_REC_CLOCK_SYNC;
    rec.clock_sync.cpu = (uint16_t)sched_getcpu();
    rec.clock_sync.tid = (uint32_t)syscall(SYS_gettid);
    rec.clock_sync.mono_ns = tsc_bracket(CLOCK_MONOTONIC, &tsc_mono, &lo, &mid);
    rec.clock_sync.rdtsc_lo = lo;
    rec.clock_sync.rdtsc_mid = mid;
    rec.clock_sync.rdtsc_hi = mid;
    if (kt->ptp_fd >= 0) {
        uint64_t phc_ns, tsc, width;
        int e = sample_phc_tsc(kt->ptp_fd, &phc_ns, &tsc, &width);
        if (e != 0) {
            fprintf(stderr, "stackbench-ebpf-trace: PHC sample (PTP_SYS_OFFSET_EXTENDED) failed: %s\n",
                    strerror(e));
            return e;
        }
        if (kt->n_phc == kt->cap_phc) {
            size_t cap = kt->cap_phc ? kt->cap_phc * 2 : 256;
            uint64_t *w = realloc(kt->phc_widths, cap * sizeof(*w));
            if (!w)
                return ENOMEM;
            kt->phc_widths = w;
            kt->cap_phc = cap;
        }
        kt->phc_widths[kt->n_phc++] = width;
        rec.clock_sync.flags = SB_CLOCK_SYNC_HAS_PHC_NS;
        rec.clock_sync.nic_clk_ticks = phc_ns;
        rec.clock_sync.rdtsc_hi = tsc;
        rec.clock_sync.aux = width;
    }
    return ktrace_append(kt, &rec, 1);
}

static int ktrace_start(struct ktrace_state *kt)
{
    int err = ktrace_clock_sync(kt);
    if (err != 0)
        return err;
    if (ioctl(kt->fd, SB_KTRACE_IOC_START, 0) != 0)
        return errno;
    return 0;
}

/* STOP (the kernel waits until no hook still writes), anchor, then every part's records. */
static int ktrace_stop_flush(struct ktrace_state *kt)
{
    if (ioctl(kt->fd, SB_KTRACE_IOC_STOP, 0) != 0)
        return errno;
    int err = ktrace_clock_sync(kt);
    const struct sb_ktrace_shm *shm = kt->shm;
    for (uint32_t p = 0; p < shm->n_parts && err == 0; p++) {
        const struct sb_ktrace_part *part = &shm->parts[p];
        uint64_t used = part->write_idx < part->cap ? part->write_idx : part->cap;
        err = ktrace_append(kt, kt->recs + part->base, used);
        kt->dropped += part->dropped;
        kt->netif_stamps += part->netif_stamps;
    }
    kt->rx_tstamp_overwritten += shm->rx_tstamp_overwritten;
    kt->rx_hwtstamp_seen += shm->rx_hwtstamp_seen;
    kt->rx_no_t1 += shm->rx_no_t1;
    kt->windows++;
    kt->rw.hdr.capacity = kt->rw.write_idx;
    kt->rw.hdr.write_idx = kt->rw.write_idx;
    kt->rw.hdr.dropped = kt->dropped;
    int hdr_err = pwrite_all(kt->rw.fd, &kt->rw.hdr, sizeof(kt->rw.hdr), 0);
    return err ? err : hdr_err;
}

struct nic_probe_state {
    char driver_name[32];
    uint32_t ifindex;
    int phc_index;
    int ptp_fd;
    bool hw_rx_ts;
    bool has_hwtstamp_config;
    struct hwtstamp_config hwtstamp;   /* SIOCGHWTSTAMP, as the port's owner set it */
    char iface[IFNAMSIZ];
};

/*
 * Check, never set, the port's RX hardware timestamping: whoever owns the port
 * (the guest's hwtstamp step, Rhea's knob) sets rx_filter. hw_rx_ts = the
 * filter is HWTSTAMP_FILTER_ALL, the port has a PHC and /dev/ptp<phc_index>
 * opens (kept open in ptp_fd for the PHC samples).
 */
static void probe_nic_hw_ts(const char *iface, struct nic_probe_state *st)
{
    memset(st, 0, sizeof(*st));
    st->phc_index = -1;
    st->ptp_fd = -1;
    if (!iface || iface[0] == '\0')
        return;

    snprintf(st->iface, sizeof(st->iface), "%s", iface);
    st->ifindex = if_nametoindex(iface);
    if (st->ifindex == 0) {
        fprintf(stderr, "stackbench-ebpf-trace: interface '%s' not found: %s\n",
                iface, strerror(errno));
        return;
    }

    int sock = socket(AF_INET, SOCK_DGRAM, 0);
    if (sock < 0) {
        fprintf(stderr, "stackbench-ebpf-trace: socket() failed: %s\n", strerror(errno));
        return;
    }

    /* 1. ETHTOOL_GDRVINFO -> driver_name */
    struct ethtool_drvinfo drvinfo;
    memset(&drvinfo, 0, sizeof(drvinfo));
    drvinfo.cmd = ETHTOOL_GDRVINFO;
    struct ifreq ifr;
    memset(&ifr, 0, sizeof(ifr));
    snprintf(ifr.ifr_name, sizeof(ifr.ifr_name), "%s", iface);
    ifr.ifr_data = (char *)&drvinfo;
    if (ioctl(sock, SIOCETHTOOL, &ifr) == 0) {
        snprintf(st->driver_name, sizeof(st->driver_name), "%s", drvinfo.driver);
    } else {
        fprintf(stderr, "stackbench-ebpf-trace: ETHTOOL_GDRVINFO on %s failed: %s\n",
                iface, strerror(errno));
    }

    /* 2. ETHTOOL_GET_TS_INFO -> phc_index */
    struct ethtool_ts_info ts_info;
    memset(&ts_info, 0, sizeof(ts_info));
    ts_info.cmd = ETHTOOL_GET_TS_INFO;
    memset(&ifr, 0, sizeof(ifr));
    snprintf(ifr.ifr_name, sizeof(ifr.ifr_name), "%s", iface);
    ifr.ifr_data = (char *)&ts_info;
    if (ioctl(sock, SIOCETHTOOL, &ifr) == 0) {
        st->phc_index = ts_info.phc_index;
    } else {
        fprintf(stderr, "stackbench-ebpf-trace: ETHTOOL_GET_TS_INFO on %s failed: %s\n",
                iface, strerror(errno));
    }

    /* 3. SIOCGHWTSTAMP -> the port's rx_filter / tx_type */
    memset(&ifr, 0, sizeof(ifr));
    snprintf(ifr.ifr_name, sizeof(ifr.ifr_name), "%s", iface);
    ifr.ifr_data = (char *)&st->hwtstamp;
    if (ioctl(sock, SIOCGHWTSTAMP, &ifr) == 0) {
        st->has_hwtstamp_config = true;
    } else {
        fprintf(stderr, "stackbench-ebpf-trace: SIOCGHWTSTAMP on %s failed: %s\n",
                iface, strerror(errno));
    }
    close(sock);

    bool filter_all = st->has_hwtstamp_config && st->hwtstamp.rx_filter == HWTSTAMP_FILTER_ALL;
    if (!filter_all || st->phc_index < 0) {
        fprintf(stderr,
                "stackbench-ebpf-trace: NIC %s (driver=%s): rx_filter %d (ALL=%d) phc_index %d; "
                "hw_rx_ts=false\n",
                iface, st->driver_name[0] ? st->driver_name : "unknown",
                st->has_hwtstamp_config ? st->hwtstamp.rx_filter : -1, HWTSTAMP_FILTER_ALL,
                st->phc_index);
        return;
    }

    /* 4. Open /dev/ptp<phc_index> */
    char ptp_path[64];
    snprintf(ptp_path, sizeof(ptp_path), "/dev/ptp%d", st->phc_index);
    st->ptp_fd = open(ptp_path, O_RDONLY | O_CLOEXEC);
    if (st->ptp_fd < 0) {
        fprintf(stderr, "stackbench-ebpf-trace: open(%s) failed (%s); hw_rx_ts=false\n",
                ptp_path, strerror(errno));
        return;
    }
    st->hw_rx_ts = true;
}

static void close_nic_ptp(struct nic_probe_state *st)
{
    if (st->ptp_fd >= 0) {
        close(st->ptp_fd);
        st->ptp_fd = -1;
    }
}

static void write_json_escaped(FILE *fp, const char *s)
{
    fputc('"', fp);
    if (s) {
        for (const unsigned char *p = (const unsigned char *)s; *p; p++) {
            if (*p == '"' || *p == '\\') {
                fputc('\\', fp);
                fputc((int)*p, fp);
            } else if (*p >= 0x20 && *p < 0x7f) {
                fputc((int)*p, fp);
            }
        }
    }
    fputc('"', fp);
}

static void clear_cpulist_from_set(const char *spec, cpu_set_t *mask, bool *changed)
{
    if (!spec)
        return;
    const char *p = spec;
    while (*p) {
        while (*p == ' ' || *p == '\t' || *p == '\n' || *p == '\r')
            p++;
        if (*p == '\0')
            break;
        char *end = NULL;
        unsigned long a = strtoul(p, &end, 10);
        if (end == p)
            break;
        unsigned long b = a;
        if (*end == '-') {
            p = end + 1;
            b = strtoul(p, &end, 10);
            if (end == p || b < a)
                break;
        }
        for (unsigned long c = a; c <= b && c < (unsigned long)CPU_SETSIZE; c++) {
            if (CPU_ISSET((int)c, mask)) {
                CPU_CLR((int)c, mask);
                *changed = true;
            }
        }
        while (*end == ' ' || *end == '\t' || *end == '\n' || *end == '\r')
            end++;
        if (*end == ',') {
            p = end + 1;
        } else {
            break;
        }
    }
}

static void exclude_monitored_cpus(const struct sb_ebpf_cfg *cfg)
{
    if (!cfg || !cfg->filter_cpus)
        return;

    cpu_set_t mask;
    CPU_ZERO(&mask);
    if (sched_getaffinity(0, sizeof(mask), &mask) != 0)
        return;

    bool changed = false;
    unsigned int limit = SB_EBPF_CPU_MASK_WORDS * 64U;
    if (limit > (unsigned int)CPU_SETSIZE)
        limit = (unsigned int)CPU_SETSIZE;

    for (unsigned int cpu = 0; cpu < limit; cpu++) {
        if (!((cfg->cpu_mask[cpu >> 6] >> (cpu & 63U)) & 1ULL))
            continue;

        if (CPU_ISSET((int)cpu, &mask)) {
            CPU_CLR((int)cpu, &mask);
            changed = true;
        }

        /* Also exclude all SMT siblings of each monitored CPU. */
        char sib_path[128];
        snprintf(sib_path, sizeof(sib_path),
                 "/sys/devices/system/cpu/cpu%u/topology/thread_siblings_list", cpu);
        int sfd = open(sib_path, O_RDONLY);
        if (sfd >= 0) {
            char buf[256];
            ssize_t r = read(sfd, buf, sizeof(buf) - 1);
            close(sfd);
            if (r > 0) {
                buf[r] = '\0';
                clear_cpulist_from_set(buf, &mask, &changed);
            }
        }
    }

    if (changed && CPU_COUNT(&mask) > 0) {
        (void)sched_setaffinity(0, sizeof(mask), &mask);
    }
}

static uint32_t configure_log_partitions(struct collector_bpf *skel,
                                         const struct sb_ebpf_cfg *cfg,
                                         uint64_t total_slots)
{
    memset((void *)skel->bss->g_cpu_to_part, 0, sizeof(skel->bss->g_cpu_to_part));
    memset((void *)skel->bss->g_log_parts, 0, sizeof(skel->bss->g_log_parts));

    if (cfg->filter_cpus) {
        uint32_t mon_cpus[SB_MAX_CPUS];
        bool is_monitored[SB_MAX_CPUS];
        memset(is_monitored, 0, sizeof(is_monitored));
        uint32_t k = 0U;

        for (uint32_t c = 0; c < SB_MAX_CPUS; c++) {
            if ((cfg->cpu_mask[c >> 6] >> (c & 63U)) & 1ULL) {
                mon_cpus[k++] = c;
                is_monitored[c] = true;
            }
        }

        if (k >= 1U && k < SB_MAX_LOG_PARTS) {
            uint64_t mon_total = (total_slots * 9ULL) / 10ULL;
            uint32_t per_cpu = (uint32_t)(mon_total / (uint64_t)k);
            uint32_t offset = 0U;

            for (uint32_t i = 0; i < k; i++) {
                uint32_t cpu = mon_cpus[i];
                skel->bss->g_cpu_to_part[cpu] = (uint8_t)i;
                skel->bss->g_log_parts[i].base = offset;
                skel->bss->g_log_parts[i].cap = per_cpu;
                skel->bss->g_log_parts[i].write_idx = 0U;
                skel->bss->g_log_parts[i].dropped = 0U;
                offset += per_cpu;
            }

            uint32_t fallback_part = k;
            for (uint32_t c = 0; c < SB_MAX_CPUS; c++) {
                if (!is_monitored[c])
                    skel->bss->g_cpu_to_part[c] = (uint8_t)fallback_part;
            }
            skel->bss->g_log_parts[fallback_part].base = offset;
            skel->bss->g_log_parts[fallback_part].cap = (uint32_t)(total_slots - (uint64_t)offset);
            skel->bss->g_log_parts[fallback_part].write_idx = 0U;
            skel->bss->g_log_parts[fallback_part].dropped = 0U;
            return k + 1U;
        }
    }

    long ncpus_l = sysconf(_SC_NPROCESSORS_CONF);
    uint32_t n_parts = (ncpus_l > 0) ? (uint32_t)ncpus_l : 1U;
    if (n_parts > SB_MAX_LOG_PARTS)
        n_parts = SB_MAX_LOG_PARTS;

    uint32_t per_part = (uint32_t)(total_slots / (uint64_t)n_parts);
    uint32_t rem = (uint32_t)(total_slots % (uint64_t)n_parts);
    uint32_t offset = 0U;

    for (uint32_t i = 0; i < n_parts; i++) {
        uint32_t cap = per_part + (i < rem ? 1U : 0U);
        skel->bss->g_log_parts[i].base = offset;
        skel->bss->g_log_parts[i].cap = cap;
        skel->bss->g_log_parts[i].write_idx = 0U;
        skel->bss->g_log_parts[i].dropped = 0U;
        offset += cap;
    }
    for (uint32_t c = 0; c < SB_MAX_CPUS; c++) {
        skel->bss->g_cpu_to_part[c] = (uint8_t)(c % n_parts);
    }
    return n_parts;
}

static int sync_mux_target_tids(const char *trace_dir, struct collector_bpf *skel)
{
    if (!trace_dir || !skel || !skel->bss)
        return -1;

    DIR *dir = opendir(trace_dir);
    if (!dir) {
        fprintf(stderr, "stackbench-ebpf-trace: opendir(%s) failed: %s\n",
                trace_dir, strerror(errno));
        return -1;
    }

    uint32_t tids[1024];
    uint32_t n_tids = 0U;
    uint32_t mux_files_seen = 0U;
    struct dirent *ent;

    while ((ent = readdir(dir)) != NULL) {
        const char *name = ent->d_name;
        size_t len = strlen(name);
        if (len <= 9U || strncmp(name, "mux_", 4) != 0 ||
            strcmp(name + len - 5U, ".ring") != 0)
            continue;

        mux_files_seen++;

        char path[PATH_MAX];
        int n = snprintf(path, sizeof(path), "%s/%s", trace_dir, name);
        if (n <= 0 || (size_t)n >= sizeof(path))
            continue;

        int fd = open(path, O_RDONLY);
        if (fd < 0)
            continue;

        struct sb_ring_header hdr;
        ssize_t r = read(fd, &hdr, sizeof(hdr));
        close(fd);

        if (r != (ssize_t)sizeof(hdr))
            continue;
        if (hdr.magic != SB_RING_MAGIC ||
            (hdr.version != SB_RING_VERSION && hdr.version != SB_RING_VERSION_COMPACT &&
             hdr.version != SB_RING_VERSION_FRAMED) ||
            hdr.kind != SB_RING_MUX || hdr.tid == 0U)
            continue;

        bool dup = false;
        for (uint32_t i = 0; i < n_tids; i++) {
            if (tids[i] == hdr.tid) {
                dup = true;
                break;
            }
        }
        if (!dup && n_tids < 1024U)
            tids[n_tids++] = hdr.tid;
    }
    closedir(dir);

    if (mux_files_seen > 0U && n_tids == 0U) {
        fprintf(stderr,
                "stackbench-ebpf-trace: found %u mux_*.ring file(s) in %s but 0 valid TIDs "
                "(corrupt header or tid==0); refusing unfiltered fallback\n",
                mux_files_seen, trace_dir);
        return -1;
    }

    if (n_tids == 0U) {
        skel->bss->g_single_target_tid = 0U;
        __atomic_store_n(&skel->bss->g_single_target_flags, 0U, __ATOMIC_RELEASE);
        __atomic_store_n(&skel->bss->g_target_tid_count, 0U, __ATOMIC_RELEASE);
        return 0;
    }

    if (n_tids == 1U) {
        skel->bss->g_single_target_tid = tids[0];
        __atomic_store_n(&skel->bss->g_single_target_flags, 0U, __ATOMIC_RELEASE);
        __atomic_store_n(&skel->bss->g_target_tid_count, 1U, __ATOMIC_RELEASE);
        return 1;
    }

    int map_fd = bpf_map__fd(skel->maps.target_tid_map);
    if (map_fd < 0) {
        fprintf(stderr, "stackbench-ebpf-trace: target_tid_map fd invalid\n");
        return -1;
    }

    /* Clear any stale entries from an earlier pulse before populating. */
    uint32_t cur_key = 0, next_key = 0;
    while (bpf_map_get_next_key(map_fd, NULL, &next_key) == 0) {
        cur_key = next_key;
        (void)bpf_map_delete_elem(map_fd, &cur_key);
    }

    uint32_t val = 1U; /* bit0=tracked; bits 1|2 cleared for fresh window */
    uint32_t inserted = 0U;
    uint32_t last_tid = 0U;
    for (uint32_t i = 0; i < n_tids; i++) {
        if (bpf_map_update_elem(map_fd, &tids[i], &val, BPF_ANY) == 0) {
            inserted++;
            last_tid = tids[i];
        }
    }

    if (inserted == 0U) {
        fprintf(stderr,
                "stackbench-ebpf-trace: failed to insert any target TIDs into target_tid_map\n");
        return -1;
    }
    if (inserted == 1U) {
        skel->bss->g_single_target_tid = last_tid;
        __atomic_store_n(&skel->bss->g_single_target_flags, 0U, __ATOMIC_RELEASE);
        __atomic_store_n(&skel->bss->g_target_tid_count, 1U, __ATOMIC_RELEASE);
        return 1;
    }

    skel->bss->g_single_target_tid = 0U;
    __atomic_store_n(&skel->bss->g_single_target_flags, 0U, __ATOMIC_RELEASE);
    __atomic_store_n(&skel->bss->g_target_tid_count, inserted, __ATOMIC_RELEASE);
    return (int)inserted;
}

static int cmp_u64(const void *a, const void *b)
{
    uint64_t x = *(const uint64_t *)a, y = *(const uint64_t *)b;
    return x < y ? -1 : x > y;
}

/* "phc_tsc_sync": the ktrace PHC anchors' count and width distribution (nearest rank). */
static void write_phc_tsc_sync(FILE *fp, const struct ktrace_state *kt)
{
    size_t n = kt->n_phc;
    fprintf(fp, "  \"phc_tsc_sync\": {\"n\": %zu", n);
    uint64_t *w = n ? malloc(n * sizeof(*w)) : NULL;
    if (w) {
        memcpy(w, kt->phc_widths, n * sizeof(*w));
        qsort(w, n, sizeof(*w), cmp_u64);
        static const unsigned int pct[] = { 50, 90, 99 };
        fprintf(fp, ", \"width_ns\": {\"min\": %llu", (unsigned long long)w[0]);
        for (size_t i = 0; i < sizeof(pct) / sizeof(pct[0]); i++) {
            size_t rank = (n * pct[i] + 99) / 100;
            fprintf(fp, ", \"p%u\": %llu", pct[i], (unsigned long long)w[rank ? rank - 1 : 0]);
        }
        fprintf(fp, ", \"max\": %llu}", (unsigned long long)w[n - 1]);
        free(w);
    } else {
        fprintf(fp, ", \"width_ns\": null");
    }
    fprintf(fp, "},\n");
}

static void write_ebpf_meta_json(const char *trace_dir,
                                 const char *mode,
                                 uint32_t pid,
                                 const struct nic_probe_state *nic,
                                 const struct ring_file_writer *rw,
                                 uint32_t target_tid_count,
                                 uint64_t bpf_dropped,
                                 bool sw_rx_ts,
                                 int64_t mono_minus_rt_ns,
                                 const struct phc_sync_sample *samples,
                                 size_t n_samples,
                                 const struct ktrace_state *kt)
{
    char tmp_path[PATH_MAX];
    char final_path[PATH_MAX];
    if (snprintf(tmp_path, sizeof(tmp_path), "%s/ebpf_meta.json.tmp", trace_dir) >= (int)sizeof(tmp_path))
        return;
    if (snprintf(final_path, sizeof(final_path), "%s/ebpf_meta.json", trace_dir) >= (int)sizeof(final_path))
        return;

    FILE *fp = fopen(tmp_path, "w");
    if (!fp)
        return;

    fprintf(fp, "{\n");
    fprintf(fp, "  \"mode\": ");
    write_json_escaped(fp, mode);
    fprintf(fp, ",\n");
    fprintf(fp, "  \"pid\": %u,\n", pid);
    fprintf(fp, "  \"iface\": ");
    write_json_escaped(fp, nic->iface);
    fprintf(fp, ",\n");
    fprintf(fp, "  \"ifindex\": %u,\n", nic->ifindex);
    fprintf(fp, "  \"driver_name\": ");
    write_json_escaped(fp, nic->driver_name[0] ? nic->driver_name : "unknown");
    fprintf(fp, ",\n");
    fprintf(fp, "  \"phc_index\": %d,\n", nic->phc_index);
    fprintf(fp, "  \"hw_rx_ts\": %s,\n", nic->hw_rx_ts ? "true" : "false");
    if (nic->has_hwtstamp_config)
        fprintf(fp, "  \"hwtstamp_config\": {\"rx_filter\": %d, \"tx_type\": %d},\n",
                nic->hwtstamp.rx_filter, nic->hwtstamp.tx_type);
    else
        fprintf(fp, "  \"hwtstamp_config\": null,\n");
    fprintf(fp, "  \"sw_rx_ts\": %s,\n", sw_rx_ts ? "true" : "false");
    fprintf(fp, "  \"mono_minus_realtime_ns\": %lld,\n", (long long)mono_minus_rt_ns);
    fprintf(fp, "  \"records_written\": %llu,\n", (unsigned long long)rw->write_idx);
    fprintf(fp, "  \"dropped\": %llu,\n", (unsigned long long)rw->hdr.dropped);
    fprintf(fp, "  \"bpf_dropped\": %llu,\n", (unsigned long long)bpf_dropped);
    fprintf(fp, "  \"target_tid_count\": %u,\n", target_tid_count);
    if (kt) {
        fprintf(fp, "  \"ktrace_flags\": %u,\n", kt->flags);
        fprintf(fp, "  \"ktrace\": {\"windows\": %u, \"records_written\": %llu, "
                "\"dropped\": %llu, \"netif_stamps\": %llu, \"rx_tstamp_overwritten\": %llu, "
                "\"rx_hwtstamp_seen\": %llu, \"rx_no_t1\": %llu, \"tsc_khz\": %llu},\n",
                kt->windows,
                (unsigned long long)kt->rw.write_idx, (unsigned long long)kt->dropped,
                (unsigned long long)kt->netif_stamps, (unsigned long long)kt->rx_tstamp_overwritten,
                (unsigned long long)kt->rx_hwtstamp_seen, (unsigned long long)kt->rx_no_t1,
                (unsigned long long)kt->shm->tsc_khz);
        write_phc_tsc_sync(fp, kt);
    }
    fprintf(fp, "  \"phc_sync\": [\n");
    for (size_t i = 0; i < n_samples; i++) {
        fprintf(fp, "    {\"phc_ns\": %llu, \"mono_ns\": %llu, \"bracket_ns\": %lld, \"method\": ",
                (unsigned long long)samples[i].phc_ns,
                (unsigned long long)samples[i].mono_ns,
                (long long)samples[i].bracket_ns);
        write_json_escaped(fp, samples[i].method ? samples[i].method : "unknown");
        fprintf(fp, "}%s\n", (i + 1 < n_samples) ? "," : "");
    }
    fprintf(fp, "  ]\n");
    fprintf(fp, "}\n");

    fclose(fp);
    (void)rename(tmp_path, final_path);
}

static void usage(const char *prog)
{
    fprintf(stderr,
            "Usage: %s --trace-dir <dir> --mode <linux|dpdk|afpacket> "
            "[--iface <dev>] [--cpus <list>] [--srv-port <port>] "
            "[--ebpf-ring-mb <N>] [--ring-mb <N>] "
            "[--ktrace tsc] [--ktrace-mb <N>] [--phc-sync-ms <N>]\n",
            prog);
}

enum {
    OPT_EBPF_RING_MB = 256,
    OPT_KTRACE,
    OPT_KTRACE_MB,
    OPT_PHC_SYNC_MS,
};

#define DEFAULT_KTRACE_MB 384U

int main(int argc, char **argv)
{
    const char *trace_dir = NULL;
    const char *mode = NULL;
    const char *iface = NULL;
    const char *cpus_spec = NULL;
    uint32_t srv_port = 0;
    uint32_t ebpf_ring_mb = DEFAULT_EBPF_RING_MB;
    bool ktrace_on = false;
    uint32_t ktrace_mb = DEFAULT_KTRACE_MB;
    uint32_t phc_sync_ms = 0;   /* 0: PHC anchors at START and STOP only */

    static const struct option long_opts[] = {
        { "trace-dir",    required_argument, NULL, 'd' },
        { "mode",         required_argument, NULL, 'm' },
        { "iface",        required_argument, NULL, 'i' },
        { "cpus",         required_argument, NULL, 'c' },
        { "srv-port",     required_argument, NULL, 'p' },
        { "ring-mb",      required_argument, NULL, 'r' },
        { "ebpf-ring-mb", required_argument, NULL, OPT_EBPF_RING_MB },
        { "ktrace",       required_argument, NULL, OPT_KTRACE },
        { "ktrace-mb",    required_argument, NULL, OPT_KTRACE_MB },
        { "phc-sync-ms",  required_argument, NULL, OPT_PHC_SYNC_MS },
        { "help",         no_argument,       NULL, 'h' },
        { NULL, 0, NULL, 0 },
    };

    int opt;
    while ((opt = getopt_long(argc, argv, "d:m:i:c:p:r:h", long_opts, NULL)) != -1) {
        switch (opt) {
        case 'd':
            trace_dir = optarg;
            break;
        case 'm':
            mode = optarg;
            break;
        case 'i':
            iface = optarg;
            break;
        case 'c':
            cpus_spec = optarg;
            break;
        case 'p': {
            unsigned long v = strtoul(optarg, NULL, 10);
            if (v > 65535UL) {
                fprintf(stderr, "Invalid --srv-port: %s\n", optarg);
                return 2;
            }
            srv_port = (uint32_t)v;
            break;
        }
        case 'r': {
            /* Accepted for CLI compatibility; ebpf_<pid>.ring is dynamically sized on flush. */
            unsigned long v = strtoul(optarg, NULL, 10);
            if (v == 0 || v > 4096UL) {
                fprintf(stderr, "Invalid --ring-mb: %s\n", optarg);
                return 2;
            }
            break;
        }
        case OPT_EBPF_RING_MB: {
            unsigned long v = strtoul(optarg, NULL, 10);
            if (v == 0 || v > 4096UL) {
                fprintf(stderr, "Invalid --ebpf-ring-mb: %s\n", optarg);
                return 2;
            }
            ebpf_ring_mb = (uint32_t)v;
            break;
        }
        case OPT_KTRACE:
            /* T1 = rdtsc at the netif RX point: the in-kernel tracer's only T1. */
            if (strcmp(optarg, "tsc") != 0) {
                fprintf(stderr, "Invalid --ktrace: %s (tsc)\n", optarg);
                return 2;
            }
            ktrace_on = true;
            break;
        case OPT_KTRACE_MB: {
            unsigned long v = strtoul(optarg, NULL, 10);
            if (v == 0 || v > 4096UL) {
                fprintf(stderr, "Invalid --ktrace-mb: %s\n", optarg);
                return 2;
            }
            ktrace_mb = (uint32_t)v;
            break;
        }
        case OPT_PHC_SYNC_MS: {
            /* Mid-window ktrace anchors (validation): the control loop then wakes every N ms. */
            char *end = NULL;
            unsigned long v = strtoul(optarg, &end, 10);
            if (!end || *end != '\0' || v > 60000UL) {
                fprintf(stderr, "Invalid --phc-sync-ms: %s\n", optarg);
                return 2;
            }
            phc_sync_ms = (uint32_t)v;
            break;
        }
        case 'h':
            usage(argv[0]);
            return 0;
        default:
            usage(argv[0]);
            return 2;
        }
    }

    if (!trace_dir || !mode ||
        (strcmp(mode, "linux") != 0 && strcmp(mode, "dpdk") != 0 &&
         strcmp(mode, "afpacket") != 0)) {
        usage(argv[0]);
        return 2;
    }

    bool linux_mode = (strcmp(mode, "linux") == 0);
    bool afpacket_mode = (strcmp(mode, "afpacket") == 0);
    bool net_mode = linux_mode || afpacket_mode;
    if (ktrace_on && !net_mode) {
        fprintf(stderr, "stackbench-ebpf-trace: --ktrace needs --mode linux or --mode afpacket\n");
        return 2;
    }
    if (phc_sync_ms && !ktrace_on) {
        fprintf(stderr, "stackbench-ebpf-trace: --phc-sync-ms needs --ktrace\n");
        return 2;
    }
    if (ktrace_on && access("/dev/sb_ktrace", F_OK) != 0) {
        fprintf(stderr, "stackbench-ebpf-trace: --ktrace: /dev/sb_ktrace: %s (needs a kernel built with "
                "tests/trace/kernel's patches and CONFIG_SB_KTRACE=y)\n", strerror(errno));
        return 1;
    }

    struct sb_ebpf_cfg cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.active = 0;
    cfg.enable_net = linux_mode ? SB_EBPF_NET_LINUX
                                : (afpacket_mode ? SB_EBPF_NET_AFPACKET : SB_EBPF_NET_OFF);
    cfg.target_srv_port = srv_port;
    if (!parse_cpulist(cpus_spec, &cfg)) {
        fprintf(stderr, "Invalid --cpus specification: %s\n", cpus_spec);
        return 2;
    }
    exclude_monitored_cpus(&cfg);

    if (ensure_dir(trace_dir) != 0) {
        fprintf(stderr, "stackbench-ebpf-trace: cannot create %s: %s\n",
                trace_dir, strerror(errno));
        return 1;
    }

    struct nic_probe_state nic;
    memset(&nic, 0, sizeof(nic));
    nic.phc_index = -1;
    nic.ptp_fd = -1;
    if (net_mode && iface && iface[0] != '\0') {
        probe_nic_hw_ts(iface, &nic);
        cfg.target_ifindex = nic.ifindex;
    }
    cfg.hw_rx_ts = nic.hw_rx_ts ? 1U : 0U;

    /* Enable kernel RX software timestamps (skb->tstamp) in linux mode when no NIC HW RX TS */
    int sw_ts_sock = -1;
    bool sw_rx_ts = false;
    /* Not for the kernel tracer: its T1 = TSC comes without netstamp's ktime_get_real(). */
    if (linux_mode && !nic.hw_rx_ts && !ktrace_on) {
        sw_ts_sock = socket(AF_INET, SOCK_DGRAM, 0);
        if (sw_ts_sock >= 0) {
            int ts_flags = SOF_TIMESTAMPING_RX_SOFTWARE;
            if (setsockopt(sw_ts_sock, SOL_SOCKET, SO_TIMESTAMPING,
                           &ts_flags, sizeof(ts_flags)) == 0) {
                sw_rx_ts = true;
            } else {
                fprintf(stderr,
                        "stackbench-ebpf-trace: warning: setsockopt(SO_TIMESTAMPING, "
                        "SOF_TIMESTAMPING_RX_SOFTWARE) failed: %s\n", strerror(errno));
                close(sw_ts_sock);
                sw_ts_sock = -1;
            }
        }
    }

    int ctrl_fd = -1;
    struct sb_trace_ctrl *ctrl = open_or_create_ctrl(trace_dir, &ctrl_fd);
    if (!ctrl) {
        fprintf(stderr, "stackbench-ebpf-trace: failed to open ctrl in %s: %s\n",
                trace_dir, strerror(errno));
        if (sw_ts_sock >= 0)
            close(sw_ts_sock);
        close_nic_ptp(&nic);
        return 1;
    }

    uint32_t pid = (uint32_t)getpid();
    struct ring_file_writer rw;
    memset(&rw, 0, sizeof(rw));
    rw.fd = -1;
    if (!init_ring_file(&rw, trace_dir, "ebpf", SB_RING_EBPF, SB_RING_CLOCK_MONO_NS, 0,
                        pid, nic.ifindex, nic.hw_rx_ts ? 1U : 0U, nic.driver_name)) {
        munmap(ctrl, sizeof(*ctrl));
        close(ctrl_fd);
        if (sw_ts_sock >= 0)
            close(sw_ts_sock);
        close_nic_ptp(&nic);
        return 1;
    }

    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = on_signal;
    sigaction(SIGINT, &sa, NULL);
    sigaction(SIGTERM, &sa, NULL);

    uint64_t total_slots = ((uint64_t)ebpf_ring_mb * 1024ULL * 1024ULL) / sizeof(union sb_trace_rec);
    total_slots &= ~63ULL;
    if (total_slots < 64ULL)
        total_slots = 64ULL;

    struct collector_bpf *skel = collector_bpf__open();
    if (!skel) {
        fprintf(stderr, "stackbench-ebpf-trace: collector_bpf__open() failed\n");
        goto err_ring;
    }

    if (bpf_map__set_max_entries(skel->maps.log_map, (uint32_t)total_slots) != 0) {
        fprintf(stderr, "stackbench-ebpf-trace: bpf_map__set_max_entries(log_map, %llu) failed\n",
                (unsigned long long)total_slots);
        goto err_skel;
    }

    if (ktrace_on && afpacket_mode) {
        /* The kernel tracer writes the RX records at netif_receive_skb (AF_PACKET traffic
         * never reaches tcp_queue_rcv(); SB_KTRACE_F_NETIF_RX), the TX records and the
         * irq/softirq spans. The collector keeps the netif_receive_skb probe for CLI_SYN
         * ISNs only and the net_dev_xmit probe for SRV_SYNACK ISNs only (g_ktrace), and
         * the sched programs. */
        bpf_program__set_autoload(skel->progs.handle_inet_sock_set_state, false);
        bpf_program__set_autoload(skel->progs.handle_tcp_queue_rcv, false);
        bpf_program__set_autoload(skel->progs.handle_tcp_queue_rcv_kprobe, false);
        bpf_program__set_autoload(skel->progs.handle_irq_entry, false);
        bpf_program__set_autoload(skel->progs.handle_irq_exit, false);
        bpf_program__set_autoload(skel->progs.handle_softirq_entry, false);
        bpf_program__set_autoload(skel->progs.handle_softirq_exit, false);
    } else if (ktrace_on) {
        /* The kernel tracer writes the RX/TX records and the irq/softirq spans; the
         * collector keeps the sched programs and the per-connection ISN tracepoint. */
        bpf_program__set_autoload(skel->progs.handle_netif_receive_skb, false);
        bpf_program__set_autoload(skel->progs.handle_tcp_queue_rcv, false);
        bpf_program__set_autoload(skel->progs.handle_tcp_queue_rcv_kprobe, false);
        bpf_program__set_autoload(skel->progs.handle_net_dev_xmit, false);
        bpf_program__set_autoload(skel->progs.handle_irq_entry, false);
        bpf_program__set_autoload(skel->progs.handle_irq_exit, false);
        bpf_program__set_autoload(skel->progs.handle_softirq_entry, false);
        bpf_program__set_autoload(skel->progs.handle_softirq_exit, false);
    } else if (linux_mode) {
        /* Prefer low-overhead fentry/tcp_queue_rcv; kprobe fallback only if fentry fails. */
        bpf_program__set_autoload(skel->progs.handle_netif_receive_skb, false);
        bpf_program__set_autoload(skel->progs.handle_tcp_queue_rcv_kprobe, false);
    } else if (afpacket_mode) {
        bpf_program__set_autoload(skel->progs.handle_inet_sock_set_state, false);
        bpf_program__set_autoload(skel->progs.handle_tcp_queue_rcv, false);
        bpf_program__set_autoload(skel->progs.handle_tcp_queue_rcv_kprobe, false);
    } else {
        bpf_program__set_autoload(skel->progs.handle_inet_sock_set_state, false);
        bpf_program__set_autoload(skel->progs.handle_tcp_queue_rcv, false);
        bpf_program__set_autoload(skel->progs.handle_tcp_queue_rcv_kprobe, false);
        bpf_program__set_autoload(skel->progs.handle_netif_receive_skb, false);
        bpf_program__set_autoload(skel->progs.handle_net_dev_xmit, false);
    }

    int err = collector_bpf__load(skel);
    if (err != 0 && linux_mode && !ktrace_on) {
        fprintf(stderr,
                "stackbench-ebpf-trace: fentry/tcp_queue_rcv load failed (%d), falling back to kprobe\n",
                err);
        collector_bpf__destroy(skel);
        skel = collector_bpf__open();
        if (!skel) {
            fprintf(stderr, "stackbench-ebpf-trace: collector_bpf__open() fallback failed\n");
            goto err_ring;
        }
        if (bpf_map__set_max_entries(skel->maps.log_map, (uint32_t)total_slots) != 0) {
            fprintf(stderr, "stackbench-ebpf-trace: fallback set_max_entries failed\n");
            goto err_skel;
        }
        bpf_program__set_autoload(skel->progs.handle_netif_receive_skb, false);
        bpf_program__set_autoload(skel->progs.handle_tcp_queue_rcv, false);
        err = collector_bpf__load(skel);
    }
    if (err != 0) {
        fprintf(stderr, "stackbench-ebpf-trace: collector_bpf__load() failed: %d\n", err);
        goto err_skel;
    }

    if (!skel->bss) {
        fprintf(stderr, "stackbench-ebpf-trace: collector skeleton missing .bss section\n");
        goto err_skel;
    }

    skel->bss->g_cfg = cfg;
    skel->bss->g_active = 0U;
    skel->bss->g_capture_syn = afpacket_mode ? 1U : 0U;
    skel->bss->g_ktrace = (ktrace_on && afpacket_mode) ? 1U : 0U;
    skel->bss->g_target_tid_count = 0U;
    skel->bss->g_single_target_tid = 0U;
    skel->bss->g_single_target_flags = 0U;
    skel->bss->g_isn_write_idx = 0U;
    skel->bss->g_isn_dropped = 0U;
    memset((void *)skel->bss->g_cpu_sched, 0, sizeof(skel->bss->g_cpu_sched));

    uint32_t n_parts = configure_log_partitions(skel, &cfg, total_slots);

    size_t log_map_bytes = (size_t)total_slots * sizeof(union sb_trace_rec);
    int log_map_fd = bpf_map__fd(skel->maps.log_map);
    void *log_map_mem = mmap(NULL, log_map_bytes, PROT_READ, MAP_SHARED, log_map_fd, 0);
    if (log_map_mem == MAP_FAILED) {
        fprintf(stderr, "stackbench-ebpf-trace: mmap(log_map, %zu bytes) failed: %s\n",
                log_map_bytes, strerror(errno));
        goto err_skel;
    }
    const union sb_trace_rec *log_recs = (const union sb_trace_rec *)log_map_mem;

    size_t isn_map_bytes = (size_t)SB_ISN_MAP_CAP * sizeof(union sb_trace_rec);
    int isn_map_fd = bpf_map__fd(skel->maps.isn_map);
    void *isn_map_mem = mmap(NULL, isn_map_bytes, PROT_READ, MAP_SHARED, isn_map_fd, 0);
    if (isn_map_mem == MAP_FAILED) {
        fprintf(stderr, "stackbench-ebpf-trace: mmap(isn_map, %zu bytes) failed: %s\n",
                isn_map_bytes, strerror(errno));
        munmap(log_map_mem, log_map_bytes);
        goto err_skel;
    }
    const union sb_trace_rec *isn_recs = (const union sb_trace_rec *)isn_map_mem;

    err = collector_bpf__attach(skel);
    if (err != 0) {
        fprintf(stderr, "stackbench-ebpf-trace: collector_bpf__attach() failed: %d\n", err);
        munmap(isn_map_mem, isn_map_bytes);
        munmap(log_map_mem, log_map_bytes);
        goto err_skel;
    }

    struct ktrace_state kt;
    struct ktrace_state *ktp = NULL;
    bool kt_running = false;
    memset(&kt, 0, sizeof(kt));
    kt.fd = -1;
    if (ktrace_on) {
        if (ktrace_open(&kt, &cfg, ktrace_mb, afpacket_mode) != 0 ||
            !init_ring_file(&kt.rw, trace_dir, "ktrace", SB_RING_KTRACE, SB_RING_CLOCK_TSC,
                            kt.shm->tsc_khz * 1000ULL, pid, nic.ifindex, nic.hw_rx_ts ? 1U : 0U,
                            nic.driver_name)) {
            ktrace_close(&kt);
            munmap(isn_map_mem, isn_map_bytes);
            munmap(log_map_mem, log_map_bytes);
            goto err_skel;
        }
        kt.ptp_fd = nic.ptp_fd;
        ktp = &kt;
    }

    struct phc_sync_sample *phc_samples =
        calloc(MAX_PHC_SYNC_SAMPLES, sizeof(struct phc_sync_sample));
    size_t n_phc_samples = 0;
    int64_t mono_minus_rt_ns = measure_mono_minus_realtime_ns();

    if (nic.hw_rx_ts && phc_samples && n_phc_samples < MAX_PHC_SYNC_SAMPLES) {
        if (sample_phc_sync(nic.ptp_fd, &phc_samples[n_phc_samples], &mono_minus_rt_ns))
            n_phc_samples++;
    }

    /* Register futex handshake state BEFORE writing initial ebpf_meta.json (readiness signal) */
    __atomic_store_n(&ctrl->ebpf_req, SB_EBPF_REQ_INIT_SYN, __ATOMIC_RELEASE);
    __atomic_store_n(&ctrl->ebpf_ack, SB_EBPF_REQ_INIT_SYN, __ATOMIC_RELEASE);
    __atomic_store_n(&ctrl->ebpf_status, 0U, __ATOMIC_RELEASE);
    __atomic_store_n(&ctrl->collector_pid, pid, __ATOMIC_RELEASE);
    g_ctrl_ptr = ctrl;

    uint32_t target_tid_count = 0U;
    uint32_t last_isn_flushed = 0U;
    uint64_t total_log_dropped = 0ULL;

    write_ebpf_meta_json(trace_dir, mode, pid, &nic, &rw,
                         target_tid_count, 0ULL, sw_rx_ts,
                         mono_minus_rt_ns, phc_samples, n_phc_samples, ktp);

    /* Zero-wakeup futex control loop: sleeps silently during the entire active window,
     * unless --phc-sync-ms asks for PHC anchors in it. */
    uint32_t last_req = SB_EBPF_REQ_INIT_SYN;
    bool window_active = false;
    bool phc_sync_mid = phc_sync_ms && ktp && ktp->ptp_fd >= 0;
    uint64_t next_phc_sync_ns = 0;

    while (!g_stop) {
        uint32_t cur_req = __atomic_load_n(&ctrl->ebpf_req, __ATOMIC_ACQUIRE);
        if (cur_req & SB_EBPF_REQ_STOP_BIT)
            break;

        if (cur_req == last_req) {
            if (phc_sync_mid && kt_running) {
                uint64_t now = clock_ns(CLOCK_MONOTONIC);
                if (now >= next_phc_sync_ns) {
                    int kerr = ktrace_clock_sync(ktp);
                    if (kerr != 0)
                        fprintf(stderr, "stackbench-ebpf-trace: mid-window PHC anchor failed: %s\n",
                                strerror(kerr));
                    next_phc_sync_ns = now + (uint64_t)phc_sync_ms * 1000000ULL;
                    continue;
                }
                uint64_t left = next_phc_sync_ns - now;
                struct timespec to = { .tv_sec = (time_t)(left / 1000000000ULL),
                                       .tv_nsec = (long)(left % 1000000000ULL) };
                (void)syscall(SYS_futex, &ctrl->ebpf_req, FUTEX_WAIT, last_req, &to, NULL, 0);
                continue;
            }
            (void)syscall(SYS_futex, &ctrl->ebpf_req, FUTEX_WAIT, last_req, NULL, NULL, 0);
            continue;
        }

        if (cur_req == SB_EBPF_REQ_OPEN) {
            last_req = cur_req;
            int tids_rc = sync_mux_target_tids(trace_dir, skel);
            if (tids_rc < 0) {
                __atomic_store_n(&ctrl->ebpf_status, (uint32_t)EINVAL, __ATOMIC_RELEASE);
                __atomic_store_n(&ctrl->ebpf_ack, SB_EBPF_REQ_OPEN, __ATOMIC_RELEASE);
                (void)syscall(SYS_futex, &ctrl->ebpf_ack, FUTEX_WAKE, INT_MAX, NULL, NULL, 0);
                continue;
            }
            target_tid_count = (uint32_t)tids_rc;

            memset((void *)skel->bss->g_cpu_sched, 0, sizeof(skel->bss->g_cpu_sched));
            for (uint32_t p = 0; p < n_parts; p++) {
                skel->bss->g_log_parts[p].write_idx = 0U;
                skel->bss->g_log_parts[p].dropped = 0U;
            }

            if (nic.hw_rx_ts && phc_samples && n_phc_samples < MAX_PHC_SYNC_SAMPLES) {
                if (sample_phc_sync(nic.ptp_fd, &phc_samples[n_phc_samples], &mono_minus_rt_ns))
                    n_phc_samples++;
            }

            uint32_t open_status = 0U;
            if (ktp && !kt_running) {
                int kerr = ktrace_start(ktp);
                if (kerr != 0) {
                    fprintf(stderr, "stackbench-ebpf-trace: /dev/sb_ktrace start failed: %s\n", strerror(kerr));
                    open_status = (uint32_t)kerr;
                } else {
                    kt_running = true;
                    next_phc_sync_ns = clock_ns(CLOCK_MONOTONIC) + (uint64_t)phc_sync_ms * 1000000ULL;
                }
            }

            __atomic_store_n(&skel->bss->g_capture_syn, 0U, __ATOMIC_RELEASE);
            cfg.active = 1U;
            skel->bss->g_cfg.active = 1U;
            __atomic_store_n(&skel->bss->g_active, 1U, __ATOMIC_RELEASE);
            window_active = true;

            __atomic_store_n(&ctrl->ebpf_status, open_status, __ATOMIC_RELEASE);
            __atomic_store_n(&ctrl->ebpf_ack, SB_EBPF_REQ_OPEN, __ATOMIC_RELEASE);
            (void)syscall(SYS_futex, &ctrl->ebpf_ack, FUTEX_WAKE, INT_MAX, NULL, NULL, 0);
        } else if (cur_req == SB_EBPF_REQ_CLOSED) {
            last_req = cur_req;
            if (window_active) {
                /* 2 ms TX close grace so in-flight TX packets right at window close are captured */
                sleep_us(2000ULL);
                __atomic_store_n(&skel->bss->g_active, 0U, __ATOMIC_RELEASE);
                cfg.active = 0U;
                skel->bss->g_cfg.active = 0U;
                window_active = false;
                /* 500 us quiesce so any in-flight BPF handler finishes its slot write */
                sleep_us(500ULL);
            } else {
                __atomic_store_n(&skel->bss->g_active, 0U, __ATOMIC_RELEASE);
                cfg.active = 0U;
                skel->bss->g_cfg.active = 0U;
            }

            if (nic.hw_rx_ts && phc_samples && n_phc_samples < MAX_PHC_SYNC_SAMPLES) {
                if (sample_phc_sync(nic.ptp_fd, &phc_samples[n_phc_samples], &mono_minus_rt_ns))
                    n_phc_samples++;
            }

            int flush_err = flush_ebpf_logs(&rw, skel, log_recs, total_slots, isn_recs,
                                            n_parts, &last_isn_flushed, &total_log_dropped);
            if (kt_running) {
                int kerr = ktrace_stop_flush(ktp);
                kt_running = false;
                if (kerr != 0) {
                    fprintf(stderr, "stackbench-ebpf-trace: /dev/sb_ktrace stop/flush failed: %s\n", strerror(kerr));
                    if (flush_err == 0)
                        flush_err = kerr;
                }
            }
            uint64_t bpf_dropped = total_log_dropped +
                (uint64_t)__atomic_load_n(&skel->bss->g_isn_dropped, __ATOMIC_ACQUIRE);

            write_ebpf_meta_json(trace_dir, mode, pid, &nic, &rw,
                                 target_tid_count, bpf_dropped, sw_rx_ts,
                                 mono_minus_rt_ns, phc_samples, n_phc_samples, ktp);

            __atomic_store_n(&ctrl->ebpf_status, (uint32_t)(flush_err ? flush_err : 0), __ATOMIC_RELEASE);
            __atomic_store_n(&ctrl->ebpf_ack, SB_EBPF_REQ_CLOSED, __ATOMIC_RELEASE);
            (void)syscall(SYS_futex, &ctrl->ebpf_ack, FUTEX_WAKE, INT_MAX, NULL, NULL, 0);
        } else {
            last_req = cur_req;
        }
    }

    /* Clean shutdown: disarm BPF emission, quiesce, flush remaining records, final metadata */
    bool was_armed = window_active ||
                     (__atomic_load_n(&skel->bss->g_capture_syn, __ATOMIC_ACQUIRE) != 0U);
    __atomic_store_n(&skel->bss->g_active, 0U, __ATOMIC_RELEASE);
    __atomic_store_n(&skel->bss->g_capture_syn, 0U, __ATOMIC_RELEASE);
    cfg.active = 0U;
    skel->bss->g_cfg.active = 0U;
    if (was_armed)
        sleep_us(500ULL);

    (void)flush_ebpf_logs(&rw, skel, log_recs, total_slots, isn_recs,
                          n_parts, &last_isn_flushed, &total_log_dropped);
    if (kt_running) {
        (void)ktrace_stop_flush(ktp);
        kt_running = false;
    }
    uint64_t final_bpf_dropped = total_log_dropped +
        (uint64_t)__atomic_load_n(&skel->bss->g_isn_dropped, __ATOMIC_ACQUIRE);

    if (nic.hw_rx_ts && phc_samples && n_phc_samples < MAX_PHC_SYNC_SAMPLES) {
        if (sample_phc_sync(nic.ptp_fd, &phc_samples[n_phc_samples], &mono_minus_rt_ns))
            n_phc_samples++;
    }

    write_ebpf_meta_json(trace_dir, mode, pid, &nic, &rw,
                         target_tid_count, final_bpf_dropped, sw_rx_ts,
                         mono_minus_rt_ns, phc_samples, n_phc_samples, ktp);

    uint32_t expected_pid = pid;
    (void)__atomic_compare_exchange_n(&ctrl->collector_pid, &expected_pid, 0U,
                                      false, __ATOMIC_RELEASE, __ATOMIC_RELAXED);
    g_ctrl_ptr = NULL;

    free(phc_samples);
    if (ktp)
        ktrace_close(ktp);
    munmap(isn_map_mem, isn_map_bytes);
    munmap(log_map_mem, log_map_bytes);
    collector_bpf__destroy(skel);
    close(rw.fd);
    munmap(ctrl, sizeof(*ctrl));
    close(ctrl_fd);
    if (sw_ts_sock >= 0)
        close(sw_ts_sock);
    close_nic_ptp(&nic);
    return 0;

err_skel:
    collector_bpf__destroy(skel);
err_ring:
    close(rw.fd);
    munmap(ctrl, sizeof(*ctrl));
    close(ctrl_fd);
    if (sw_ts_sock >= 0)
        close(sw_ts_sock);
    close_nic_ptp(&nic);
    return 1;
}
