#define _GNU_SOURCE

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <getopt.h>
#include <limits.h>
#include <linux/ethtool.h>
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
#define DEFAULT_RING_MB      64U

struct phc_sync_sample {
    uint64_t phc_ns;
    uint64_t mono_ns;
    int64_t  bracket_ns;
    const char *method;
};

struct ring_writer {
    int fd;
    size_t map_size;
    struct sb_ring_header *hdr;
    union sb_trace_rec *recs;
};

static volatile sig_atomic_t g_stop = 0;

static void on_signal(int sig)
{
    (void)sig;
    g_stop = 1;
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

static void prefault_ring_pages(void *map, size_t len)
{
    long page_sz = sysconf(_SC_PAGESIZE);
    size_t step = (page_sz > 0) ? (size_t)page_sz : 4096U;
    volatile uint8_t *p = (volatile uint8_t *)map;
    for (size_t off = 0; off < len; off += step) {
        p[off] = 0;
    }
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

static bool init_ring_writer(struct ring_writer *rw,
                             const char *trace_dir,
                             uint32_t pid,
                             uint32_t ifindex,
                             uint32_t hw_rx_ts,
                             uint32_t ring_mb,
                             const char *driver_name)
{
    char path[PATH_MAX];
    int n = snprintf(path, sizeof(path), "%s/ebpf_%u.ring", trace_dir, pid);
    if (n < 0 || (size_t)n >= sizeof(path))
        return false;

    uint64_t capacity = ((uint64_t)ring_mb * 1024ULL * 1024ULL) / sizeof(union sb_trace_rec);
    if (capacity == 0)
        capacity = 1024;
    size_t map_size = sizeof(struct sb_ring_header) + (size_t)capacity * sizeof(union sb_trace_rec);

    int fd = open(path, O_RDWR | O_CREAT | O_TRUNC, 0644);
    if (fd < 0) {
        fprintf(stderr, "stackbench-ebpf-trace: open(%s) failed: %s\n", path, strerror(errno));
        return false;
    }
    if (ftruncate(fd, (off_t)map_size) != 0) {
        fprintf(stderr, "stackbench-ebpf-trace: ftruncate(%s, %zu) failed: %s\n",
                path, map_size, strerror(errno));
        close(fd);
        return false;
    }
    (void)posix_fallocate(fd, 0, (off_t)map_size);

    void *mem = mmap(NULL, map_size, PROT_READ | PROT_WRITE,
                     MAP_SHARED | MAP_POPULATE, fd, 0);
    if (mem == MAP_FAILED) {
        mem = mmap(NULL, map_size, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    }
    if (mem == MAP_FAILED) {
        fprintf(stderr, "stackbench-ebpf-trace: mmap(%s) failed: %s\n", path, strerror(errno));
        close(fd);
        return false;
    }

    prefault_ring_pages(mem, map_size);

    struct sb_ring_header *hdr = (struct sb_ring_header *)mem;
    memset(hdr, 0, sizeof(*hdr));
    hdr->version = SB_RING_VERSION;
    hdr->kind = SB_RING_EBPF;
    hdr->pid = pid;
    hdr->tid = (uint32_t)syscall(SYS_gettid);
    hdr->port_or_worker = ifindex;
    hdr->queue_id = 0;
    hdr->hw_rx_ts = hw_rx_ts;
    hdr->capacity = capacity;
    hdr->write_idx = 0;
    hdr->dropped = 0;
    hdr->tsc_hz_hint = 0;
    if (driver_name && driver_name[0] != '\0') {
        snprintf(hdr->driver_name, sizeof(hdr->driver_name), "%s", driver_name);
    }
    __atomic_store_n(&hdr->magic, SB_RING_MAGIC, __ATOMIC_RELEASE);

    rw->fd = fd;
    rw->map_size = map_size;
    rw->hdr = hdr;
    rw->recs = (union sb_trace_rec *)((uint8_t *)mem + sizeof(struct sb_ring_header));
    return true;
}

static int handle_rb_event(void *ctx, void *data, size_t data_sz)
{
    struct ring_writer *rw = (struct ring_writer *)ctx;
    if (data_sz < sizeof(union sb_trace_rec))
        return 0;

    uint64_t idx = rw->hdr->write_idx;
    if (idx < rw->hdr->capacity) {
        memcpy(&rw->recs[idx], data, sizeof(union sb_trace_rec));
        __atomic_store_n(&rw->hdr->write_idx, idx + 1ULL, __ATOMIC_RELEASE);
    } else {
        __atomic_add_fetch(&rw->hdr->dropped, 1ULL, __ATOMIC_RELAXED);
    }
    return 0;
}

struct nic_probe_state {
    char driver_name[32];
    uint32_t ifindex;
    int phc_index;
    int ptp_fd;
    bool hw_rx_ts;
    bool hwtstamp_modified;
    bool has_saved_hwtstamp;
    struct hwtstamp_config saved_hwtstamp;
    char iface[IFNAMSIZ];
};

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

    /* 2. ETHTOOL_GET_TS_INFO -> check RX HW timestamping + HWTSTAMP_FILTER_ALL + PHC */
    struct ethtool_ts_info ts_info;
    memset(&ts_info, 0, sizeof(ts_info));
    ts_info.cmd = ETHTOOL_GET_TS_INFO;
    memset(&ifr, 0, sizeof(ifr));
    snprintf(ifr.ifr_name, sizeof(ifr.ifr_name), "%s", iface);
    ifr.ifr_data = (char *)&ts_info;
    if (ioctl(sock, SIOCETHTOOL, &ifr) != 0) {
        fprintf(stderr, "stackbench-ebpf-trace: ETHTOOL_GET_TS_INFO on %s failed (%s); hw_rx_ts=0\n",
                iface, strerror(errno));
        close(sock);
        return;
    }

    st->phc_index = ts_info.phc_index;
    bool has_rx_hw = (ts_info.so_timestamping & SOF_TIMESTAMPING_RX_HARDWARE) != 0;
    bool has_filter_all = (ts_info.rx_filters & (1U << HWTSTAMP_FILTER_ALL)) != 0;
    bool has_phc = (ts_info.phc_index >= 0);

    if (!has_rx_hw || !has_filter_all || !has_phc) {
        fprintf(stderr,
                "stackbench-ebpf-trace: NIC %s (driver=%s) lacks full HW RX timestamping "
                "(rx_hw=%d filter_all=%d phc=%d); continuing with hw_rx_ts=0\n",
                iface, st->driver_name[0] ? st->driver_name : "unknown",
                has_rx_hw ? 1 : 0, has_filter_all ? 1 : 0, ts_info.phc_index);
        close(sock);
        return;
    }

    /* 3. Save previous SIOCGHWTSTAMP and enable HWTSTAMP_FILTER_ALL */
    memset(&ifr, 0, sizeof(ifr));
    snprintf(ifr.ifr_name, sizeof(ifr.ifr_name), "%s", iface);
    ifr.ifr_data = (char *)&st->saved_hwtstamp;
    if (ioctl(sock, SIOCGHWTSTAMP, &ifr) == 0) {
        st->has_saved_hwtstamp = true;
    }

    struct hwtstamp_config cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.tx_type = st->has_saved_hwtstamp ? st->saved_hwtstamp.tx_type : HWTSTAMP_TX_OFF;
    cfg.rx_filter = HWTSTAMP_FILTER_ALL;
    memset(&ifr, 0, sizeof(ifr));
    snprintf(ifr.ifr_name, sizeof(ifr.ifr_name), "%s", iface);
    ifr.ifr_data = (char *)&cfg;
    if (ioctl(sock, SIOCSHWTSTAMP, &ifr) != 0) {
        fprintf(stderr,
                "stackbench-ebpf-trace: SIOCSHWTSTAMP(HWTSTAMP_FILTER_ALL) on %s failed (%s); "
                "continuing with hw_rx_ts=0\n",
                iface, strerror(errno));
        close(sock);
        return;
    }
    st->hwtstamp_modified = true;

    /* 4. Open /dev/ptp<phc_index> */
    char ptp_path[64];
    snprintf(ptp_path, sizeof(ptp_path), "/dev/ptp%d", st->phc_index);
    st->ptp_fd = open(ptp_path, O_RDONLY);
    if (st->ptp_fd < 0) {
        fprintf(stderr,
                "stackbench-ebpf-trace: open(%s) failed (%s); restoring HWTSTAMP and hw_rx_ts=0\n",
                ptp_path, strerror(errno));
        /* Restore immediately */
        struct hwtstamp_config restore = st->saved_hwtstamp;
        if (!st->has_saved_hwtstamp) {
            memset(&restore, 0, sizeof(restore));
            restore.tx_type = HWTSTAMP_TX_OFF;
            restore.rx_filter = HWTSTAMP_FILTER_NONE;
        }
        memset(&ifr, 0, sizeof(ifr));
        snprintf(ifr.ifr_name, sizeof(ifr.ifr_name), "%s", iface);
        ifr.ifr_data = (char *)&restore;
        (void)ioctl(sock, SIOCSHWTSTAMP, &ifr);
        st->hwtstamp_modified = false;
        close(sock);
        return;
    }

    st->hw_rx_ts = true;
    close(sock);
}

static void restore_nic_hw_ts(struct nic_probe_state *st)
{
    if (st->ptp_fd >= 0) {
        close(st->ptp_fd);
        st->ptp_fd = -1;
    }
    if (!st->hwtstamp_modified || st->iface[0] == '\0')
        return;

    int sock = socket(AF_INET, SOCK_DGRAM, 0);
    if (sock < 0)
        return;

    struct hwtstamp_config restore = st->saved_hwtstamp;
    if (!st->has_saved_hwtstamp) {
        memset(&restore, 0, sizeof(restore));
        restore.tx_type = HWTSTAMP_TX_OFF;
        restore.rx_filter = HWTSTAMP_FILTER_NONE;
    }
    struct ifreq ifr;
    memset(&ifr, 0, sizeof(ifr));
    snprintf(ifr.ifr_name, sizeof(ifr.ifr_name), "%s", st->iface);
    ifr.ifr_data = (char *)&restore;
    if (ioctl(sock, SIOCSHWTSTAMP, &ifr) != 0) {
        fprintf(stderr, "stackbench-ebpf-trace: warning: failed to restore HWTSTAMP on %s: %s\n",
                st->iface, strerror(errno));
    }
    close(sock);
    st->hwtstamp_modified = false;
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
        if (((cfg->cpu_mask[cpu >> 6] >> (cpu & 63U)) & 1ULL) && CPU_ISSET((int)cpu, &mask)) {
            CPU_CLR((int)cpu, &mask);
            changed = true;
        }
    }
    if (changed && CPU_COUNT(&mask) > 0) {
        (void)sched_setaffinity(0, sizeof(mask), &mask);
    }
}

static uint32_t sync_mux_target_tids(const char *trace_dir, struct collector_bpf *skel)
{
    if (!trace_dir || !skel || !skel->bss)
        return 0U;

    DIR *dir = opendir(trace_dir);
    if (!dir)
        return 0U;

    uint32_t tids[1024];
    uint32_t n_tids = 0U;
    struct dirent *ent;

    while ((ent = readdir(dir)) != NULL && n_tids < 1024U) {
        const char *name = ent->d_name;
        size_t len = strlen(name);
        if (len <= 9U || strncmp(name, "mux_", 4) != 0 ||
            strcmp(name + len - 5U, ".ring") != 0)
            continue;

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
        if (hdr.magic != SB_RING_MAGIC || hdr.version != SB_RING_VERSION ||
            hdr.kind != SB_RING_MUX || hdr.tid == 0U)
            continue;

        bool dup = false;
        for (uint32_t i = 0; i < n_tids; i++) {
            if (tids[i] == hdr.tid) {
                dup = true;
                break;
            }
        }
        if (!dup)
            tids[n_tids++] = hdr.tid;
    }
    closedir(dir);

    if (n_tids == 0U) {
        skel->bss->g_single_target_tid = 0U;
        __atomic_store_n(&skel->bss->g_target_tid_count, 0U, __ATOMIC_RELEASE);
        return 0U;
    }

    if (n_tids == 1U) {
        skel->bss->g_single_target_tid = tids[0];
        __atomic_store_n(&skel->bss->g_target_tid_count, 1U, __ATOMIC_RELEASE);
        return 1U;
    }

    int map_fd = bpf_map__fd(skel->maps.target_tid_map);
    if (map_fd < 0) {
        skel->bss->g_single_target_tid = 0U;
        __atomic_store_n(&skel->bss->g_target_tid_count, 0U, __ATOMIC_RELEASE);
        return 0U;
    }

    /* Clear any stale entries from an earlier pulse before populating. */
    uint32_t cur_key = 0, next_key = 0;
    while (bpf_map_get_next_key(map_fd, NULL, &next_key) == 0) {
        cur_key = next_key;
        (void)bpf_map_delete_elem(map_fd, &cur_key);
    }

    uint8_t one = 1U;
    uint32_t inserted = 0U;
    for (uint32_t i = 0; i < n_tids; i++) {
        if (bpf_map_update_elem(map_fd, &tids[i], &one, BPF_ANY) == 0)
            inserted++;
    }

    skel->bss->g_single_target_tid = 0U;
    __atomic_store_n(&skel->bss->g_target_tid_count, inserted, __ATOMIC_RELEASE);
    return inserted;
}

static void write_ebpf_meta_json(const char *trace_dir,
                                 const char *mode,
                                 uint32_t pid,
                                 const struct nic_probe_state *nic,
                                 const struct ring_writer *rw,
                                 uint32_t target_tid_count,
                                 int64_t mono_minus_rt_ns,
                                 const struct phc_sync_sample *samples,
                                 size_t n_samples)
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
    fprintf(fp, "  \"mono_minus_realtime_ns\": %lld,\n", (long long)mono_minus_rt_ns);
    fprintf(fp, "  \"records_written\": %llu,\n",
            (unsigned long long)(rw->hdr ? rw->hdr->write_idx : 0ULL));
    fprintf(fp, "  \"dropped\": %llu,\n",
            (unsigned long long)(rw->hdr ? rw->hdr->dropped : 0ULL));
    fprintf(fp, "  \"target_tid_count\": %u,\n", target_tid_count);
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
            "[--iface <dev>] [--cpus <list>] [--srv-port <port>] [--ring-mb <N>]\n",
            prog);
}

int main(int argc, char **argv)
{
    const char *trace_dir = NULL;
    const char *mode = NULL;
    const char *iface = NULL;
    const char *cpus_spec = NULL;
    uint32_t srv_port = 0;
    uint32_t ring_mb = DEFAULT_RING_MB;

    static const struct option long_opts[] = {
        { "trace-dir", required_argument, NULL, 'd' },
        { "mode",      required_argument, NULL, 'm' },
        { "iface",     required_argument, NULL, 'i' },
        { "cpus",      required_argument, NULL, 'c' },
        { "srv-port",  required_argument, NULL, 'p' },
        { "ring-mb",   required_argument, NULL, 'r' },
        { "help",      no_argument,       NULL, 'h' },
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
            unsigned long v = strtoul(optarg, NULL, 10);
            if (v == 0 || v > 4096UL) {
                fprintf(stderr, "Invalid --ring-mb: %s\n", optarg);
                return 2;
            }
            ring_mb = (uint32_t)v;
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

    int ctrl_fd = -1;
    struct sb_trace_ctrl *ctrl = open_or_create_ctrl(trace_dir, &ctrl_fd);
    if (!ctrl) {
        fprintf(stderr, "stackbench-ebpf-trace: failed to open ctrl in %s: %s\n",
                trace_dir, strerror(errno));
        restore_nic_hw_ts(&nic);
        return 1;
    }

    uint32_t pid = (uint32_t)getpid();
    struct ring_writer rw;
    memset(&rw, 0, sizeof(rw));
    rw.fd = -1;
    if (!init_ring_writer(&rw, trace_dir, pid, nic.ifindex, nic.hw_rx_ts ? 1U : 0U,
                          ring_mb, nic.driver_name)) {
        munmap(ctrl, sizeof(*ctrl));
        close(ctrl_fd);
        restore_nic_hw_ts(&nic);
        return 1;
    }

    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = on_signal;
    sigaction(SIGINT, &sa, NULL);
    sigaction(SIGTERM, &sa, NULL);

    struct collector_bpf *skel = collector_bpf__open();
    if (!skel) {
        fprintf(stderr, "stackbench-ebpf-trace: collector_bpf__open() failed\n");
        goto err_ring;
    }

    if (linux_mode) {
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
    if (err != 0 && linux_mode) {
        fprintf(stderr,
                "stackbench-ebpf-trace: fentry/tcp_queue_rcv load failed (%d), falling back to kprobe\n",
                err);
        collector_bpf__destroy(skel);
        skel = collector_bpf__open();
        if (!skel) {
            fprintf(stderr, "stackbench-ebpf-trace: collector_bpf__open() fallback failed\n");
            goto err_ring;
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
    skel->bss->g_target_tid_count = 0U;
    skel->bss->g_single_target_tid = 0U;

    err = collector_bpf__attach(skel);
    if (err != 0) {
        fprintf(stderr, "stackbench-ebpf-trace: collector_bpf__attach() failed: %d\n", err);
        goto err_skel;
    }

    struct ring_buffer *rb = ring_buffer__new(bpf_map__fd(skel->maps.rb),
                                              handle_rb_event, &rw, NULL);
    if (!rb) {
        fprintf(stderr, "stackbench-ebpf-trace: ring_buffer__new() failed\n");
        goto err_skel;
    }

    struct phc_sync_sample *phc_samples =
        calloc(MAX_PHC_SYNC_SAMPLES, sizeof(struct phc_sync_sample));
    size_t n_phc_samples = 0;
    int64_t mono_minus_rt_ns = measure_mono_minus_realtime_ns();

    if (nic.hw_rx_ts && phc_samples && n_phc_samples < MAX_PHC_SYNC_SAMPLES) {
        if (sample_phc_sync(nic.ptp_fd, &phc_samples[n_phc_samples], &mono_minus_rt_ns))
            n_phc_samples++;
    }

    uint32_t target_tid_count = 0U;
    write_ebpf_meta_json(trace_dir, mode, pid, &nic, &rw, target_tid_count,
                         mono_minus_rt_ns, phc_samples, n_phc_samples);

    uint32_t last_active = 0;
    uint64_t close_deadline_ns = 0;
    uint64_t last_phc_sample_ns = clock_ns(CLOCK_MONOTONIC);

    while (!g_stop) {
        uint32_t cur_active = __atomic_load_n(&ctrl->active, __ATOMIC_ACQUIRE) ? 1U : 0U;
        uint64_t now_ns = clock_ns(CLOCK_MONOTONIC);

        if (cur_active && !last_active) {
            /* Window just opened: load mux worker TIDs before activating eBPF. */
            close_deadline_ns = 0;
            target_tid_count = sync_mux_target_tids(trace_dir, skel);
            cfg.active = 1U;
            skel->bss->g_cfg.active = 1U;
            __atomic_store_n(&skel->bss->g_active, 1U, __ATOMIC_RELEASE);
            last_active = 1U;
            if (nic.hw_rx_ts && phc_samples && n_phc_samples < MAX_PHC_SYNC_SAMPLES) {
                if (sample_phc_sync(nic.ptp_fd, &phc_samples[n_phc_samples], &mono_minus_rt_ns)) {
                    n_phc_samples++;
                    last_phc_sample_ns = clock_ns(CLOCK_MONOTONIC);
                }
            }
        } else if (!cur_active && last_active) {
            /* Brief 2 ms close grace so in-flight TX packets right at window close are captured. */
            if (close_deadline_ns == 0) {
                close_deadline_ns = now_ns + 2000000ULL;
            } else if (now_ns >= close_deadline_ns) {
                close_deadline_ns = 0;
                __atomic_store_n(&skel->bss->g_active, 0U, __ATOMIC_RELEASE);
                cfg.active = 0U;
                skel->bss->g_cfg.active = 0U;
                last_active = 0U;
                if (nic.hw_rx_ts && phc_samples && n_phc_samples < MAX_PHC_SYNC_SAMPLES) {
                    if (sample_phc_sync(nic.ptp_fd, &phc_samples[n_phc_samples], &mono_minus_rt_ns)) {
                        n_phc_samples++;
                        last_phc_sample_ns = clock_ns(CLOCK_MONOTONIC);
                    }
                }
            }
        } else if (cur_active && last_active) {
            close_deadline_ns = 0;
            if (nic.hw_rx_ts && phc_samples && n_phc_samples < MAX_PHC_SYNC_SAMPLES &&
                now_ns >= last_phc_sample_ns + 50000000ULL) { /* ~50 ms */
                if (sample_phc_sync(nic.ptp_fd, &phc_samples[n_phc_samples], &mono_minus_rt_ns))
                    n_phc_samples++;
                last_phc_sample_ns = now_ns;
            }
        }

        if (!last_active) {
            /* While waiting for window open, poll ctrl every 200 us and drain any
             * pre-window CONN_ISN records without arming kernel ringbuf wakeups. */
            int rc = ring_buffer__consume(rb);
            if (rc < 0 && rc != -EINTR) {
                fprintf(stderr, "stackbench-ebpf-trace: ring_buffer__consume() error: %d\n", rc);
                break;
            }
            struct timespec ts = { .tv_sec = 0, .tv_nsec = 200000L };
            (void)nanosleep(&ts, NULL);
        } else {
            /* Active window: BPF submits with BPF_RB_NO_WAKEUP to prevent irq_work
             * self-IPI storms on server CPUs; drain the 16 MiB ringbuf every 500 us. */
            int rc = ring_buffer__consume(rb);
            if (rc < 0 && rc != -EINTR) {
                fprintf(stderr, "stackbench-ebpf-trace: ring_buffer__consume() error: %d\n", rc);
                break;
            }
            struct timespec ts = { .tv_sec = 0, .tv_nsec = 500000L };
            (void)nanosleep(&ts, NULL);
        }
    }

    /* Clean shutdown: pause BPF emission, drain remaining ringbuf, final PHC sync & metadata */
    __atomic_store_n(&skel->bss->g_active, 0U, __ATOMIC_RELEASE);
    __atomic_store_n(&skel->bss->g_capture_syn, 0U, __ATOMIC_RELEASE);
    cfg.active = 0;
    skel->bss->g_cfg.active = 0U;
    (void)ring_buffer__consume(rb);

    if (nic.hw_rx_ts && phc_samples && n_phc_samples < MAX_PHC_SYNC_SAMPLES) {
        if (sample_phc_sync(nic.ptp_fd, &phc_samples[n_phc_samples], &mono_minus_rt_ns))
            n_phc_samples++;
    }

    write_ebpf_meta_json(trace_dir, mode, pid, &nic, &rw, target_tid_count,
                         mono_minus_rt_ns, phc_samples, n_phc_samples);

    free(phc_samples);
    ring_buffer__free(rb);
    collector_bpf__destroy(skel);
    munmap(rw.hdr, rw.map_size);
    close(rw.fd);
    munmap(ctrl, sizeof(*ctrl));
    close(ctrl_fd);
    restore_nic_hw_ts(&nic);
    return 0;

err_skel:
    collector_bpf__destroy(skel);
err_ring:
    munmap(rw.hdr, rw.map_size);
    close(rw.fd);
    munmap(ctrl, sizeof(*ctrl));
    close(ctrl_fd);
    restore_nic_hw_ts(&nic);
    return 1;
}
