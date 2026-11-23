#define _GNU_SOURCE

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#include "sb_trace_wire.h"

static uint64_t mono_ns(void)
{
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0)
        return 0;
    return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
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

static struct sb_trace_ctrl *map_ctrl(const char *trace_dir, bool create_or_reset, int *fd_out)
{
    if (create_or_reset) {
        if (ensure_dir(trace_dir) != 0) {
            fprintf(stderr, "stackbench-trace-ctrl: cannot create %s: %s\n",
                    trace_dir, strerror(errno));
            return NULL;
        }
    }

    char path[PATH_MAX];
    int n = snprintf(path, sizeof(path), "%s/ctrl", trace_dir);
    if (n < 0 || (size_t)n >= sizeof(path)) {
        fprintf(stderr, "stackbench-trace-ctrl: path too long\n");
        return NULL;
    }

    int flags = O_RDWR | (create_or_reset ? O_CREAT : 0);
    int fd = open(path, flags, 0644);
    if (fd < 0) {
        if (!create_or_reset && errno == ENOENT) {
            fprintf(stderr,
                    "stackbench-trace-ctrl: open(%s) failed: %s "
                    "(run 'init' first; trace dir may have been removed)\n",
                    path, strerror(errno));
        } else {
            fprintf(stderr, "stackbench-trace-ctrl: open(%s) failed: %s\n",
                    path, strerror(errno));
        }
        return NULL;
    }

    struct stat st;
    if (fstat(fd, &st) != 0) {
        fprintf(stderr, "stackbench-trace-ctrl: fstat(%s) failed: %s\n",
                path, strerror(errno));
        close(fd);
        return NULL;
    }

    if (create_or_reset) {
        if (st.st_size < (off_t)sizeof(struct sb_trace_ctrl)) {
            if (ftruncate(fd, (off_t)sizeof(struct sb_trace_ctrl)) != 0) {
                fprintf(stderr, "stackbench-trace-ctrl: ftruncate(%s) failed: %s\n",
                        path, strerror(errno));
                close(fd);
                return NULL;
            }
        }
    } else if (st.st_size < (off_t)sizeof(struct sb_trace_ctrl)) {
        fprintf(stderr,
                "stackbench-trace-ctrl: invalid ctrl file %s: size %lld < %zu "
                "(run 'init' first)\n",
                path, (long long)st.st_size, sizeof(struct sb_trace_ctrl));
        close(fd);
        return NULL;
    }

    void *mem = mmap(NULL, sizeof(struct sb_trace_ctrl), PROT_READ | PROT_WRITE,
                     MAP_SHARED, fd, 0);
    if (mem == MAP_FAILED) {
        fprintf(stderr, "stackbench-trace-ctrl: mmap(%s) failed: %s\n",
                path, strerror(errno));
        close(fd);
        return NULL;
    }

    struct sb_trace_ctrl *ctrl = (struct sb_trace_ctrl *)mem;
    if (create_or_reset) {
        memset(ctrl, 0, sizeof(*ctrl));
        ctrl->magic = SB_CTRL_MAGIC;
        ctrl->version = SB_CTRL_VERSION;
        __atomic_store_n(&ctrl->active, 0U, __ATOMIC_RELEASE);
    } else if (ctrl->magic != SB_CTRL_MAGIC || ctrl->version != SB_CTRL_VERSION) {
        fprintf(stderr,
                "stackbench-trace-ctrl: invalid or uninitialized ctrl %s "
                "(magic=0x%08x version=%u, expected magic=0x%08x version=%u; run 'init' first)\n",
                path, (unsigned)ctrl->magic, (unsigned)ctrl->version,
                (unsigned)SB_CTRL_MAGIC, (unsigned)SB_CTRL_VERSION);
        munmap(ctrl, sizeof(*ctrl));
        close(fd);
        return NULL;
    }

    *fd_out = fd;
    return ctrl;
}

static void do_open(struct sb_trace_ctrl *ctrl)
{
    ctrl->window_id += 1U;
    ctrl->open_mono_ns = mono_ns();
    ctrl->close_mono_ns = 0ULL;
    __atomic_store_n(&ctrl->active, 1U, __ATOMIC_RELEASE);
}

static void do_close(struct sb_trace_ctrl *ctrl)
{
    ctrl->close_mono_ns = mono_ns();
    __atomic_store_n(&ctrl->active, 0U, __ATOMIC_RELEASE);
}

static void sleep_ms(uint64_t ms)
{
    struct timespec req, rem;
    req.tv_sec = (time_t)(ms / 1000ULL);
    req.tv_nsec = (long)((ms % 1000ULL) * 1000000ULL);
    while (nanosleep(&req, &rem) != 0 && errno == EINTR) {
        req = rem;
    }
}

static void usage(const char *prog)
{
    fprintf(stderr,
            "Usage:\n"
            "  %s init  <trace-dir>\n"
            "  %s open  <trace-dir>\n"
            "  %s close <trace-dir>\n"
            "  %s pulse <trace-dir> <ms>\n",
            prog, prog, prog, prog);
}

int main(int argc, char **argv)
{
    if (argc < 3) {
        usage(argv[0]);
        return 2;
    }

    const char *cmd = argv[1];
    const char *trace_dir = argv[2];

    if (strcmp(cmd, "init") == 0) {
        if (argc != 3) {
            usage(argv[0]);
            return 2;
        }
        int fd = -1;
        struct sb_trace_ctrl *ctrl = map_ctrl(trace_dir, true, &fd);
        if (!ctrl)
            return 1;
        munmap(ctrl, sizeof(*ctrl));
        close(fd);
        return 0;
    }

    if (strcmp(cmd, "open") == 0) {
        if (argc != 3) {
            usage(argv[0]);
            return 2;
        }
        int fd = -1;
        struct sb_trace_ctrl *ctrl = map_ctrl(trace_dir, false, &fd);
        if (!ctrl)
            return 1;
        do_open(ctrl);
        munmap(ctrl, sizeof(*ctrl));
        close(fd);
        return 0;
    }

    if (strcmp(cmd, "close") == 0) {
        if (argc != 3) {
            usage(argv[0]);
            return 2;
        }
        int fd = -1;
        struct sb_trace_ctrl *ctrl = map_ctrl(trace_dir, false, &fd);
        if (!ctrl)
            return 1;
        do_close(ctrl);
        munmap(ctrl, sizeof(*ctrl));
        close(fd);
        return 0;
    }

    if (strcmp(cmd, "pulse") == 0) {
        if (argc != 4) {
            usage(argv[0]);
            return 2;
        }
        char *end = NULL;
        unsigned long long ms = strtoull(argv[3], &end, 10);
        if (!end || *end != '\0' || end == argv[3]) {
            fprintf(stderr, "stackbench-trace-ctrl: invalid duration ms: %s\n", argv[3]);
            return 2;
        }
        int fd = -1;
        struct sb_trace_ctrl *ctrl = map_ctrl(trace_dir, false, &fd);
        if (!ctrl)
            return 1;
        do_open(ctrl);
        sleep_ms((uint64_t)ms);
        do_close(ctrl);
        munmap(ctrl, sizeof(*ctrl));
        close(fd);
        return 0;
    }

    usage(argv[0]);
    return 2;
}
