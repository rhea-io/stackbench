/*   SPDX-License-Identifier: BSD-3-Clause
 *   Copyright (C) 2017 Intel Corporation.
 *   All rights reserved.
 */

#include "spdk/env.h"
#include "spdk/event.h"
#include "spdk/sock.h"
#include <rte_lcore.h>
#include "spdk/stdinc.h"

#ifdef SOCKET_MUX
#include <socket_mux.h>
#include <pthread.h>
#include <signal.h>
#include "userspace_tcp/utcp_stats.h"
#endif
#include <evalsync.h>
#ifdef SPDK_WORKER_EXECUTION
#include "worker_execution.h"
#endif
#if defined(SPDK_WORKER_EXECUTION) || defined(SPDK_NATIVE_BATCH)
#include <socket_mux_worker.h>
#endif
#ifdef SPDK_NATIVE_EXECUTION
int spdk_mux_native_register(struct spdk_app_opts *opts);
#endif
#ifdef SPDK_PDU_RECORD
void pdu_record_start(unsigned owners);
int pdu_record_finish(void);
#endif

static struct spdk_app_opts opts;
static int nvmf_run(int argc, char **argv);

static void nvmf_usage(void) {}

enum { SOCKET_MUX_OPTION_EXTRA_MAGIC_VAL = 317, OWNERS_OPTION_VAL = 318 };

/* --owners: the reactors the target must run, one per stack owner (0: unchecked).
 * Where the stack initialized EAL itself, SPDK takes that EAL's lcores and ignores
 * its own core options: another count is refused before any reactor starts. */
static unsigned g_owners;

static int parse_owners(const char *arg) {
    char *end;
    unsigned long value;

    errno = 0;
    value = strtoul(arg, &end, 10);
    if (errno || end == arg || *end || value == 0 || value > UINT32_MAX) {
        fprintf(stderr, "nvmf: --owners %s is not a positive count\n", arg);
        return -EINVAL;
    }
#ifdef SOCKET_MUX
    /* utcp counts the accepted connections of this many owners (utcp_stats.h). */
    if (value > UTCP_STATS_OWNERS) {
        fprintf(stderr, "nvmf: --owners %s is above the %d owners utcp counts\n", arg, UTCP_STATS_OWNERS);
        return -EINVAL;
    }
#endif
    g_owners = value;
    return 0;
}

#ifdef SOCKET_MUX
/* The owners' statistics: where SPDK_MUX_STATS names a file, a thread of its own
 * (signals blocked, not a reactor) rewrites it every OWNER_STATS_PERIOD_MS, and
 * once more after the reactors stopped, with each owner's accepted connections
 * and send backpressure so far (utcp_owner_accepted, utcp_owner_tx):
 * {"owners": [{"accepted": N, "tx_flushes": N, "tx_eagain": N,
 * "tx_left_queued": N, "tx_bytes": N}, ...]}, in owner order, --owners of them.
 * A rename replaces it whole.
 * tx_eagain and tx_left_queued count per flush and depend on SPDK's poll
 * cadence: they are comparable across stacks under one harness, but they are
 * not a property of a stack on its own. tx_bytes totals what the sockets
 * accepted, however many calls that took, so the cadence does not move it. */
#define OWNER_STATS_PERIOD_MS 500
static struct {
    const char *path;
    pthread_t thread;
    pthread_mutex_t mutex;
    pthread_cond_t cond;
    int running, stop, warned;
} owner_stats = {.mutex = PTHREAD_MUTEX_INITIALIZER, .cond = PTHREAD_COND_INITIALIZER};

static int owner_stats_write(void) {
    size_t length = strlen(owner_stats.path);
    char *temporary = malloc(length + sizeof(".XXXXXX"));
    int fd = -1, failed = 0;
    FILE *f = NULL;

    if (temporary != NULL) {
        memcpy(temporary, owner_stats.path, length);
        memcpy(temporary + length, ".XXXXXX", sizeof(".XXXXXX"));
        fd = mkstemp(temporary);
        f = fd < 0 ? NULL : fdopen(fd, "w");
    }
    if (f == NULL) {
        failed = 1;
        if (fd >= 0) {
            close(fd);
            unlink(temporary);
        }
    } else {
        fchmod(fd, 0644);
        fputs("{\"owners\": [", f);
        for (unsigned i = 0; i < g_owners; ++i) {
            struct utcp_owner_tx tx = utcp_owner_tx(i);
            fprintf(f, "%s{\"accepted\": %" PRIu64 ", \"tx_flushes\": %" PRIu64 ", \"tx_eagain\": %" PRIu64
                    ", \"tx_left_queued\": %" PRIu64 ", \"tx_bytes\": %" PRIu64 "}",
                    i ? ", " : "", utcp_owner_accepted(i), tx.flushes, tx.eagain, tx.left_queued, tx.bytes);
        }
        fputs("]}\n", f);
        failed = ferror(f);
        if (fclose(f) != 0) {
            failed = 1;
        }
        if (failed || rename(temporary, owner_stats.path) != 0) {
            failed = 1;
            unlink(temporary);
        }
    }
    if (failed && !owner_stats.warned) {
        owner_stats.warned = 1;
        fprintf(stderr, "nvmf owners: cannot write %s: %s\n", owner_stats.path, strerror(errno));
    }
    free(temporary);
    return failed ? -1 : 0;
}

static void *owner_stats_main(void *unused) {
    (void)unused;
    pthread_mutex_lock(&owner_stats.mutex);
    while (!owner_stats.stop) {
        pthread_mutex_unlock(&owner_stats.mutex);
        owner_stats_write();
        struct timespec until;
        clock_gettime(CLOCK_REALTIME, &until);
        until.tv_nsec += OWNER_STATS_PERIOD_MS * 1000000L;
        until.tv_sec += until.tv_nsec / 1000000000L;
        until.tv_nsec %= 1000000000L;
        pthread_mutex_lock(&owner_stats.mutex);
        while (!owner_stats.stop &&
               pthread_cond_timedwait(&owner_stats.cond, &owner_stats.mutex, &until) == 0) {
        }
    }
    pthread_mutex_unlock(&owner_stats.mutex);
    return NULL;
}

/* Starts the writer, if SPDK_MUX_STATS names a file (it needs --owners), with
 * every signal blocked: the target's signals stay with its own threads. */
static int owner_stats_start(void) {
    const char *path = getenv("SPDK_MUX_STATS");
    sigset_t all, previous;
    int ret;

    if (path == NULL || *path == '\0') {
        return 0;
    }
    if (g_owners == 0) {
        fprintf(stderr, "nvmf owners: SPDK_MUX_STATS needs --owners\n");
        return -1;
    }
    owner_stats.path = path;
    sigfillset(&all);
    pthread_sigmask(SIG_BLOCK, &all, &previous);
    ret = pthread_create(&owner_stats.thread, NULL, owner_stats_main, NULL);
    pthread_sigmask(SIG_SETMASK, &previous, NULL);
    if (ret != 0) {
        fprintf(stderr, "nvmf owners: cannot start the statistics thread: %s\n", strerror(ret));
        return -1;
    }
    owner_stats.running = 1;
    return 0;
}

/* After the reactors stopped: stops the writer and writes the final counts. */
static int owner_stats_finish(void) {
    if (!owner_stats.running) {
        return 0;
    }
    pthread_mutex_lock(&owner_stats.mutex);
    owner_stats.stop = 1;
    pthread_cond_signal(&owner_stats.cond);
    pthread_mutex_unlock(&owner_stats.mutex);
    pthread_join(owner_stats.thread, NULL);
    owner_stats.running = 0;
    return owner_stats_write();
}
#endif

#ifdef SOCKET_MUX
/* After the reactors stopped: the stack's teardown, which needs every owner
 * ended (utcp ends each on its reactor, ntcp_mux_fini refuses with EBUSY while
 * one is left; IX's mux_fini ends only the calling thread's). An owner that
 * failed to end, one left running or a failed teardown fails the exit. Batch
 * global cleanup belongs to the original EAL-main executor. */
static int mux_teardown(void) {
    int failed = 0;
    unsigned ends = utcp_owner_end_failures();
    unsigned left = utcp_owners_left();

    if (ends != 0) {
        fprintf(stderr, "nvmf: %u owners failed to end\n", ends);
        failed = 1;
    }
    if (left != 0) {
        fprintf(stderr, "nvmf: %u owners did not end\n", left);
        failed = 1;
    }
#ifndef SPDK_NATIVE_BATCH
    if (mux_fini() != 0) {
        int error = mux_errno();
#ifdef USE_CALADAN
        /* Caladan's runtime has no global teardown: its mux_fini always fails
         * with ENOTSUP (socket-mux caladan.c). */
        if (error == ENOTSUP) {
            return failed ? -1 : 0;
        }
#endif
        fprintf(stderr, "nvmf: mux_fini failed: %s\n", strerror(error));
        failed = 1;
    }
#endif
    return failed ? -1 : 0;
}

static char *socket_mux_option_str = NULL;

static int run_socket_mux(void) {
    enum { kMaxArgs = 64 };
    int argc = 2;
    char *argv[kMaxArgs + 2] = {"spdk-nvmf", "--"};
    char *p2;

    if (socket_mux_option_str != NULL) {
        p2 = strtok(socket_mux_option_str, " ");

        while (p2 != NULL) {
            if (argc == kMaxArgs + 1) {
                fprintf(stderr, "Too many --socket-mux-extras arguments\n");
                errno = E2BIG;
                return 1;
            }
            argv[argc++] = p2;
            p2 = strtok(NULL, " ");
        }
    }

    argv[argc] = NULL;

#if defined(SPDK_WORKER_EXECUTION) || defined(SPDK_NATIVE_BATCH)
    int rc = mux_controller_run(argc, argv, nvmf_run);
    return rc < 0 ? 1 : rc;
#else
    struct mux_initializer mux_initializer = {
        .program = argv[0], .argc = argc - 2, .argv = argv + 2
    };
    if (mux_init(&mux_initializer) < 0) {
        return 1;
    }
    return nvmf_run(1, argv);
#endif
}

static int nvmf_parse_arg(int ch, char *arg) {
    if (ch == SOCKET_MUX_OPTION_EXTRA_MAGIC_VAL) {
        socket_mux_option_str = strdup(arg);
        return 0;
    }
    if (ch == OWNERS_OPTION_VAL) {
        return parse_owners(arg);
    }
    return 0;
}
#else
static int nvmf_parse_arg(int ch, char *arg) {
    if (ch == OWNERS_OPTION_VAL) {
        return parse_owners(arg);
    }
    return 0;
}
#endif

static void nvmf_tgt_started(void *arg1) {
    if (g_owners && spdk_env_get_core_count() != g_owners) {
        SPDK_ERRLOG("nvmf: %u owners requested, SPDK runs %u reactors\n", g_owners,
                    spdk_env_get_core_count());
        spdk_app_stop(-EINVAL);
        return;
    }
    SPDK_WARNLOG("bench ready.\n");
    evalsync_ready();
    if (getenv("MEMZONE_DUMP") != NULL) {
        spdk_memzone_dump(stdout);
        fflush(stdout);
    }
}

int main(int argc, char **argv) {
    int rc;

    static struct option long_options[] = {{"socket-mux-extras",
                                            required_argument, NULL,
                                            SOCKET_MUX_OPTION_EXTRA_MAGIC_VAL},
                                           {"owners", required_argument, NULL,
                                            OWNERS_OPTION_VAL},
                                           {0, 0, 0, 0}};

    evalsync_init_env();

    /* default value in opts */
    spdk_app_opts_init(&opts, sizeof(opts));
    opts.name = "nvmf";

    if ((rc = spdk_app_parse_args(argc, argv, &opts, "", long_options,
                                  nvmf_parse_arg, nvmf_usage)) !=
        SPDK_APP_PARSE_ARGS_SUCCESS) {
        exit(rc);
    }

#ifdef SOCKET_MUX
    return run_socket_mux();
#else
    return nvmf_run(argc, argv);
#endif
}

static int nvmf_run(int argc, char **argv) {
    int rc;
    (void)argc;
    (void)argv;

#ifdef SOCKET_MUX
    if (spdk_sock_set_default_impl("utcp") != 0) {
        return 1;
    }
    /* The mux may own EAL (IX/TAS/ntcp); Linux/Lyco normally leave it to SPDK. */
    opts.external_dpdk_init = rte_lcore_count() != 0;
    fprintf(stderr, "nvmf: EAL %s\n", opts.external_dpdk_init ?
            "initialized by the stack: its lcores are the reactors, SPDK's core and memory options do not apply" :
            "initialized by SPDK");
    if (opts.external_dpdk_init && g_owners && spdk_env_get_core_count() != g_owners) {
        fprintf(stderr, "nvmf: %u owners requested, the stack's EAL runs %u lcores\n", g_owners,
                spdk_env_get_core_count());
        evalsync_fini();
#ifndef SPDK_NATIVE_BATCH
        mux_fini();
#endif
        return 1;
    }
#endif

#ifdef SPDK_WORKER_EXECUTION
    if (spdk_mux_worker_register(&opts) != 0) {
        mux_fini();
        evalsync_fini();
        return 1;
    }
#endif

#ifdef SPDK_NATIVE_EXECUTION
    rc = spdk_mux_native_register(&opts);
    if (rc != 0) goto native_done;
#endif

#ifdef SOCKET_MUX
    rc = owner_stats_start();
    if (rc != 0) goto stats_failed;
#endif
#ifdef SPDK_PDU_RECORD
    pdu_record_start(g_owners);
#endif
    /* Blocks until the application is exiting */
    rc = spdk_app_start(&opts, nvmf_tgt_started, NULL);
    spdk_app_fini();
#ifdef SPDK_PDU_RECORD
    if (pdu_record_finish() != 0 && rc == 0) {
        rc = -1;
    }
#endif
#ifdef SOCKET_MUX
    if (owner_stats_finish() != 0 && rc == 0) {
        rc = -1;
    }
stats_failed:
#endif
#ifdef SPDK_NATIVE_EXECUTION
native_done:
#endif
    evalsync_fini();
#ifdef SOCKET_MUX
    if (mux_teardown() != 0 && rc == 0) {
        rc = -1;
    }
#endif
    return rc;
}
