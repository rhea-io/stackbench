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

static struct spdk_app_opts opts;
static int nvmf_run(int argc, char **argv);

static void nvmf_usage(void) {}

enum { SOCKET_MUX_OPTION_EXTRA_MAGIC_VAL = 317 };

#ifdef SOCKET_MUX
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
    return 0;
}
#else
static int nvmf_parse_arg(int ch, char *arg) {
    return 0;
}
#endif

static void nvmf_tgt_started(void *arg1) {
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
    /* The mux may own EAL (IX/TAS); Linux/Lyco normally leave it to SPDK. */
    opts.external_dpdk_init = rte_lcore_count() != 0;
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

    /* Blocks until the application is exiting */
    rc = spdk_app_start(&opts, nvmf_tgt_started, NULL);
    spdk_app_fini();
#ifdef SPDK_NATIVE_EXECUTION
native_done:
#endif
    evalsync_fini();
#ifndef SPDK_NATIVE_BATCH
    /* Batch global cleanup belongs to the original EAL-main executor. */
    int cleanup = mux_fini();
#ifdef SPDK_NATIVE_EXECUTION
    if (!rc && cleanup) rc = -1;
#else
    (void)cleanup;
#endif
#endif
    return rc;
}
