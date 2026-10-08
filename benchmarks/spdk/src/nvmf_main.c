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

static void nvmf_usage(void) {}

enum { SOCKET_MUX_OPTION_EXTRA_MAGIC_VAL = 317 };

#ifdef SOCKET_MUX
static char *socket_mux_option_str = NULL;

static int init_socket_mux() {
    enum { kMaxArgs = 64 };
    int argc = 0;
    char *argv[kMaxArgs];
    char *p2;

    if (socket_mux_option_str != NULL) {
        p2 = strtok(socket_mux_option_str, " ");

        while (p2 != NULL && argc < kMaxArgs - 1) {
            argv[argc++] = p2;
            p2 = strtok(NULL, " ");
        }
    }

    argv[argc] = NULL;

    struct mux_initializer mux_initializer = {
        .program = "spdk-nvmf", .argc = argc, .argv = argv
    };
    return mux_init(&mux_initializer);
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
    struct spdk_app_opts opts = {};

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
    if (init_socket_mux() < 0 || spdk_sock_set_default_impl("utcp") != 0) {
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

    /* Blocks until the application is exiting */
    rc = spdk_app_start(&opts, nvmf_tgt_started, NULL);
    spdk_app_fini();
    evalsync_fini();
    mux_fini();
    return rc;
}
