/*
 * Copyright (C) 2017-2021 THL A29 Limited, a Tencent company.
 * All rights reserved.
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions are met:
 *
 * 1. Redistributions of source code must retain the above copyright notice, this
 *   list of conditions and the following disclaimer.
 * 2. Redistributions in binary form must reproduce the above copyright notice,
 *   this list of conditions and the following disclaimer in the documentation
 *   and/or other materials provided with the distribution.
 *
 * THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS" AND
 * ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED
 * WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE
 * DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT OWNER OR CONTRIBUTORS BE LIABLE FOR
 * ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES
 * (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES;
 * LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND
 * ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT
 * (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS
 * SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
 *
 */

#include <errno.h>
#include <stdlib.h>
#include <string.h>

#include <rte_eal.h>

#include "ff_api.h"
#include "ff_config.h"
#include "ff_dpdk_if.h"

extern int ff_freebsd_init();

static int
ff_init_impl(int argc, char * const argv[], int single)
{
    int ret;
    ret = ff_dpdk_init_begin();
    if (ret < 0)
        return ret;

    ret = ff_load_config(argc, argv);
    if (ret < 0)
        exit(1);

    if (single) {
        if (ff_global_cfg.dpdk.thread_mode || ff_global_cfg.dpdk.nb_procs != 1 ||
            ff_global_cfg.dpdk.proc_id != 0 ||
            !ff_global_cfg.dpdk.proc_type ||
            strcmp(ff_global_cfg.dpdk.proc_type, "primary") != 0)
            return -ENOTSUP;
        if (!ff_global_cfg.dpdk.proc_mask || !ff_global_cfg.dpdk.proc_lcore)
            return -EINVAL;
        /* Duplicate owner entries create RX queues this process cannot poll. */
        for (int i = 0; i < ff_global_cfg.dpdk.nb_ports; i++) {
            uint16_t port = ff_global_cfg.dpdk.portid_list[i];
            struct ff_port_cfg *pc = &ff_global_cfg.dpdk.port_cfgs[port];
            if (pc->nb_lcores != 1 ||
                pc->lcore_list[0] != ff_global_cfg.dpdk.proc_lcore[0])
                return -ENOTSUP;
        }
        if (ff_global_cfg.dpdk.idle_sleep != 0)
            return -EINVAL;
    }

    ret = ff_dpdk_init(dpdk_argc, (char **)&dpdk_argv);
    if (ret < 0)
        exit(1);

    ret = ff_freebsd_init();
    if (ret < 0)
        exit(1);

    ret = ff_dpdk_if_up();
    if (ret < 0)
        exit(1);

    ff_dpdk_init_complete();
    return 0;
}

int
ff_init(int argc, char * const argv[])
{
    return ff_init_impl(argc, argv, 0);
}

int
ff_init_single(int argc, char * const argv[])
{
    return ff_init_impl(argc, argv, 1);
}

void
ff_run(loop_func_t loop, void *arg)
{
    ff_dpdk_run(loop, arg);
}

void
ff_stop_run(void)
{
    ff_dpdk_stop();
}

const char *
ff_eal_runtime_dir(void)
{
    return rte_eal_get_runtime_dir();
}
