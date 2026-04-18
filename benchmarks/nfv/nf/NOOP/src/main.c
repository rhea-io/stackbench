/* SPDX-License-Identifier: BSD-3-Clause
 * Copyright(c) 2010-2016 Intel Corporation
 */

#include <rte_mbuf.h>
#include <stdint.h>

#include "common.h"

int parser(__rte_unused int argc, __rte_unused char** argv) { return 0; }

int init() { return 0; }

int noop(struct rte_mbuf** pkts, uint32_t nb_rx, uint16_t port,
         struct lcore_conf* qconf) {
    uint32_t i;
    for (i = 0; i < nb_rx; i++) {
        mark_ether_addr(pkts[i], port);
    }

    return send_packet_bulk(qconf, port, pkts, nb_rx);
}

struct nf_op_t nf_op = {.parser = parser,
                        .init = init,
                        .func = noop,
                        .drain = drain_all_tx_buffers};

int main(int argc, char** argv) { nf_run(argc, argv); }
