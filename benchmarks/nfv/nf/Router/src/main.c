/* SPDX-License-Identifier: BSD-3-Clause
 * Copyright(c) 2010-2016 Intel Corporation
 */

#include <cmdline_parse.h>
#include <cmdline_parse_etheraddr.h>
#include <errno.h>
#include <getopt.h>
#include <inttypes.h>
#include <rte_atomic.h>
#include <rte_branch_prediction.h>
#include <rte_byteorder.h>
#include <rte_common.h>
#include <rte_cpuflags.h>
#include <rte_cycles.h>
#include <rte_debug.h>
#include <rte_eal.h>
#include <rte_ethdev.h>
#include <rte_ether.h>
#include <rte_interrupts.h>
#include <rte_ip.h>
#include <rte_launch.h>
#include <rte_lcore.h>
#include <rte_log.h>
#include <rte_mbuf.h>
#include <rte_memcpy.h>
#include <rte_memory.h>
#include <rte_mempool.h>
#include <rte_per_lcore.h>
#include <rte_prefetch.h>
#include <rte_random.h>
#include <rte_string_fns.h>
#include <rte_tcp.h>
#include <rte_udp.h>
#include <rte_vect.h>
#include <signal.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/queue.h>
#include <sys/types.h>

#include "common.h"
#include "l3fwd.h"

/* Select Longest-Prefix or Exact match. */
static int l3fwd_lpm_on;
static int l3fwd_em_on;

/* Global variables. */
static int parse_ptype = 1; /**< Parse packet type using rx callback, and */
/**< disabled by default */

xmm_t val_eth[RTE_MAX_ETHPORTS];

/* Used only in exact match mode. */
int ipv6; /**< ipv6 is false by default. */
uint32_t hash_entry_number = HASH_ENTRY_NUMBER_DEFAULT;

struct lcore_l3fwd_conf lcore_l3fwd_conf[RTE_MAX_LCORE];
static uint8_t lkp_per_socket[NB_SOCKETS];

struct l3fwd_lkp_mode {
    void (*setup)(int);
    int (*check_ptype)(int);
    rte_rx_callback_fn cb_parse_ptype;
    int (*main_func)(struct rte_mbuf**, uint32_t, uint16_t,
                     struct lcore_conf* qconf);
    void* (*get_ipv4_lookup_struct)(int);
    void* (*get_ipv6_lookup_struct)(int);
};

static struct l3fwd_lkp_mode l3fwd_lkp;

static struct l3fwd_lkp_mode l3fwd_em_lkp = {
    .setup = setup_hash,
    .check_ptype = em_check_ptype,
    .cb_parse_ptype = em_cb_parse_ptype,
    .main_func = em_main_func,
    .get_ipv4_lookup_struct = em_get_ipv4_l3fwd_lookup_struct,
    .get_ipv6_lookup_struct = em_get_ipv6_l3fwd_lookup_struct,
};

static struct l3fwd_lkp_mode l3fwd_lpm_lkp = {
    .setup = setup_lpm,
    .check_ptype = lpm_check_ptype,
    .cb_parse_ptype = lpm_cb_parse_ptype,
    .main_func = lpm_main_func,
    .get_ipv4_lookup_struct = lpm_get_ipv4_l3fwd_lookup_struct,
    .get_ipv6_lookup_struct = lpm_get_ipv6_l3fwd_lookup_struct,
};

/*
 * Setup lookup methods for forwarding.
 * Currently exact-match and longest-prefix-match
 * are supported ones.
 */
static void setup_l3fwd_lookup_tables(void) {
    /* Setup HASH lookup functions. */
    if (l3fwd_em_on) l3fwd_lkp = l3fwd_em_lkp;
    /* Setup LPM lookup functions. */
    else
        l3fwd_lkp = l3fwd_lpm_lkp;
}

/* display usage */
static void print_usage(const char* prgname) {
    fprintf(
        stderr,
        "%s [EAL options] --"
        " -p PORTMASK"
        " [-P]"
        " [-E]"
        " [-L]"
        " --config (port,queue,lcore)[,(port,queue,lcore)]"
        " [--eth-dest=X,MM:MM:MM:MM:MM:MM]"
        " [--enable-jumbo [--max-pkt-len PKTLEN]]"
        " [--no-numa]"
        " [--hash-entry-num]"
        " [--ipv6]"
        " [--parse-ptype]"
        " [--per-port-pool]\n\n"

        "  -p PORTMASK: Hexadecimal bitmask of ports to configure\n"
        "  -P : Enable promiscuous mode\n"
        "  -E : Enable exact match\n"
        "  -L : Enable longest prefix match (default)\n"
        "  --config (port,queue,lcore): Rx queue configuration\n"
        "  --eth-dest=X,MM:MM:MM:MM:MM:MM: Ethernet destination for port X\n"
        "  --enable-jumbo: Enable jumbo frames\n"
        "  --max-pkt-len: Under the premise of enabling jumbo,\n"
        "                 maximum packet length in decimal (64-9600)\n"
        "  --no-numa: Disable numa awareness\n"
        "  --hash-entry-num: Specify the hash entry number in hexadecimal to "
        "be setup\n"
        "  --ipv6: Set if running ipv6 packets\n"
        "  --parse-ptype: Set to use software to analyze packet type\n"
        "  --per-port-pool: Use separate buffer pool per port\n\n",
        prgname);
}

static int parse_hash_entry_number(const char* hash_entry_num) {
    char* end = NULL;
    unsigned long hash_en;
    /* parse hexadecimal string */
    hash_en = strtoul(hash_entry_num, &end, 16);
    if ((hash_entry_num[0] == '\0') || (end == NULL) || (*end != '\0'))
        return -1;

    if (hash_en == 0) return -1;

    return hash_en;
}

static const char short_options[] =
    ":L" /* enable long prefix match */
    "E"  /* enable exact match */
    ;

#define CMD_LINE_OPT_IPV6 "ipv6"
#define CMD_LINE_OPT_HASH_ENTRY_NUM "hash-entry-num"
#define CMD_LINE_OPT_PARSE_PTYPE "parse-ptype"

enum {
    /* long options mapped to a short option */

    /* first long only option value must be >= 256, so that we won't
     * conflict with short options */
    CMD_LINE_OPT_MIN_NUM = 256,
    CMD_LINE_OPT_IPV6_NUM,
    CMD_LINE_OPT_HASH_ENTRY_NUM_NUM,
    CMD_LINE_OPT_PARSE_PTYPE_NUM,
};

static const struct option lgopts[] = {
    {CMD_LINE_OPT_IPV6, 0, 0, CMD_LINE_OPT_IPV6_NUM},
    {CMD_LINE_OPT_HASH_ENTRY_NUM, 1, 0, CMD_LINE_OPT_HASH_ENTRY_NUM_NUM},
    {CMD_LINE_OPT_PARSE_PTYPE, 0, 0, CMD_LINE_OPT_PARSE_PTYPE_NUM},
    {NULL, 0, 0, 0}};

/* Parse the argument given in the command line of the application */
static int parse_args(int argc, char** argv) {
    int opt, ret;
    char** argvopt;
    int option_index;
    char* prgname = argv[0];

    argvopt = argv;

    /* Error or normal output strings. */
    while ((opt = getopt_long(argc, argvopt, short_options, lgopts,
                              &option_index)) != EOF) {
        switch (opt) {
            case 'E':
                l3fwd_em_on = 1;
                break;

            case 'L':
                l3fwd_lpm_on = 1;
                break;

            case CMD_LINE_OPT_IPV6_NUM:
                ipv6 = 1;
                break;

            case CMD_LINE_OPT_HASH_ENTRY_NUM_NUM:
                ret = parse_hash_entry_number(optarg);
                if ((ret > 0) && (ret <= L3FWD_HASH_ENTRIES)) {
                    hash_entry_number = ret;
                } else {
                    fprintf(stderr, "invalid hash entry number\n");
                    print_usage(prgname);
                    return -1;
                }
                break;

            case CMD_LINE_OPT_PARSE_PTYPE_NUM:
                RTE_LOG(INFO, COMMON, "soft parse-ptype is enabled\n");
                parse_ptype = 1;
                break;

            default:
                print_usage(prgname);
                return -1;
        }
    }

    /* If both LPM and EM are selected, return error. */
    if (l3fwd_lpm_on && l3fwd_em_on) {
        fprintf(stderr, "LPM and EM are mutually exclusive, select only one\n");
        return -1;
    }

    /*
     * Nothing is selected, pick longest-prefix match
     * as default match.
     */
    if (!l3fwd_lpm_on && !l3fwd_em_on) {
        fprintf(stderr, "LPM or EM none selected, default LPM on\n");
        l3fwd_lpm_on = 1;
    }

    /*
     * ipv6 and hash flags are valid only for
     * exact macth, reset them to default for
     * longest-prefix match.
     */
    if (l3fwd_lpm_on) {
        ipv6 = 0;
        hash_entry_number = HASH_ENTRY_NUMBER_DEFAULT;
    }

    if (l3fwd_em_on) {
        hash_entry_number = 8 * 1024 * 1024;
    }

    if (optind >= 0) argv[optind - 1] = prgname;

    ret = optind - 1;
    optind = 1; /* reset getopt lib */
    return ret;
}

static int init_mem(void) {
    struct lcore_l3fwd_conf* qconf;
    int socketid;
    unsigned lcore_id, port_id;

    for (lcore_id = 0; lcore_id < RTE_MAX_LCORE; lcore_id++) {
        if (rte_lcore_is_enabled(lcore_id) == 0) continue;

        if (numa_on)
            socketid = rte_lcore_to_socket_id(lcore_id);
        else
            socketid = 0;

        if (socketid >= NB_SOCKETS) {
            rte_exit(EXIT_FAILURE, "Socket %d of lcore %u is out of range %d\n",
                     socketid, lcore_id, NB_SOCKETS);
        }

        if (!lkp_per_socket[socketid]) {
            l3fwd_lkp.setup(socketid);
            lkp_per_socket[socketid] = 1;
        }

        qconf = &lcore_l3fwd_conf[lcore_id];
        qconf->ipv4_lookup_struct = l3fwd_lkp.get_ipv4_lookup_struct(socketid);
        qconf->ipv6_lookup_struct = l3fwd_lkp.get_ipv6_lookup_struct(socketid);
        qconf->qconf = &lcore_conf[lcore_id];
    }

    for (port_id = 0; port_id < RTE_MAX_ETHPORTS; port_id++) {
        rte_ether_addr_copy(&dest_eth_addr[port_id],
                            (struct rte_ether_addr*)(val_eth + port_id));
        rte_ether_addr_copy(&ports_eth_addr[port_id],
                            (struct rte_ether_addr*)(val_eth + port_id) + 1);
    }
    return 0;
}

static int prepare_ptype_parser(uint16_t portid, uint16_t queueid) {
    if (parse_ptype) {
        RTE_LOG(INFO, COMMON, "Port %d: softly parse packet type info\n",
                portid);
        if (rte_eth_add_rx_callback(portid, queueid, l3fwd_lkp.cb_parse_ptype,
                                    NULL))
            return 1;

        RTE_LOG(ERR, COMMON, "Failed to add rx callback: port=%d\n", portid);
        return 0;
    }

    if (l3fwd_lkp.check_ptype(portid)) return 1;

    RTE_LOG(ERR, COMMON, "port %d cannot parse packet type, please add --%s\n",
            portid, CMD_LINE_OPT_PARSE_PTYPE);
    return 0;
}

int router_init() {
    uint32_t lcore_id;
    uint16_t queue, portid, queueid;
    struct lcore_conf* qconf;

    setup_l3fwd_lookup_tables();
    init_mem();
    for (lcore_id = 0; lcore_id < RTE_MAX_LCORE; lcore_id++) {
        if (rte_lcore_is_enabled(lcore_id) == 0) continue;
        qconf = &lcore_conf[lcore_id];
        for (queue = 0; queue < qconf->n_rx_queue; ++queue) {
            portid = qconf->rx_queue_list[queue].port_id;
            queueid = qconf->rx_queue_list[queue].queue_id;
            if (prepare_ptype_parser(portid, queueid) == 0)
                rte_exit(EXIT_FAILURE, "ptype check fails\n");
        }
    }
    return 0;
}

int router(struct rte_mbuf** pkts_burst, uint32_t nb_rx, uint16_t port_id,
           struct lcore_conf* qconf) {
    return l3fwd_lkp.main_func(pkts_burst, nb_rx, port_id, qconf);
}

struct nf_op_t nf_op = {.parser = parse_args,
                        .init = router_init,
                        .func = router,
                        .drain = drain_all_tx_buffers};

int main(int argc, char** argv) { nf_run(argc, argv); }
