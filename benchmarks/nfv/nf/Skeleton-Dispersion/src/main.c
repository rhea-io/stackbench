/* SPDX-License-Identifier: BSD-3-Clause
 * Copyright(c) 2010-2016 Intel Corporation
 */

#include <inttypes.h>

#include <rte_hash.h>
#include <rte_log.h>
#include <rte_malloc.h>
#include <rte_mbuf.h>
#include <stdint.h>

#include "common.h"

#define RTE_LOGTYPE_SKELETON RTE_LOGTYPE_USER1

/**
 * rte_hash_lookup() returns the same non-negative data-slot ID as
 * rte_hash_add_key() for that key (parallel user array index), per DPDK API.
 */
static __rte_always_inline int32_t
lookup_hash_data_slot(struct rte_hash* h, uint32_t key) {
    int32_t pos = rte_hash_lookup(h, (const void*)&key);
    if (unlikely(pos < 0)) {
        RTE_LOG(ERR, SKELETON,
                "rte_hash_lookup failed: %" PRId32 " key=%" PRIu32 "\n", pos,
                key);
        rte_exit(EXIT_FAILURE, "rte_hash_lookup failed\n");
    }
    return pos;
}

static struct rte_hash* app_table[RTE_MAX_LCORE];
static char* app_data[RTE_MAX_LCORE];
static char* read_dest[RTE_MAX_LCORE];

typedef enum WORK_MODE { FORWARD, SEND, RECEIVE } WORK_MODE;

static int hash_entries = (1 << 3);
static double read_factor = 0;
static double write_factor = 0;
static double flush_factor = 0;
static WORK_MODE application_mode = FORWARD;

#define CMD_LINE_OPT_HASH_ENTRIES "hash-entries"
#define CMD_LINE_OPT_READ_FACTOR "read-factor"
#define CMD_LINE_OPT_WRITE_FACTOR "write-factor"
#define CMD_LINE_OPT_FLUSH_FACTOR "flush-factor"
#define CMD_LINE_OPT_MODE "mode"

enum {
    /* long options mapped to a short option */

    /* first long only option value must be >= 256, so that we won't
     * conflict with short options */
    CMD_LINE_OPT_MIN_NUM = 256,
    CMD_LINE_OPT_HASH_ENTRIES_NUM,
    CMD_LINE_OPT_READ_FACTOR_NUM,
    CMD_LINE_OPT_WRITE_FACTOR_NUM,
    CMD_LINE_OPT_FLUSH_FACTOR_NUM,
    CMD_LINE_OPT_MOD_NUM
};

static const char short_options[] = "";

static const struct option lgopts[] = {
    {CMD_LINE_OPT_HASH_ENTRIES, 1, 0, CMD_LINE_OPT_HASH_ENTRIES_NUM},
    {CMD_LINE_OPT_READ_FACTOR, 1, 0, CMD_LINE_OPT_READ_FACTOR_NUM},
    {CMD_LINE_OPT_WRITE_FACTOR, 1, 0, CMD_LINE_OPT_WRITE_FACTOR_NUM},
    {CMD_LINE_OPT_FLUSH_FACTOR, 1, 0, CMD_LINE_OPT_FLUSH_FACTOR_NUM},
    {CMD_LINE_OPT_MODE, 1, 0, CMD_LINE_OPT_MOD_NUM},
    {NULL, 0, 0, 0}};

static void print_usage(const char* prgname) {
    fprintf(stderr,
            "%s [EAL options] -- [DPDK options]"
            " [--hash-entries N] [--mem-factor a] [--flush-factor b] "
            "[--no-forwarding]"
            "\n\n"
            "  --hash-entries: number of memory copy executed per packet\n"
            "  --read-factor: portion of network buffer cacheline touched by "
            "the core"
            "  --write-factor: portion of network buffer cacheline filled by "
            "random value\n"
            "  --flush-factor: portion of network buffer cacheline flushed out "
            "of cache manually\n"
            "  --mode: receive / send / forward mode \n",
            prgname);
}

int parser(__rte_unused int argc, __rte_unused char** argv) {
    int opt, ret;
    double val;
    char** argvopt;
    int option_index;
    char* prgname = argv[0];

    argvopt = argv;

    /* Error or normal output strings. */
    while ((opt = getopt_long(argc, argvopt, short_options, lgopts,
                              &option_index)) != EOF) {
        switch (opt) {
            case CMD_LINE_OPT_HASH_ENTRIES_NUM:
                ret = parse_ul_numeric(optarg);
                if (ret < 0) {
                    RTE_LOG(
                        ERR, SKELETON,
                        "parse command line argument --hash-entries error\n");
                    rte_exit(-1, "command line parse error.");
                }
                hash_entries = 1 << ret;
                break;
            case CMD_LINE_OPT_READ_FACTOR_NUM:
                val = parse_d_numeric(optarg);
                if (val == HUGE_VAL || val == -HUGE_VAL) {
                    RTE_LOG(
                        ERR, SKELETON,
                        "parse command line argument --read-factor error\n");
                    rte_exit(-1, "command line parse error.");
                }
                read_factor = val;
                break;
            case CMD_LINE_OPT_WRITE_FACTOR_NUM:
                val = parse_d_numeric(optarg);
                if (val == HUGE_VAL || val == -HUGE_VAL) {
                    RTE_LOG(ERR, SKELETON,
                            "parse command line argument --mem-factor error\n");
                    rte_exit(-1, "command line parse error.");
                }
                write_factor = val;
                break;
            case CMD_LINE_OPT_FLUSH_FACTOR_NUM:
                val = parse_d_numeric(optarg);
                if (val == HUGE_VAL || val == -HUGE_VAL) {
                    RTE_LOG(ERR, SKELETON,
                            "parse command line argument --mem-factor error\n");
                    rte_exit(-1, "command line parse error");
                }
                flush_factor = val;
                break;
            case CMD_LINE_OPT_MOD_NUM:
                if (strcmp(optarg, "forward") == 0) {
                    application_mode = FORWARD;
                } else if (strcmp(optarg, "receive") == 0) {
                    application_mode = RECEIVE;
                } else if (strcmp(optarg, "send") == 0) {
                    application_mode = SEND;
                } else {
                    RTE_LOG(ERR, SKELETON,
                            "parse command line argument --mode error\n");
                    rte_exit(-1, "command line parse error");
                }
                break;
            default:
                print_usage(prgname);
                return -1;
        }
    }

    return 0;
}

__rte_always_inline static void readSome(struct rte_mbuf* buf,
                                         char* read_dest) {
    char* ip_payload;
    int read_num, i;

    ip_payload = rte_pktmbuf_mtod_offset(buf, char*, RTE_CACHE_LINE_SIZE);

    read_num = (int)((rte_pktmbuf_pkt_len(buf) - 1) / RTE_CACHE_LINE_SIZE *
                     read_factor);

    for (i = 0; i < read_num; i++) {
        rte_memcpy(read_dest, ip_payload + RTE_CACHE_LINE_SIZE * i,
                   RTE_CACHE_LINE_SIZE);
    }
}

__rte_always_inline static void writeSome(struct rte_mbuf* buf,
                                          struct rte_hash* table,
                                          char* app_data) {
    uint32_t random_num;
    char* ip_payload;
    int write_num, i;
    const uint32_t key_mod = (uint32_t)(hash_entries / 2);

    ip_payload = rte_pktmbuf_mtod_offset(buf, char*, RTE_CACHE_LINE_SIZE);

    write_num = (int)((rte_pktmbuf_pkt_len(buf) - 1) / RTE_CACHE_LINE_SIZE *
                      write_factor);

    for (i = 0; i < write_num; i++) {
        random_num = (uint32_t)(rte_rdtsc() % key_mod);
        int32_t data_slot = lookup_hash_data_slot(table, random_num);

        rte_memcpy(ip_payload + RTE_CACHE_LINE_SIZE * i,
                   app_data + RTE_CACHE_LINE_SIZE * (size_t)data_slot,
                   RTE_CACHE_LINE_SIZE);
    }
}

__rte_always_inline static void flushSome(struct rte_mbuf* buf) {
    int flush_num, i;

    if (flush_factor > 0) {
        flush_num = (int)((rte_pktmbuf_pkt_len(buf) - 1) / RTE_CACHE_LINE_SIZE *
                          flush_factor);
        for (i = 0; i < flush_num; i++) {
            clflush(
                rte_pktmbuf_mtod_offset(buf, void*, i* RTE_CACHE_LINE_SIZE));
        }
    }
}

int send_packets(struct rte_mbuf** pkts, uint32_t nb_tx, uint16_t port,
                 struct lcore_conf* qconf) {
    uint32_t pkt_idx;
    unsigned lcore_id = qconf->lcore_id;

    for (pkt_idx = 0; pkt_idx < nb_tx; pkt_idx++) {
        struct rte_ether_hdr* ether_header =
            rte_pktmbuf_mtod_offset(pkts[pkt_idx], struct rte_ether_hdr*, 0);
        ether_header->ether_type = RTE_ETHER_TYPE_IPV4;
        mark_ether_addr(pkts[pkt_idx], port);

        if (read_factor > 0) {
            readSome(pkts[pkt_idx], read_dest[lcore_id]);
        }

        if (write_factor > 0) {
            writeSome(pkts[pkt_idx], app_table[lcore_id], app_data[lcore_id]);
        }

        if (flush_factor > 0) {
            flushSome(pkts[pkt_idx]);
        }
    }

    return send_packet_bulk(qconf, port, pkts, nb_tx);
}

double calculatePi(int N) {
    int i;
    double pi, s;

    pi = 0;

    for (i = 0; i < N; i++) {
        s = 1.0 / (2 * (i + 1));
        if (i % 2 == 0) {
            pi += s;
        } else {
            pi -= s;
        }
    }
    return pi;
}

int mark_packets(struct rte_mbuf** pkts, uint32_t nb_rx, uint16_t port,
                 struct lcore_conf* qconf) {
    uint32_t random_num;
    char* ip_payload;
    uint32_t pkt_idx;
    int read_num, memcpy_num, flush_num;
    int i;
    unsigned lcore_id = qconf->lcore_id;
    const uint32_t key_mod = (uint32_t)(hash_entries / 2);

    if (qconf->lcore_id != rte_lcore_id()) {
        rte_exit(-1, "not running on specified core");
    }

    for (pkt_idx = 0; pkt_idx < nb_rx; pkt_idx++) {
        ip_payload =
            rte_pktmbuf_mtod_offset(pkts[pkt_idx], char*, RTE_CACHE_LINE_SIZE);

        if (flush_factor > 0) {
            flush_num = (int)((rte_pktmbuf_pkt_len(pkts[pkt_idx]) - 1) /
                              RTE_CACHE_LINE_SIZE * flush_factor);
            for (i = 0; i < flush_num; i++) {
                clflush(rte_pktmbuf_mtod_offset(pkts[pkt_idx], void*,
                                                i* RTE_CACHE_LINE_SIZE));
            }
        }

        if (read_factor > 0) {
            read_num = (int)((rte_pktmbuf_pkt_len(pkts[pkt_idx]) - 1) /
                             RTE_CACHE_LINE_SIZE * read_factor);

            for (i = 0; i < read_num; i++) {
                random_num = (uint32_t)(rte_rdtsc() % key_mod);
                int32_t data_slot =
                    lookup_hash_data_slot(app_table[lcore_id], random_num);
                rte_memcpy(app_data[lcore_id] +
                               RTE_CACHE_LINE_SIZE * (size_t)data_slot,
                           ip_payload + RTE_CACHE_LINE_SIZE * i,
                           RTE_CACHE_LINE_SIZE);
            }
        }

        if (write_factor > 0) {
            memcpy_num = (int)((rte_pktmbuf_pkt_len(pkts[pkt_idx]) - 1) /
                               RTE_CACHE_LINE_SIZE * write_factor);
            for (i = 0; i < memcpy_num; i++) {
                random_num = (uint32_t)(rte_rdtsc() % key_mod);
                int32_t data_slot =
                    lookup_hash_data_slot(app_table[lcore_id], random_num);
                rte_memcpy(
                    ip_payload + RTE_CACHE_LINE_SIZE * i,
                    app_data[lcore_id] +
                        RTE_CACHE_LINE_SIZE * (size_t)data_slot,
                    RTE_CACHE_LINE_SIZE);
            }
        }

        int series_len = (int64_t)rte_rdtsc() % 20;
        double pi;

        if (series_len < 1) {
            pi = calculatePi(2400);
        } else {
            pi = calculatePi(100);
        }

        *(int*)app_data[lcore_id] += (int)(pi);

        mark_ether_addr(pkts[pkt_idx], port);
    }

    if (application_mode == FORWARD) {
        return send_packet_bulk(qconf, port, pkts, nb_rx);
    } else if (application_mode == RECEIVE) {
        rte_pktmbuf_free_bulk(pkts, nb_rx);
        return nb_rx;
    }
    return 0;
}

int init() {
    unsigned lcore_id;
    char name[RTE_HASH_NAMESIZE];
    uint64_t random_num;
    int i;

    if (mode == FORWARD_LOOP && application_mode == SEND) {
        rte_exit(-1,
                 "application mode: SEND not match framework mode: FORWARD");
    }

    if (mode == SEND_LOOP && application_mode != SEND) {
        rte_exit(-1,
                 "application mode: FORWARD not match framework mode: SEND");
    }

    RTE_LOG(
        INFO, SKELETON,
        "start Skeleton: hash table size: %d, read factor: %lf, write factor: "
        "%lf, flush "
        "factor: %lf, mode: %s \n",
        hash_entries, read_factor, write_factor, flush_factor,
        application_mode == FORWARD
            ? "forward"
            : ((application_mode == SEND) ? "send" : "receive"));

    if (hash_entries < 2)
        rte_exit(EXIT_FAILURE,
                 "hash table needs >= 2 entries (raise --hash-entries exponent)\n");

    for (lcore_id = 0; lcore_id < RTE_MAX_LCORE; lcore_id++) {
        int socket_id;
        uint32_t ki;
        size_t app_bytes;
        int32_t max_slot;

        if (rte_lcore_is_enabled(lcore_id) == 0) continue;

        socket_id = (int)rte_lcore_to_socket_id(lcore_id);

        read_dest[lcore_id] = (char*)rte_malloc_socket(
            "char*", RTE_CACHE_LINE_SIZE, RTE_CACHE_LINE_SIZE, socket_id);

        struct rte_hash_parameters hash_params = {
            .entries = (uint32_t)hash_entries,
            .key_len = sizeof(uint32_t),
            .hash_func_init_val = 0,
            .socket_id = socket_id,
        };

        snprintf(name, sizeof(name), "hash_table_%d", lcore_id);
        hash_params.name = name;
        app_table[lcore_id] = rte_hash_create(&hash_params);
        if (unlikely(app_table[lcore_id] == NULL))
            rte_exit(EXIT_FAILURE, "rte_hash_create failed\n");

        max_slot = rte_hash_max_key_id(app_table[lcore_id]);
        if (unlikely(max_slot < 0))
            rte_exit(EXIT_FAILURE, "rte_hash_max_key_id failed\n");

        app_bytes = ((size_t)max_slot + 1u) * RTE_CACHE_LINE_SIZE;
        app_data[lcore_id] = rte_zmalloc_socket(NULL, app_bytes,
                                                RTE_CACHE_LINE_SIZE, socket_id);
        if (unlikely(app_data[lcore_id] == NULL))
            rte_exit(EXIT_FAILURE, "app_data alloc failed\n");

        for (i = 0; i < hash_entries / 2; i++) {
            ki = (uint32_t)i;
            int32_t pos =
                rte_hash_add_key(app_table[lcore_id], (const void*)&ki);
            if (unlikely(pos < 0)) {
                RTE_LOG(ERR, SKELETON, "rte_hash_add_key failed: %" PRId32 "\n",
                        pos);
                rte_exit(EXIT_FAILURE, "rte_hash_add_key failed\n");
            }
        }

        for (i = 0; i < (int)(app_bytes / sizeof(uint64_t)); i++) {
            random_num = rte_rdtsc();
            rte_memcpy((uint64_t*)(app_data[lcore_id]) + i, &random_num,
                       sizeof(uint64_t));
        }
    }

    call_wbinvd();
    return 0;
}

struct nf_op_t nf_op = {.parser = parser,
                        .init = init,
                        .func = mark_packets,
                        .send_func = send_packets,
                        .drain = drain_all_tx_buffers};

int main(int argc, char** argv) { nf_run(argc, argv); }
