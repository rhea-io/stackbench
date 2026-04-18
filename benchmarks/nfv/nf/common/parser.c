
#include <cmdline_parse.h>
#include <cmdline_parse_etheraddr.h>
#include <errno.h>
#include <rte_ethdev.h>
#include <rte_string_fns.h>
#include <sched.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "common.h"

#define CMD_LINE_OPT_CONFIG "config"
#define CMD_LINE_OPT_REPORT_CORE "report-core"
#define CMD_LINE_OPT_ETH_DEST "eth-dest"
#define CMD_LINE_OPT_NO_NUMA "no-numa"
#define CMD_LINE_OPT_ENABLE_JUMBO "enable-jumbo"
#define CMD_LINE_OPT_PER_PORT_POOL "per-port-pool"
#define CMD_LINE_OPT_WORKER "num-worker"
#define CMD_LINE_OPT_RX_DESCRIPTOR "rx-descriptor"
#define CMD_LINE_OPT_TX_DESCRIPTOR "tx-descriptor"
#define CMD_LINE_OPT_BUFFER_WARM "buffer-warm"
#define CMD_LINE_OPT_CACHELINE "cacheline"
#define CMD_LINE_OPT_MODE "send-mode"
#define CMD_LINE_OPT_RATIO "ratio"
#define CMD_LINE_OPT_PACKET_SIZE "packet-size"
#define CMD_LINE_OPT_PROM_METRICS_FILE "prom-metrics-file"

static struct lcore_params lcore_params_array[MAX_LCORE_PARAMS];

static struct lcore_params lcore_params_array_default[] = {
    {0, 0, 2}, {0, 1, 2}, {0, 2, 2}, {1, 0, 2}, {1, 1, 2},
    {1, 2, 2}, {2, 0, 2}, {3, 0, 3}, {3, 1, 3},
};

struct lcore_params *lcore_params = lcore_params_array_default;
uint16_t nb_lcore_params = 0;

struct cat_config l3cat_config[RTE_MAX_LCORE];
unsigned l3cat_config_count = 0;

int promiscuous_on;
int numa_on = 1;
int per_port_pool = 0;
uint32_t num_worker = 6;
uint32_t frame_size = 0;
uint32_t enabled_port_mask = 0;
uint32_t packet_warm_limit = 0;
int report_core = -1;
char* prom_metrics_file = NULL;
MODE mode = FORWARD_LOOP;
double ratio = 0;
uint16_t packet_size = 0;

struct lcore_conf lcore_conf[RTE_MAX_LCORE];

struct rte_ether_addr dest_eth_addr[RTE_MAX_ETHPORTS];
struct rte_ether_addr ports_eth_addr[RTE_MAX_ETHPORTS];

struct rte_eth_conf port_conf = {
    .rxmode =
        {
            .mq_mode = RTE_ETH_MQ_RX_RSS,
            .mtu = RTE_ETHER_MTU,
            .offloads = RTE_ETH_RX_OFFLOAD_CHECKSUM,
        },
    .rx_adv_conf =
        {
            .rss_conf = {.rss_key = NULL,
                         .rss_hf = RTE_ETH_RSS_IP | RTE_ETH_RSS_UDP | RTE_ETH_RSS_TCP |
                                   RTE_ETH_RSS_SCTP},
        },
    .txmode = {.mq_mode = RTE_ETH_MQ_TX_NONE,
               .offloads = RTE_ETH_TX_OFFLOAD_IPV4_CKSUM |
                           RTE_ETH_TX_OFFLOAD_UDP_CKSUM | RTE_ETH_TX_OFFLOAD_TCP_CKSUM},
};

static const char short_options[] =
    "p:" /* portmask */
    "P"  /* promiscuous */
    ;

enum {
    /* long options mapped to a short option */

    /* first long only option value must be >= 256, so that we won't
     * conflict with short options */
    CMD_LINE_OPT_MIN_NUM = 256,
    CMD_LINE_OPT_CONFIG_NUM,
    CMD_LINE_OPT_REPORT_CORE_NUM,
    CMD_LINE_OPT_ETH_DEST_NUM,
    CMD_LINE_OPT_NO_NUMA_NUM,
    CMD_LINE_OPT_ENABLE_JUMBO_NUM,
    CMD_LINE_OPT_PARSE_PER_PORT_POOL_NUM,
    CMD_LINE_OPT_WORKER_NUM,
    CMD_LINE_OPT_RX_DESCRIPTOR_NUM,
    CMD_LINE_OPT_TX_DESCRIPTOR_NUM,
    CMD_LINE_OPT_BUFFER_WARM_NUM,
    CMD_LINE_OPT_CACHELINE_NUM,
    CMD_LINE_OPT_MODE_NUM,
    CMD_LINE_OPT_RATIO_NUM,
    CMD_LINE_OPT_PACKET_SIZE_NUM,
    CMD_LINE_OPT_PROM_METRICS_FILE_NUM
};

static const struct option lgopts[] = {
    {CMD_LINE_OPT_CONFIG, 1, 0, CMD_LINE_OPT_CONFIG_NUM},
    {CMD_LINE_OPT_REPORT_CORE, 1, 0, CMD_LINE_OPT_REPORT_CORE_NUM},
    {CMD_LINE_OPT_ETH_DEST, 1, 0, CMD_LINE_OPT_ETH_DEST_NUM},
    {CMD_LINE_OPT_NO_NUMA, 0, 0, CMD_LINE_OPT_NO_NUMA_NUM},
    {CMD_LINE_OPT_ENABLE_JUMBO, 0, 0, CMD_LINE_OPT_ENABLE_JUMBO_NUM},
    {CMD_LINE_OPT_PER_PORT_POOL, 0, 0, CMD_LINE_OPT_PARSE_PER_PORT_POOL_NUM},
    {CMD_LINE_OPT_WORKER, 1, 0, CMD_LINE_OPT_WORKER_NUM},
    {CMD_LINE_OPT_RX_DESCRIPTOR, 1, 0, CMD_LINE_OPT_RX_DESCRIPTOR_NUM},
    {CMD_LINE_OPT_TX_DESCRIPTOR, 1, 0, CMD_LINE_OPT_TX_DESCRIPTOR_NUM},
    {CMD_LINE_OPT_BUFFER_WARM, 1, 0, CMD_LINE_OPT_BUFFER_WARM_NUM},
    {CMD_LINE_OPT_CACHELINE, 1, 0, CMD_LINE_OPT_CACHELINE_NUM},
    {CMD_LINE_OPT_MODE, 0, 0, CMD_LINE_OPT_MODE_NUM},
    {CMD_LINE_OPT_RATIO, 1, 0, CMD_LINE_OPT_RATIO_NUM},
    {CMD_LINE_OPT_PACKET_SIZE, 1, 0, CMD_LINE_OPT_PACKET_SIZE_NUM},
    {CMD_LINE_OPT_PROM_METRICS_FILE, 1, 0, CMD_LINE_OPT_PROM_METRICS_FILE_NUM},
    {NULL, 0, 0, 0}};

/* display usage */
static void print_usage(const char *prgname) {
    fprintf(
        stderr,
        "%s [EAL options] --"
        " -p PORTMASK"
        " [-P]"
        " --config (port,queue,lcore)[,(port,queue,lcore)]"
        " [--eth-dest=X,MM:MM:MM:MM:MM:MM]"
        " [--enable-jumbo [--max-pkt-len PKTLEN]]"
        " [--cacheline ] "
        " [--no-numa]"
        " [--per-port-pool]"
        " [--worker-num]"
        " [--rx-descriptor]"
        " [--tx-descriptor]"
        " [--buffer-warm]"
        " [--cacheline]"
        " [--send-mode]"
        " [--ratio]"
        " [--packet-size]"
        " [--prom-metrics-file PATH]"
        "\n\n"

        "  -p PORTMASK: Hexadecimal bitmask of ports to configure\n"
        "  -P : Enable promiscuous mode\n"
        "  --config (port,queue,lcore): Rx queue configuration\n"
        "  --eth-dest=X,MM:MM:MM:MM:MM:MM: Ethernet destination for port X\n"
        "  --enable-jumbo: Enable jumbo frames\n"
        "  --max-pkt-len: Under the premise of enabling jumbo,\n"
        "                 maximum packet length in decimal (64-9600)\n"
        "  --no-numa: Disable numa awareness\n"
        "  --per-port-pool: Use separate buffer pool per port\n"
        "  --worker-num: Number of worker cores \n"
        "  --rx-descriptor: Number of RX descriptors\n"
        "  --tx-descriptor: Number of TX descriptors\n"
        "  --buffer-warm N: Warm RX buffers explicitly, the warm procedure"
        "                   is only called on first (1 << N) packets processed "
        "\n"
        "  --cacheline: Intel CAT configuration \n"
        "  --send-mode: Use send mode \n"
        "  --ratio: ratio of used tx port bandwidth \n"
        "  --packet_size: packet size of generated traffic \n"
        "  --prom-metrics-file PATH: append Prometheus text snapshots (full run "
        "history); disables HTTP /metrics (use with --report-core)\n",
        prgname);
}

static int parse_portmask(const char *portmask) {
    char *end = NULL;
    unsigned long pm;

    /* parse hexadecimal string */
    pm = strtoul(portmask, &end, 16);
    if ((portmask[0] == '\0') || (end == NULL) || (*end != '\0')) return -1;

    if (pm == 0) return -1;

    return pm;
}

static int parse_config(const char *q_arg) {
    char s[256];
    const char *p, *p0 = q_arg;
    char *end;
    enum fieldnames { FLD_PORT = 0, FLD_QUEUE, FLD_LCORE, _NUM_FLD };
    unsigned long int_fld[_NUM_FLD];
    char *str_fld[_NUM_FLD];
    int i;
    unsigned size;

    nb_lcore_params = 0;

    while ((p = strchr(p0, '(')) != NULL) {
        ++p;
        if ((p0 = strchr(p, ')')) == NULL) return -1;

        size = p0 - p;
        if (size >= sizeof(s)) return -1;

        snprintf(s, sizeof(s), "%.*s", size, p);
        if (rte_strsplit(s, sizeof(s), str_fld, _NUM_FLD, ',') != _NUM_FLD)
            return -1;
        for (i = 0; i < _NUM_FLD; i++) {
            errno = 0;
            int_fld[i] = strtoul(str_fld[i], &end, 0);
            if (errno != 0 || end == str_fld[i] || int_fld[i] > 255) return -1;
        }
        if (nb_lcore_params >= MAX_LCORE_PARAMS) {
            RTE_LOG(ERR, COMMON, "exceeded max number of lcore params: %hu\n",
                    nb_lcore_params);
            return -1;
        }
        lcore_params_array[nb_lcore_params].port_id =
            (uint8_t)int_fld[FLD_PORT];
        lcore_params_array[nb_lcore_params].queue_id =
            (uint8_t)int_fld[FLD_QUEUE];
        lcore_params_array[nb_lcore_params].lcore_id =
            (uint8_t)int_fld[FLD_LCORE];
        ++nb_lcore_params;
    }
    lcore_params = lcore_params_array;
    return 0;
}

static void parse_eth_dest(const char *optarg) {
    uint16_t portid;
    char *port_end;
    uint8_t c, *dest, peer_addr[6];

    errno = 0;
    portid = strtoul(optarg, &port_end, 10);
    if (errno != 0 || port_end == optarg || *port_end++ != ',')
        rte_exit(EXIT_FAILURE, "Invalid eth-dest: %s", optarg);
    if (portid >= RTE_MAX_ETHPORTS)
        rte_exit(EXIT_FAILURE, "eth-dest: port %d >= RTE_MAX_ETHPORTS(%d)\n",
                 portid, RTE_MAX_ETHPORTS);

    if (cmdline_parse_etheraddr(NULL, port_end, &peer_addr, sizeof(peer_addr)) <
        0)
        rte_exit(EXIT_FAILURE, "Invalid ethernet address: %s\n", port_end);
    dest = (uint8_t *)&dest_eth_addr[portid];
    for (c = 0; c < 6; c++) dest[c] = peer_addr[c];
}

static int parse_set(const char *input, rte_cpuset_t *cpusetp) {
    unsigned idx;
    const char *str = input;
    char *end = NULL;
    unsigned min, max;
    const unsigned num = RTE_MAX_LCORE;

    CPU_ZERO(cpusetp);

    while (isblank(*str)) str++;

    /* only digit or left bracket is qualify for start point */
    if ((!isdigit(*str) && *str != '(') || *str == '\0') return -1;

    /* process single number or single range of number */
    if (*str != '(') {
        errno = 0;
        idx = strtoul(str, &end, 10);

        if (errno || end == NULL || idx >= num) return -1;

        while (isblank(*end)) end++;

        min = idx;
        max = idx;
        if (*end == '-') {
            /* process single <number>-<number> */
            end++;
            while (isblank(*end)) end++;
            if (!isdigit(*end)) return -1;

            errno = 0;
            idx = strtoul(end, &end, 10);
            if (errno || end == NULL || idx >= num) return -1;
            max = idx;
            while (isblank(*end)) end++;
            if (*end != ',' && *end != '\0') return -1;
        }

        if (*end != ',' && *end != '\0' && *end != '@') return -1;

        for (idx = RTE_MIN(min, max); idx <= RTE_MAX(min, max); idx++)
            CPU_SET(idx, cpusetp);

        return end - input;
    }

    /* process set within bracket */
    str++;
    while (isblank(*str)) str++;
    if (*str == '\0') return -1;

    min = RTE_MAX_LCORE;
    do {
        /* go ahead to the first digit */
        while (isblank(*str)) str++;
        if (!isdigit(*str)) return -1;

        /* get the digit value */
        errno = 0;
        idx = strtoul(str, &end, 10);
        if (errno || end == NULL || idx >= num) return -1;

        /* go ahead to separator '-',',' and ')' */
        while (isblank(*end)) end++;
        if (*end == '-') {
            if (min == RTE_MAX_LCORE)
                min = idx;
            else /* avoid continuous '-' */
                return -1;
        } else if ((*end == ',') || (*end == ')')) {
            max = idx;
            if (min == RTE_MAX_LCORE) min = idx;
            for (idx = RTE_MIN(min, max); idx <= RTE_MAX(min, max); idx++)
                CPU_SET(idx, cpusetp);

            min = RTE_MAX_LCORE;
        } else
            return -1;

        str = end + 1;
    } while (*end != '\0' && *end != ')');

    return str - input;
}

static int parse_pqos_config(const char *config) {
    unsigned idx = 0;
    const char *cbm_start = NULL;
    char *cbm_end = NULL;
    const char *end = NULL;
    int offset;
    rte_cpuset_t cpuset;
    uint64_t mask = 0;
    uint64_t cmask = 0;

    if (config == NULL) goto err;

    /* Get cbm */
    do {
        CPU_ZERO(&cpuset);
        mask = 0;
        cmask = 0;

        while (isblank(*config)) config++;

        if (*config == '\0') goto err;

        /* record mask_set start point */
        cbm_start = config;

        /* go across a complete bracket */
        if (*cbm_start == '(') {
            config += strcspn(config, ")");
            if (*config++ == '\0') goto err;
        }

        /* scan the separator '@', ','(next) or '\0'(finish) */
        config += strcspn(config, "@,");

        if (*config != '@') goto err;

        /* explicit assign cpu_set */
        offset = parse_set(config + 1, &cpuset);
        if (offset < 0 || CPU_COUNT(&cpuset) == 0) goto err;

        end = config + 1 + offset;

        if (*end != ',' && *end != '\0') goto err;

        /* parse mask_set from start point */
        if (*cbm_start == '(') {
            cbm_start++;

            while (isblank(*cbm_start)) cbm_start++;

            if (!isxdigit(*cbm_start)) goto err;

            errno = 0;
            cmask = strtoul(cbm_start, &cbm_end, 16);
            if (errno != 0 || cbm_end == NULL || cmask == 0) goto err;

            while (isblank(*cbm_end)) cbm_end++;

            if (*cbm_end != ',') goto err;

            cbm_end++;

            while (isblank(*cbm_end)) cbm_end++;

            if (!isxdigit(*cbm_end)) goto err;

            errno = 0;
            mask = strtoul(cbm_end, &cbm_end, 16);
            if (errno != 0 || cbm_end == NULL || mask == 0) goto err;
        } else {
            while (isblank(*cbm_start)) cbm_start++;

            if (!isxdigit(*cbm_start)) goto err;

            errno = 0;
            mask = strtoul(cbm_start, &cbm_end, 16);
            if (errno != 0 || cbm_end == NULL || mask == 0) goto err;
        }

        if (mask == 0 || is_contiguous(mask) == 0) goto err;

        if (cmask != 0 && is_contiguous(cmask) == 0) goto err;

        rte_memcpy(&l3cat_config[idx].cpumask, &cpuset, sizeof(rte_cpuset_t));

        if (cmask != 0) {
            l3cat_config[idx].cdp = 1;
            l3cat_config[idx].code_mask = cmask;
            l3cat_config[idx].data_mask = mask;
        } else
            l3cat_config[idx].mask = mask;

        l3cat_config_count++;

        config = end + 1;
        idx++;
    } while (*end != '\0' && idx < RTE_MAX_LCORE);

    return 0;
err:
    return -EINVAL;
}

int init_lcore_rx_queues(void) {
    uint16_t i, n_rx_queue;
    uint8_t lcore;

    for (i = 0; i < nb_lcore_params; ++i) {
        lcore = lcore_params[i].lcore_id;
        n_rx_queue = lcore_conf[lcore].n_rx_queue;
        if (n_rx_queue >= MAX_RX_QUEUE_PER_LCORE) {
            RTE_LOG(ERR, COMMON, "error: too many queues (%u) for lcore: %u\n",
                    (unsigned)n_rx_queue + 1, (unsigned)lcore);
            return -1;
        } else {
            lcore_conf[lcore].rx_queue_list[n_rx_queue].port_id =
                lcore_params[i].port_id;
            lcore_conf[lcore].rx_queue_list[n_rx_queue].queue_id =
                lcore_params[i].queue_id;
            lcore_conf[lcore].n_rx_queue++;
        }
    }
    return 0;
}

int init_lcore_tx_queues(void) {
    uint16_t port_id, queue_id;
    unsigned lcore_id;
    struct lcore_conf *qconf;
    uint16_t n_tx_queue;

    RTE_ETH_FOREACH_DEV(port_id) {
        queue_id = 0;
        for (lcore_id = 0; lcore_id < RTE_MAX_LCORE; lcore_id++) {
            if (rte_lcore_is_enabled(lcore_id) == 0 ||
                ((int)lcore_id == report_core))
                continue;
            qconf = &lcore_conf[lcore_id];
            n_tx_queue = qconf->n_tx_port;
            if (n_tx_queue > MAX_TX_QUEUE_PER_LCORE) {
                RTE_LOG(ERR, COMMON,
                        "error: too many tx queues (%u) for lcore: %u\n",
                        (unsigned)n_tx_queue + 1, (unsigned)lcore_id);
                return -1;
            }

            qconf->tx_queue_id[port_id] = queue_id;
            queue_id++;

            qconf->tx_port_id[qconf->n_tx_port] = port_id;
            qconf->n_tx_port++;
        }
    }
    return 0;
}

/* Parse the argument given in the command line of the application */
int parse_dpdk_common_args(int argc, char **argv) {
    int opt, ret;
    double val;
    char **argvopt;
    int option_index;
    char *prgname = argv[0];

    argvopt = argv;

    /* Error or normal output strings. */
    while ((opt = getopt_long(argc, argvopt, short_options, lgopts,
                              &option_index)) != EOF) {
        switch (opt) {
            /* portmask */
            case 'p':
                enabled_port_mask = parse_portmask(optarg);
                if (enabled_port_mask == 0) {
                    fprintf(stderr, "Invalid portmask\n");
                    print_usage(prgname);
                    return -1;
                }
                break;

            case 'P':
                promiscuous_on = 1;
                break;

            /* long options */
            case CMD_LINE_OPT_CONFIG_NUM:
                ret = parse_config(optarg);
                if (ret) {
                    fprintf(stderr, "Invalid config\n");
                    print_usage(prgname);
                    return -1;
                }
                break;

            case CMD_LINE_OPT_REPORT_CORE_NUM:
                ret = parse_ul_numeric(optarg);
                report_core = ret;
                break;

            case CMD_LINE_OPT_ETH_DEST_NUM:
                parse_eth_dest(optarg);
                break;

            case CMD_LINE_OPT_NO_NUMA_NUM:
                numa_on = 0;
                break;

            case CMD_LINE_OPT_ENABLE_JUMBO_NUM: {
                const struct option lenopts = {"max-pkt-len", required_argument,
                                               0, 0};

                port_conf.txmode.offloads |= RTE_ETH_TX_OFFLOAD_MULTI_SEGS;

                /*
                 * if no max-pkt-len set, use the default
                 * value ETHER_MAX_LEN.
                 */
                if (getopt_long(argc, argvopt, "", &lenopts, &option_index) ==
                    0) {
                    ret = parse_ul_numeric(optarg);
                    if (ret < 64 || ret > MAX_JUMBO_PKT_LEN) {
                        fprintf(stderr, "invalid maximum packet length\n");
                        print_usage(prgname);
                        return -1;
                    }
                    frame_size = ret;
                    port_conf.rxmode.mtu =
                        (uint32_t)ret - RTE_ETHER_HDR_LEN - RTE_ETHER_CRC_LEN;
                }
                break;
            }

            case CMD_LINE_OPT_PARSE_PER_PORT_POOL_NUM:
                RTE_LOG(INFO, COMMON, "per port buffer pool is enabled\n");
                per_port_pool = 1;
                break;

            case CMD_LINE_OPT_WORKER_NUM:
                ret = parse_ul_numeric(optarg);
                if (ret < 0) {
                    RTE_LOG(ERR, COMMON,
                            "parse command line argument --num-worker error\n");
                    rte_exit(-1, "command line parse error");
                }
                num_worker = ret;
                break;

            case CMD_LINE_OPT_RX_DESCRIPTOR_NUM:
                ret = parse_ul_numeric(optarg);
                if (ret < 0) {
                    RTE_LOG(
                        ERR, COMMON,
                        "parse command line argument --rx-descriptor error\n");
                    rte_exit(-1, "command line parse error");
                }
                nb_rxd = ret;
                break;

            case CMD_LINE_OPT_TX_DESCRIPTOR_NUM:
                ret = parse_ul_numeric(optarg);
                if (ret < 0) {
                    RTE_LOG(
                        ERR, COMMON,
                        "parse command line argument --tx-descriptor error\n");
                    rte_exit(-1, "command line parse error");
                }
                nb_txd = ret;
                break;

            case CMD_LINE_OPT_BUFFER_WARM_NUM:
                ret = parse_ul_numeric(optarg);
                if (ret < 0) {
                    RTE_LOG(
                        ERR, COMMON,
                        "parse command line argument --buffer-warm error\n");
                    rte_exit(-1, "command line parse error");
                }
                packet_warm_limit = (1 << ret);
                RTE_LOG(INFO, COMMON, "warm the first %d packets\n",
                        packet_warm_limit);
                break;

            case CMD_LINE_OPT_CACHELINE_NUM:
                ret = parse_pqos_config(optarg);
                if (ret) {
                    RTE_LOG(ERR, COMMON, "Invalid cache allocation config\n");
                    print_usage(prgname);
                    return -1;
                }
                break;

            case CMD_LINE_OPT_MODE_NUM:
                RTE_LOG(ERR, COMMON, "Set send mode\n");
                mode = SEND_LOOP;
                break;

            case CMD_LINE_OPT_RATIO_NUM:
                val = parse_d_numeric(optarg);
                if (val == HUGE_VAL || val == -HUGE_VAL) {
                    RTE_LOG(ERR, COMMON,
                            "parse command line argument --mem-factor error\n");
                    rte_exit(-1, "command line parse error");
                }
                ratio = val;
                break;

            case CMD_LINE_OPT_PACKET_SIZE_NUM:
                ret = parse_ul_numeric(optarg);
                if (ret < 0) {
                    RTE_LOG(
                        ERR, COMMON,
                        "parse command line argument --packet-size error\n");
                    rte_exit(-1, "command line parse error");
                }
                packet_size = ret;
                break;

            case CMD_LINE_OPT_PROM_METRICS_FILE_NUM:
                if (prom_metrics_file != NULL) free(prom_metrics_file);
                prom_metrics_file = strdup(optarg);
                if (prom_metrics_file == NULL || prom_metrics_file[0] == '\0') {
                    fprintf(stderr, "Invalid --prom-metrics-file\n");
                    print_usage(prgname);
                    return -1;
                }
                break;

            default:
                print_usage(prgname);
                return -1;
        }
    }

    if (optind >= 0) argv[optind - 1] = prgname;

    ret = optind - 1;
    optind = 1; /* reset getopt lib */
    return ret;
}
