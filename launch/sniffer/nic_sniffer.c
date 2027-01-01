/* Copyright (c) 2025-2026 Minhu Wang. SPDX-License-Identifier: MIT
 *
 * stackbench-nic-sniffer PCI-ADDRESS INTERFACE: has the NIC copy every frame the port receives and sends (mlx5's
 * sniffer flow tables) to a queue of this process, which polls it on the CPU it was started on and keeps a record per
 * copy in memory. SIGTERM ends it with a summary on stdout; the records themselves go nowhere. A diagnostic. */
#define _GNU_SOURCE
#include <errno.h>
#include <infiniband/verbs.h>
#include <inttypes.h>
#include <limits.h>
#include <netinet/in.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <time.h>

enum {
    PORT = 1,     /* each port of the NIC is a PCI function of its own */
    SLOTS = 4096, /* 2.8 ms of frames at 1.45 M/s */
    KEPT = 128,   /* bytes of a frame that reach memory */
    FRAME = 2048, /* the longest frame a slot takes: the NIC drops a longer one, it doesn't cut it */
};
#define RECORDS (UINT64_C(1) << 28) /* 4 GiB: 75 s of 3.5 M frames/s */

enum direction { RECEIVED, SENT, OTHER, DIRECTIONS }; /* to our MAC, from it, neither (broadcasts) */

struct record {
    uint64_t stamp; /* the NIC's free-running clock when it completed the copy */
    uint16_t length, direction, source_port, destination_port;
};

enum { COUNTERS = 4 };
static const char *const counter_names[COUNTERS] = {"rx_packets_phy", "tx_packets_phy", "rx_discards_phy",
                                                    "out_of_buffer"};

static uint8_t slots[SLOTS][KEPT] __attribute__((aligned(4096)));
static uint8_t junk[FRAME - KEPT];
static volatile sig_atomic_t stopped;

static void stop(int signal) {
    (void)signal;
    stopped = 1;
}

__attribute__((noreturn)) static void fail(const char *call, int error) {
    fprintf(stderr, "stackbench-nic-sniffer: %s failed: errno %d (%s)\n", call, error, strerror(error));
    exit(1);
}

static void done(const char *call, int error) {
    if (error) fail(call, error);
}

static void *made(const char *call, void *result) {
    if (!result) fail(call, errno);
    return result;
}

static uint64_t now(void) {
    struct timespec time;
    clock_gettime(CLOCK_MONOTONIC, &time);
    return time.tv_sec * UINT64_C(1000000000) + time.tv_nsec;
}

/* The port's own counts from ethtool (the netdev's software ones miss DPDK's frames) and, from sysfs, the frames lost
 * for want of a receive slot at the queues made through verbs. */
static void read_counters(const char *interface, const char *device, uint64_t values[COUNTERS]) {
    char command[512], line[256], name[64];
    uint64_t value;
    int found = 0;
    snprintf(command, sizeof command,
             ETHTOOL " -S %s && read count < /sys/class/infiniband/%s/ports/%d/hw_counters/out_of_buffer"
                     " && echo out_of_buffer: $count", interface, device, PORT);
    FILE *output = made("popen", popen(command, "r"));
    while (fgets(line, sizeof line, output))
        if (sscanf(line, " %63[^:]: %" SCNu64, name, &value) == 2)
            for (int i = 0; i < COUNTERS; i++)
                if (!strcmp(name, counter_names[i])) values[i] = value, found++;
    if (pclose(output) || found != COUNTERS) fail(command, ENODATA);
}

static struct ibv_device *find_device(const char *pci) {
    struct ibv_device **devices = made("ibv_get_device_list", ibv_get_device_list(NULL));
    for (; *devices; devices++) {
        char link[PATH_MAX], path[PATH_MAX];
        snprintf(link, sizeof link, "%s/device", (*devices)->ibdev_path);
        if (realpath(link, path) && !strcmp(basename(path), pci)) return *devices;
    }
    fail("ibv_get_device_list (no device at this PCI address)", ENODEV);
}

static void post(struct ibv_qp *qp, uint64_t slot, const struct ibv_mr *kept, const struct ibv_mr *rest) {
    struct ibv_sge parts[] = {{(uintptr_t)slots[slot], KEPT, kept->lkey},
                              {(uintptr_t)rest->addr, FRAME - KEPT, rest->lkey}};
    struct ibv_recv_wr receive = {.wr_id = slot, .sg_list = parts, .num_sge = 2}, *bad;
    done("ibv_post_recv", ibv_post_recv(qp, &receive, &bad));
}

static uint16_t be16(const uint8_t *bytes) {
    return bytes[0] << 8 | bytes[1];
}

int main(int argc, char **argv) {
    (void)argc;
    const char *interface = argv[2];
    char path[PATH_MAX];
    uint8_t mac[6];
    signal(SIGTERM, stop);

    snprintf(path, sizeof path, "/sys/class/net/%s/address", interface);
    FILE *address = made(path, fopen(path, "r"));
    if (fscanf(address, "%hhx:%hhx:%hhx:%hhx:%hhx:%hhx", &mac[0], &mac[1], &mac[2], &mac[3], &mac[4], &mac[5]) != 6)
        fail(path, EINVAL);
    struct record *records = mmap(NULL, RECORDS * sizeof *records, PROT_READ | PROT_WRITE,
                                  MAP_PRIVATE | MAP_ANONYMOUS | MAP_POPULATE, -1, 0);
    if (records == MAP_FAILED) fail("mmap", errno);

    struct ibv_device *device = find_device(argv[1]);
    const char *name = ibv_get_device_name(device);
    struct ibv_context *context = made("ibv_open_device", ibv_open_device(device));
    struct ibv_device_attr_ex limits;
    done("ibv_query_device_ex", ibv_query_device_ex(context, NULL, &limits));
    struct ibv_pd *pd = made("ibv_alloc_pd", ibv_alloc_pd(context));
    struct ibv_mr *kept = made("ibv_reg_mr", ibv_reg_mr(pd, slots, sizeof slots, IBV_ACCESS_LOCAL_WRITE));
    struct ibv_mr *rest = ibv_alloc_null_mr(pd);
    int no_null_mr = rest ? 0 : errno;
    if (!rest) rest = made("ibv_reg_mr", ibv_reg_mr(pd, junk, sizeof junk, IBV_ACCESS_LOCAL_WRITE));

    struct ibv_cq_init_attr_ex cq_attributes = {
        .cqe = SLOTS, .wc_flags = IBV_WC_EX_WITH_BYTE_LEN | IBV_WC_EX_WITH_COMPLETION_TIMESTAMP};
    struct ibv_cq_ex *cq = made("ibv_create_cq_ex", ibv_create_cq_ex(context, &cq_attributes));
    struct ibv_qp_init_attr qp_attributes = {
        .send_cq = ibv_cq_ex_to_cq(cq), .recv_cq = ibv_cq_ex_to_cq(cq),
        .cap = {.max_recv_wr = SLOTS, .max_recv_sge = 2}, .qp_type = IBV_QPT_RAW_PACKET};
    struct ibv_qp *qp = made("ibv_create_qp", ibv_create_qp(pd, &qp_attributes));
    struct ibv_qp_attr state = {.qp_state = IBV_QPS_INIT, .port_num = PORT};
    done("ibv_modify_qp to INIT", ibv_modify_qp(qp, &state, IBV_QP_STATE | IBV_QP_PORT));
    state.qp_state = IBV_QPS_RTR;
    done("ibv_modify_qp to RTR", ibv_modify_qp(qp, &state, IBV_QP_STATE));
    for (uint64_t slot = 0; slot < SLOTS; slot++) post(qp, slot, kept, rest);

    uint64_t before[COUNTERS], after[COUNTERS];
    read_counters(interface, name, before);
    struct ibv_flow_attr sniffer = {.type = IBV_FLOW_ATTR_SNIFFER, .size = sizeof sniffer, .port = PORT};
    made("ibv_create_flow", ibv_create_flow(qp, &sniffer));
    printf("sniffing %s port %d (%s, %s)\n", name, PORT, argv[1], interface);
    fflush(stdout);

    uint64_t copies[DIRECTIONS] = {0}, used = 0, errors = 0, gap = 0, start = now(), last = start;
    enum ibv_wc_status first_error = IBV_WC_SUCCESS;
    uint32_t first_vendor_error = 0;
    struct ibv_poll_cq_attr poll = {0};
    while (!stopped && used < RECORDS) {
        uint64_t time = now();
        if (time - last > gap) gap = time - last;
        last = time;
        int status = ibv_start_poll(cq, &poll);
        if (status == ENOENT) continue;
        done("ibv_start_poll", status);
        uint64_t slot = cq->wr_id;
        if (cq->status == IBV_WC_SUCCESS) {
            const uint8_t *frame = slots[slot], *tcp = frame + 14 + (frame[14] & 15) * 4;
            int is_tcp = be16(frame + 12) == 0x0800 && frame[23] == IPPROTO_TCP;
            enum direction direction = !memcmp(frame + 6, mac, 6) ? SENT : !memcmp(frame, mac, 6) ? RECEIVED : OTHER;
            records[used++] = (struct record){ibv_wc_read_completion_ts(cq), ibv_wc_read_byte_len(cq), direction,
                                              is_tcp ? be16(tcp) : 0, is_tcp ? be16(tcp + 2) : 0};
            copies[direction]++;
        } else if (!errors++) {
            first_error = cq->status;
            first_vendor_error = ibv_wc_read_vendor_err(cq);
        }
        ibv_end_poll(cq);
        post(qp, slot, kept, rest);
    }
    read_counters(interface, name, after);

    printf("polled for %.3f s\n", (last - start) / 1e9);
    printf("copies: %" PRIu64 " received, %" PRIu64 " sent, %" PRIu64 " neither to nor from our MAC\n", copies[RECEIVED],
           copies[SENT], copies[OTHER]);
    printf("CQEs with an error: %" PRIu64 " (first: %s, vendor error 0x%x)\n", errors, ibv_wc_status_str(first_error),
           first_vendor_error);
    printf("largest gap between two polls: %" PRIu64 " ns\n", gap);
    for (int i = 0; i < COUNTERS; i++)
        printf("%s: %" PRIu64 " before, %" PRIu64 " after, %" PRIu64 " more\n", counter_names[i], before[i], after[i],
               after[i] - before[i]);
    printf("null MR: %s (errno %d)\n", no_null_mr ? "no, one shared junk buffer" : "yes", no_null_mr);
    printf("time stamp frequency: %" PRIu64 " kHz\n", limits.hca_core_clock);
    return 0;
}
