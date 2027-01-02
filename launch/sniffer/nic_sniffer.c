/* Copyright (c) 2025-2026 Minhu Wang. SPDX-License-Identifier: MIT
 *
 * stackbench-nic-sniffer PCI-ADDRESS INTERFACE PORT: has the NIC copy every frame the port receives and sends (mlx5's
 * sniffer flow tables) to a queue of this process, which polls it on the CPU it was started on and keeps a record per
 * copy in memory. PORT is the TCP port the server listens on. SIGTERM ends it: a summary on stdout, the records in the
 * file the environment names as SB_SNIFF. With SB_SNIFF_IDLE=1 it asks for no copies and polls its empty queue: what a
 * busy CPU alone costs the server. With SB_SNIFF_BATCH=1 it takes up to 32 completions per poll and posts them back as
 * one linked list, writing the same records.
 *
 * It shares PCIe and the last-level cache with the server: a copy costs a cache line for its slot and one for its CQE,
 * the rest of the frame stays in the NIC if that has a null MR, and the records bypass the caches. */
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
#include <x86intrin.h>

enum {
    PORT = 1,     /* each port of the NIC is a PCI function of its own */
    SLOTS = 2048, /* 1.4 ms of frames at 1.45 M/s */
    POLL_BATCH = 32, /* completions polled and posted back together under SB_SNIFF_BATCH=1 */
    KEPT = 64,    /* bytes of a frame that reach memory: Ethernet, IPv4 and TCP without options are 54 */
    HUGE_PAGE = 2 << 20,
    FRAME = 2048, /* the longest frame a slot takes: the NIC drops a longer one, it doesn't cut it */
};
/* 16 bytes each: 4 GiB for RECORD_BITS 28, 75 s of 3.5 M frames/s. One more ends the sniffer with an error. */
#define RECORDS (UINT64_C(1) << RECORD_BITS)
#define GAP_NS UINT64_C(100000) /* a longer time between two polls goes to the file */

/* The file, little endian, its four parts one right after the other:
 *
 * head, 56 bytes: "SBSNIFF" with its NUL and six u64: the number of pairs, the number of records, the kHz of the NIC's
 *   clock, the server's TCP port, the copies that completed with an error and have no record, and the frames lost
 *   meanwhile for want of a receive slot: copies, or the server's own where its queue is on the same counter
 *   (out_of_buffer).
 * pairs, 24 bytes each, in the order of time: u64 TSC, u64 the NIC's clock at that TSC, u64 the TSC cycles the reading
 *   took, whose middle the first is. EDGE_PAIRS before the first record, one about every second, EDGE_PAIRS at the end.
 * records, 16 bytes each, one per copied frame in the order in which the NIC completed them, from before the server
 *   opened its port on:
 *   u64 bits 0 to 47: the NIC's clock when it completed the copy, its low bits (the pairs have all 64); bits 48 to 63:
 *       the octets of TCP payload, from the IPv4 and TCP headers
 *   u32 TCP sequence number
 *   u16 the client's TCP port
 *   u8  the last byte of the client's IPv4 address
 *   u8  flags: 1 sent (from our MAC; else received), 2 SYN, 4 FIN, 8 not TCP of the server's port, 16 neither to nor
 *       from our MAC. With 8, payload and sequence number are 0, the port is the EtherType and the address byte is the
 *       first one of the destination MAC (0xff broadcast, 0x33 IPv6 multicast, 0x01 other multicast): what tells
 *       whether the server's queue got the frame too.
 * gaps, after the last record up to the end of the file: u64 their number, there also when it is 0, then 16 bytes each,
 *   in the order of polling: u64 TSC at the start of a poll, u64 TSC at the start of the next one. They are all those
 *   strictly more than GAP_NS apart, in TSC cycles at the rate measured against CLOCK_MONOTONIC before the first poll.
 *   A poll reads the TSC once, which ends one interval and begins the next, without a hole from just before the first
 *   poll to the start of the last. */
struct head {
    char magic[8];
    uint64_t pairs, records, nic_khz, server_port, cqe_errors, out_of_buffer;
};
struct pair {
    uint64_t tsc, nic, window;
};
struct record {
    uint64_t stamp : 48, length : 16;
    uint32_t sequence;
    uint16_t client_port;
    uint8_t client, flags;
};
struct gap {
    uint64_t begin, end;
};
_Static_assert(sizeof(struct head) == 56 && sizeof(struct pair) == 24 && sizeof(struct record) == 16 &&
                   sizeof(struct gap) == 16, "layout");
enum { SENT = 1, SYN = 2, FIN = 4, OTHER = 8, NEITHER = 16 };
enum { EDGE_PAIRS = 5, READINGS = 8 /* a pair is the quickest of them */ };

enum { OUT_OF_BUFFER = 3, COUNTERS };
static const char *const counter_names[COUNTERS] = {"rx_packets_phy", "tx_packets_phy", "rx_discards_phy",
                                                    "out_of_buffer"};

static uint8_t slots[SLOTS][KEPT] __attribute__((aligned(4096)));
static uint8_t junk[FRAME - KEPT];
static struct pair pairs[1 << 16]; /* 18 hours */
static struct gap gaps[1 << 16] __attribute__((aligned(4096))); /* 1 MiB; one more ends the sniffer with an error */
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

static uint64_t tsc(void) {
    _mm_lfence();
    uint64_t time = __rdtsc();
    _mm_lfence();
    return time;
}

/* CLOCK_MONOTONIC and the TSC at the same time, to measure the TSC's rate between two of them. */
struct anchor {
    uint64_t tsc, ns, window;
};

static struct anchor read_anchor(void) {
    struct anchor best = {.window = UINT64_MAX};
    for (int i = 0; i < READINGS; i++) {
        uint64_t start = tsc(), ns = now(), window = tsc() - start;
        if (window < best.window) best = (struct anchor){start + window / 2, ns, window};
    }
    return best;
}

static struct pair read_clocks(struct ibv_context *context) {
    struct pair best = {.window = UINT64_MAX};
    for (int i = 0; i < READINGS; i++) {
        struct ibv_values_ex values = {.comp_mask = IBV_VALUES_MASK_RAW_CLOCK};
        uint64_t start = tsc();
        int error = ibv_query_rt_values_ex(context, &values);
        uint64_t window = tsc() - start;
        done("ibv_query_rt_values_ex", error);
        if (window < best.window) best = (struct pair){start + window / 2, values.raw_clock.tv_nsec, window};
    }
    return best;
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

static struct record describe(const uint8_t *frame, uint64_t stamp, const uint8_t *mac, uint16_t port) {
    const uint8_t *ip = frame + 14, *tcp = ip + (ip[0] & 15) * 4;
    int sent = !memcmp(frame + 6, mac, 6);
    struct record record = {.stamp = stamp, .flags = sent ? SENT : memcmp(frame, mac, 6) ? NEITHER : 0};
    if (be16(frame + 12) != 0x0800 || ip[9] != IPPROTO_TCP || be16(sent ? tcp : tcp + 2) != port) {
        record.flags |= OTHER;
        record.client_port = be16(frame + 12);
        record.client = frame[0];
        return record;
    }
    record.length = be16(ip + 2) - (ip[0] & 15) * 4 - (tcp[12] >> 4) * 4;
    record.sequence = (uint32_t)be16(tcp + 4) << 16 | be16(tcp + 6);
    record.client_port = be16(sent ? tcp + 2 : tcp);
    record.client = ip[sent ? 19 : 15];
    record.flags |= (tcp[13] & 2 ? SYN : 0) | (tcp[13] & 1 ? FIN : 0);
    return record;
}

/* Four records, a cache line, past the caches. */
static void stream(struct record *to, const struct record *from) {
    for (int i = 0; i < 4; i++) _mm_stream_si128((__m128i *)&to[i], _mm_load_si128((const __m128i *)&from[i]));
}

struct poll_state {
    struct record batch[4] __attribute__((aligned(64)));
    struct record *records;
    uint64_t received, sent, used, errors;
    enum ibv_wc_status first_error;
    uint32_t first_vendor_error;
    struct ibv_sge post_sges[POLL_BATCH][2];
    struct ibv_recv_wr post_wrs[POLL_BATCH];
};

static int poll_batch(struct ibv_cq_ex *cq, struct ibv_qp *qp, struct poll_state *s,
                      const uint8_t *mac, uint16_t server_port, int max_poll) {
    int n = 0, status = 0;
    do {
        uint64_t slot = cq->wr_id;
        if (cq->status == IBV_WC_SUCCESS) {
            if (s->used == RECORDS) fail("keeping a record (their array is full)", ENOBUFS);
            struct record record = describe(slots[slot], ibv_wc_read_completion_ts(cq), mac, server_port);
            s->sent += record.flags & SENT;
            s->received += !(record.flags & (SENT | NEITHER));
            s->batch[s->used++ % 4] = record;
            if (s->used % 4 == 0) stream(&s->records[s->used - 4], s->batch);
        } else if (!s->errors++) {
            s->first_error = cq->status;
            s->first_vendor_error = ibv_wc_read_vendor_err(cq);
        }
        if (n > 0) s->post_wrs[n - 1].next = &s->post_wrs[n];
        s->post_sges[n][0].addr = (uintptr_t)slots[slot];
        s->post_wrs[n].wr_id = slot;
        s->post_wrs[n].next = NULL;
        n++;
    } while (n < max_poll && (status = ibv_next_poll(cq)) == 0);
    ibv_end_poll(cq);
    if (n < max_poll && status != ENOENT) done("ibv_next_poll", status);
    struct ibv_recv_wr *bad;
    done("ibv_post_recv", ibv_post_recv(qp, &s->post_wrs[0], &bad));
    return n;
}

int main(int argc, char **argv) {
    (void)argc;
    const char *interface = argv[2];
    const uint16_t server_port = atoi(argv[3]);
    char path[PATH_MAX];
    uint8_t mac[6];
    signal(SIGTERM, stop);

    snprintf(path, sizeof path, "/sys/class/net/%s/address", interface);
    FILE *address = made(path, fopen(path, "r"));
    if (fscanf(address, "%hhx:%hhx:%hhx:%hhx:%hhx:%hhx", &mac[0], &mac[1], &mac[2], &mac[3], &mac[4], &mac[5]) != 6)
        fail(path, EINVAL);
    FILE *file = made("fopen SB_SNIFF", fopen(getenv("SB_SNIFF"), "wb"));
    const struct anchor first_anchor = read_anchor(); /* the second comes after the records are populated */
    /* transparent huge pages: mtd needs them too, so the host has them */
    struct record *records = made("aligned_alloc", aligned_alloc(HUGE_PAGE, RECORDS * sizeof *records));
    if (madvise(records, RECORDS * sizeof *records, MADV_HUGEPAGE)) fail("madvise MADV_HUGEPAGE", errno);
    if (madvise(records, RECORDS * sizeof *records, MADV_POPULATE_WRITE)) fail("madvise MADV_POPULATE_WRITE", errno);
    if (madvise(gaps, sizeof gaps, MADV_POPULATE_WRITE)) fail("madvise MADV_POPULATE_WRITE of the gaps", errno);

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

    /* mlx5 makes it a ring of SLOTS. That is enough: a slot is posted again after its CQE was given back. */
    struct ibv_cq_init_attr_ex cq_attributes = {
        .cqe = SLOTS - 1, .wc_flags = IBV_WC_EX_WITH_COMPLETION_TIMESTAMP};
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

    uint64_t paired = 0, before[COUNTERS], after[COUNTERS];
    while (paired < EDGE_PAIRS) pairs[paired++] = read_clocks(context);
    read_counters(interface, name, before);
    const struct anchor second_anchor = read_anchor();
    const double cycles_per_ns = (double)(second_anchor.tsc - first_anchor.tsc) / (second_anchor.ns - first_anchor.ns);
    const uint64_t gap_limit = GAP_NS * cycles_per_ns, pair_interval = 1e9 * cycles_per_ns;
    struct ibv_flow_attr sniffer = {.type = IBV_FLOW_ATTR_SNIFFER, .size = sizeof sniffer, .port = PORT};
    const char *idle = getenv("SB_SNIFF_IDLE");
    if (idle && strcmp(idle, "1")) fail("SB_SNIFF_IDLE (not 1)", EINVAL);
    const char *batched = getenv("SB_SNIFF_BATCH");
    if (batched && strcmp(batched, "1")) fail("SB_SNIFF_BATCH (not 1)", EINVAL);
    if (idle && batched) fail("SB_SNIFF_IDLE with SB_SNIFF_BATCH", EINVAL);
    const int max_poll = batched ? POLL_BATCH : 1;
    struct ibv_flow *flow = idle ? NULL : made("ibv_create_flow", ibv_create_flow(qp, &sniffer));
    const char *mode = idle ? ", idle: no copies" : batched ? ", batch 32" : "";
    printf("sniffing %s port %d (%s, %s)%s\n", name, PORT, argv[1], interface, mode);
    fflush(stdout);

    struct poll_state polled = {.records = records, .first_error = IBV_WC_SUCCESS};
    for (int i = 0; i < POLL_BATCH; i++) {
        polled.post_sges[i][0] = (struct ibv_sge){0, KEPT, kept->lkey};
        polled.post_sges[i][1] = (struct ibv_sge){(uintptr_t)rest->addr, FRAME - KEPT, rest->lkey};
        polled.post_wrs[i] = (struct ibv_recv_wr){.sg_list = polled.post_sges[i], .num_sge = 2};
    }

    uint64_t gapped = 0, largest_gap = 0, non_empty_polls = 0, max_batch = 0;
    uint64_t start = tsc(), last = start, last_pair = start;
    struct ibv_poll_cq_attr poll = {0};
    while (!stopped) {
        uint64_t time = tsc();
        if (time - last > largest_gap) largest_gap = time - last;
        if (time - last > gap_limit) {
            if (gapped == sizeof gaps / sizeof *gaps) fail("keeping a poll gap (their array is full)", ENOBUFS);
            gaps[gapped++] = (struct gap){last, time};
        }
        last = time;
        int status = ibv_start_poll(cq, &poll);
        if (status == ENOENT) {
            if (time - last_pair >= pair_interval) {
                pairs[paired++] = read_clocks(context);
                last_pair = time;
            }
            continue;
        }
        done("ibv_start_poll", status);
        int n = poll_batch(cq, qp, &polled, mac, server_port, max_poll);
        if (batched) {
            non_empty_polls++;
            if ((uint64_t)n > max_batch) max_batch = (uint64_t)n;
        }
    }
    if (polled.used % 4) stream(&records[polled.used & ~UINT64_C(3)], polled.batch);
    _mm_sfence();
    for (int i = 0; i < EDGE_PAIRS; i++) pairs[paired++] = read_clocks(context);
    if (flow) done("ibv_destroy_flow", ibv_destroy_flow(flow));
    else if (polled.used) fail("SB_SNIFF_IDLE (a copy came all the same)", EPROTO);
    read_counters(interface, name, after);

    printf("polled for %.3f s\n", (last - start) / cycles_per_ns / 1e9);
    if (batched)
        printf("batch: up to %d, %" PRIu64 " non-empty polls, max batch %" PRIu64 ", mean %.2f\n",
               POLL_BATCH, non_empty_polls, max_batch,
               non_empty_polls ? (double)(polled.used + polled.errors) / non_empty_polls : 0.0);
    printf("copies: %" PRIu64 " received, %" PRIu64 " sent, %" PRIu64 " neither to nor from our MAC\n", polled.received,
           polled.sent, polled.used - polled.received - polled.sent);
    printf("CQEs with an error: %" PRIu64 " (first: %s, vendor error 0x%x)\n", polled.errors,
           ibv_wc_status_str(polled.first_error), polled.first_vendor_error);
    printf("largest gap between two polls: %" PRIu64 " ns\n", (uint64_t)(largest_gap / cycles_per_ns));
    printf("poll gaps above %" PRIu64 " ns (%" PRIu64 " TSC cycles): %" PRIu64 "\n", GAP_NS, gap_limit, gapped);
    for (int i = 0; i < COUNTERS; i++)
        printf("%s: %" PRIu64 " before, %" PRIu64 " after, %" PRIu64 " more\n", counter_names[i], before[i], after[i],
               after[i] - before[i]);
    printf("null MR: %s (errno %d)\n", no_null_mr ? "no, one shared junk buffer" : "yes", no_null_mr);
    printf("time stamp frequency: %" PRIu64 " kHz\n", limits.hca_core_clock);
    fflush(stdout);

    struct head head = {"SBSNIFF", paired, polled.used, limits.hca_core_clock, server_port, polled.errors,
                        after[OUT_OF_BUFFER] - before[OUT_OF_BUFFER]};
    if (fwrite(&head, sizeof head, 1, file) != 1 || fwrite(pairs, sizeof *pairs, paired, file) != paired ||
        fwrite(records, sizeof *records, polled.used, file) != polled.used || fwrite(&gapped, sizeof gapped, 1, file) != 1 ||
        fwrite(gaps, sizeof *gaps, gapped, file) != gapped || fclose(file))
        fail("writing SB_SNIFF", errno);
    return 0;
}
