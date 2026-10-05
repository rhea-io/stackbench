/* Only connect to the smoke test's loopback, malloc-backed namespace. */
#include "spdk/stdinc.h"
#include "spdk/env.h"
#include "spdk/nvme.h"
#include "spdk/sock.h"
#include "spdk/util.h"
#include "socket_mux.h"

#define CHECK(x) do { if (!(x)) { \
    fprintf(stderr, "%s:%d: %s (errno=%d)\n", __FILE__, __LINE__, #x, errno); \
    exit(1); } } while (0)

static void complete(void *arg, const struct spdk_nvme_cpl *cpl) {
    CHECK(!spdk_nvme_cpl_is_error(cpl));
    *(bool *)arg = true;
}

static void wait_io(struct spdk_nvme_qpair *qpair, bool *done) {
    uint64_t deadline = spdk_get_ticks() + 5 * spdk_get_ticks_hz();
    while (!*done) {
        CHECK(spdk_get_ticks() < deadline);
        CHECK(spdk_nvme_qpair_process_completions(qpair, 0) >= 0);
    }
}

int main(int argc, char **argv) {
    CHECK(argc == 3); /* logical-core mapping, ephemeral TCP port */
    struct mux_initializer init = {.program = "spdk-integrity"};
    CHECK(mux_init(&init) >= 0);
    CHECK(spdk_sock_set_default_impl("utcp") == 0);
    struct spdk_env_opts env;
    spdk_env_opts_init(&env);
    env.name = "spdk-integrity";
    env.no_pci = true;
    env.mem_size = 128;
    env.core_mask = NULL;
    env.lcore_map = argv[1];
    env.env_context = "--no-huge --legacy-mem --no-telemetry";
    CHECK(spdk_env_init(&env) == 0);
    if (spdk_env_get_core_count() > 1) {
        /* Probe the shared safety guard without starting a hardware backend.
         * It must reject before dispatching any socket/context operation. */
        int backend = mux_backend;
        int unsafe_backends[] = {MUX_BACKEND_IX, MUX_BACKEND_MTCP};
        for (size_t i = 0; i < SPDK_COUNTOF(unsafe_backends); i++) {
            mux_backend = unsafe_backends[i];
            CHECK(spdk_sock_listen("127.0.0.1", 0, "utcp") == NULL);
            CHECK(errno == ENOTSUP);
        }
        mux_backend = backend;
        puts("IX/mTCP multicore ownership rejection: PASS (guard only, no backend runtime)");
    }
    struct spdk_nvme_transport_id trid = {.trtype = SPDK_NVME_TRANSPORT_TCP,
                                         .adrfam = SPDK_NVMF_ADRFAM_IPV4};
    snprintf(trid.traddr, sizeof(trid.traddr), "127.0.0.1");
    snprintf(trid.trsvcid, sizeof(trid.trsvcid), "%s", argv[2]);
    snprintf(trid.subnqn, sizeof(trid.subnqn), "nqn.2016-06.io.spdk:stackbench-smoke");
    struct spdk_nvme_ctrlr *ctrlr = spdk_nvme_connect(&trid, NULL, 0);
    CHECK(ctrlr != NULL);
    struct spdk_nvme_ns *ns = spdk_nvme_ctrlr_get_ns(ctrlr, 1);
    CHECK(ns && spdk_nvme_ns_is_active(ns));
    CHECK(spdk_nvme_ns_get_sector_size(ns) == 512);
    CHECK(spdk_nvme_ns_get_num_sectors(ns) == 8192);
    struct spdk_nvme_qpair *qpair = spdk_nvme_ctrlr_alloc_io_qpair(ctrlr, NULL, 0);
    CHECK(qpair != NULL);
    const size_t size = 65536;
    unsigned char *expected = spdk_dma_zmalloc(size, 4096, NULL);
    unsigned char *actual = spdk_dma_zmalloc(size, 4096, NULL);
    CHECK(expected && actual);
    /* Distinct offset-dependent data spans multiple TCP PDUs, not just counters. */
    for (unsigned block = 0; block < 8; block++) {
        for (size_t i = 0; i < size; i++) expected[i] = (i * 131 + (i >> 8) + block * 17) & 255;
        bool done = false;
        CHECK(spdk_nvme_ns_cmd_write(ns, qpair, expected, block * 128, 128,
                                    complete, &done, 0) == 0);
        wait_io(qpair, &done);
    }
    for (unsigned block = 0; block < 8; block++) {
        for (size_t i = 0; i < size; i++) expected[i] = (i * 131 + (i >> 8) + block * 17) & 255;
        memset(actual, 0xcc, size);
        bool done = false;
        CHECK(spdk_nvme_ns_cmd_read(ns, qpair, actual, block * 128, 128,
                                   complete, &done, 0) == 0);
        wait_io(qpair, &done);
        CHECK(memcmp(expected, actual, size) == 0);
    }
    spdk_dma_free(expected);
    spdk_dma_free(actual);
    CHECK(spdk_nvme_ctrlr_free_io_qpair(qpair) == 0);
    CHECK(spdk_nvme_detach(ctrlr) == 0);
    spdk_env_fini();
    CHECK(mux_fini() == 0);
    puts("NVMe/TCP utcp payload integrity: PASS (8 distinct 64 KiB regions)");
    return 0;
}
