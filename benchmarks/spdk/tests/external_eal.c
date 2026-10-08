/* Exercise the real target's external-init branch without a NIC backend. */
#include <rte_eal.h>
#include <rte_malloc.h>
#include <pthread.h>
#include "spdk/env_dpdk.h"
#define main target_main
#include "../src/nvmf_main.c"
#undef main

static void *check_registered_core_count(void *arg) {
    unsigned enabled = *(unsigned *)arg;
    if (rte_thread_register() != 0) return (void *)1;
    bool correct = spdk_env_get_core_count() == enabled &&
                   rte_lcore_count() == enabled + 1;
    rte_thread_unregister();
    return correct ? NULL : (void *)1;
}

int main(int argc, char **argv) {
    char *cores = NULL, *mem_size = "256";
    for (int i = 1; i + 1 < argc; i++) {
        if (strcmp(argv[i], "--lcores") == 0) cores = argv[i + 1];
        if (strcmp(argv[i], "--mem-size") == 0) mem_size = argv[i + 1];
    }
    if (!cores) return 1;
    char prefix[64];
    snprintf(prefix, sizeof(prefix), "spdk_external_%ld", (long)getpid());
    char *eal[] = {"external-eal-smoke", "--lcores", cores, "--no-pci",
                   "--no-huge", "--legacy-mem", "--iova-mode=va", "--no-shconf", "--no-telemetry",
                   "--file-prefix", prefix, "-m", mem_size, NULL};
    if (rte_eal_init(SPDK_COUNTOF(eal) - 1, eal) < 0) return 1;
    unsigned enabled = spdk_env_get_core_count();
    pthread_t helper;
    void *result;
    if (pthread_create(&helper, NULL, check_registered_core_count, &enabled) != 0 ||
        pthread_join(helper, &result) != 0 || result != NULL) return 1;
    puts("Registered helper excluded from SPDK core count: PASS");
    optind = 1;
    int rc = target_main(argc, argv);
    /* SPDK must not take ownership or destroy the externally supplied EAL. */
    void *memory = rte_malloc(NULL, 4096, 0);
    bool external = spdk_env_dpdk_external_init();
    bool alive = memory != NULL;
    rte_free(memory);
    int cleanup = rte_eal_cleanup();
    if (rc || !external || !alive || cleanup) return 1;
    puts("External EAL postinit/ownership/cleanup: PASS");
    return 0;
}
