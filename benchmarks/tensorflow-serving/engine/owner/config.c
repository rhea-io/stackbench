#include "tfs_owner.h"
#include <errno.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>

void tfs_net_config_default(struct tfs_net_config *config)
{
    if (!config) return;
    *config = (struct tfs_net_config){
        .owners = 1,
        .max_connections = 16384,
        .backlog = 1024,
        .wait_ms = 0,
        .cpu_base = -1,
        .stats_path = NULL,
    };
}

/* Plain decimal digits only: no sign, blank, prefix or suffix. */
static int parse(const char *text, unsigned long min, unsigned long max, unsigned long *out)
{
    unsigned long value = 0;
    if (!*text) return -EINVAL;
    for (const char *p = text; *p; ++p) {
        if (*p < '0' || *p > '9') return -EINVAL;
        value = value * 10 + (unsigned long)(*p - '0');
        if (value > max) return -ERANGE;
    }
    if (value < min) return -ERANGE;
    *out = value;
    return 0;
}

static int setting(const char *name, unsigned long min, unsigned long max, unsigned long *out,
                   char *error, size_t error_size)
{
    const char *text = getenv(name);
    if (!text) return 0;
    if (!parse(text, min, max, out)) return 0;
    if (error && error_size)
        snprintf(error, error_size, "%s must be an integer in %lu..%lu, not \"%s\"", name, min, max, text);
    return -EINVAL;
}

/* Beside tfs_owner.h's settings, TFS_ENGINE_CPU_BASE (0..INT_MAX): owner i on
 * CPU base + i where the stack executor pins threads; unset, cpu_base -1. */
int tfs_net_config_from_env(struct tfs_net_config *config, char *error, size_t error_size)
{
    if (!config) return -EINVAL;
    if (error && error_size) error[0] = '\0';
    tfs_net_config_default(config);
    unsigned long owners = config->owners, wait_ms = (unsigned long)config->wait_ms;
    unsigned long connections = config->max_connections, cpu_base = ULONG_MAX;
    if (setting("TFS_ENGINE_OWNERS", 1, TFS_MAX_OWNERS, &owners, error, error_size) ||
        setting("TFS_ENGINE_WAIT_MS", 0, 1000, &wait_ms, error, error_size) ||
        setting("TFS_ENGINE_MAX_CONNECTIONS", 1, TFS_MAX_CONNECTIONS, &connections, error, error_size) ||
        setting("TFS_ENGINE_CPU_BASE", 0, INT_MAX, &cpu_base, error, error_size))
        return -EINVAL;
    if (connections < owners) {
        if (error && error_size)
            snprintf(error, error_size, "TFS_ENGINE_MAX_CONNECTIONS (%lu) is below TFS_ENGINE_OWNERS (%lu)",
                     connections, owners);
        return -EINVAL;
    }
    const char *stats = getenv("TFS_ENGINE_STATS");
    if (stats && !*stats) {
        if (error && error_size) snprintf(error, error_size, "TFS_ENGINE_STATS must name a file");
        return -EINVAL;
    }
    config->owners = (unsigned)owners;
    config->wait_ms = (int)wait_ms;
    config->max_connections = (unsigned)connections;
    config->cpu_base = cpu_base == ULONG_MAX ? -1 : (int)cpu_base;
    config->stats_path = stats;
    return 0;
}
