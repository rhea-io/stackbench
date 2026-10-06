/* Capability checks for the single socket-owning execution worker. */
#include "server.h"
#include <arpa/inet.h>
#include <evalsync.h>

const char *redisMuxInitEvalsync(void) {
    if (!(mux_worker_capabilities() & MUX_WORKER_BLOCKING_CALLS) &&
        getenv("EVALSYNC_EXPERIMENT_ID") && getenv("EVALSYNC_CLIENT_ID"))
        return "configured evalsync requires blocking-call workers (EVALSYNC_EXPERIMENT_ID and EVALSYNC_CLIENT_ID)";
    evalsync_init_env();
    return NULL;
}

int redisMuxRestricted(void) {
    return !(mux_worker_capabilities() & MUX_WORKER_NATIVE_TLS);
}

int redisIsMainThread(void) {
    /* Native BIO threads are not execution workers. The sole root worker may
     * migrate between pthreads, so pthread_self is not its identity. */
    return mux_worker_active() || (!redisMuxRestricted() &&
           pthread_equal(pthread_self(), server.main_thread_id));
}

const char *redisMuxConfigError(void) {
    if (!redisMuxRestricted()) return NULL;
#if defined(USE_JEMALLOC) || defined(USE_TCMALLOC)
    return "mux worker requires an explicit libc allocator build (-DUSE_JEMALLOC=OFF -DUSE_TCMALLOC=OFF)";
#endif
    if (server.saveparamslen || server.aof_enabled)
        return "mux worker does not support persistence: use save \"\" and appendonly no";
    if (server.rdb_filename && access(server.rdb_filename, F_OK) == 0)
        return "mux worker cannot load an existing RDB; use an empty data directory";
    if (server.daemonize || server.supervised_mode != SUPERVISED_NONE)
        return "mux worker does not support daemonization or supervision";
    if (server.io_threads_num != 1)
        return "mux worker requires io-threads 1";
    if (server.unixsocket || server.tls_port || server.tls_replication || server.tls_cluster)
        return "mux worker supports IPv4 TCP only (no unix socket or TLS)";
    if (!server.bindaddr_count)
        return "mux worker requires an explicit IPv4 bind address";
    for (int i = 0; i < server.bindaddr_count; i++) {
        struct in_addr addr;
        if (inet_pton(AF_INET, server.bindaddr[i], &addr) != 1)
            return "mux worker requires numeric IPv4 bind addresses (no optional/IPv6 binds)";
    }
    if (server.masterhost || server.cluster_enabled || server.sentinel_mode)
        return "mux worker does not support replication, cluster or Sentinel";
    if (server.loadmodule_queue && listLength(server.loadmodule_queue))
        return "mux worker does not support external modules";
    if (server.tcpkeepalive || server.socket_mark_id)
        return "mux worker requires tcp-keepalive 0 and socket-mark-id 0";
    if (server.server_cpulist)
        return "mux worker does not support server-cpulist; configure execution affinity in the backend";
    if (server.watchdog_period || server.crashlog_enabled || server.memcheck_enabled)
        return "mux worker requires watchdog-period 0, crash-log-enabled no and crash-memcheck-enabled no";
    return NULL;
}

int redisMuxCommandAllowed(const char *name) {
    if (!redisMuxRestricted()) return 1;
    /* Use canonical command names, not client argv: renamed commands must not
     * bypass this boundary. call() also covers EXEC and script invocations. */
    static const char *unsupported[] = {
        "save", "bgsave", "bgrewriteaof", "sync", "psync", "replconf",
        "replicaof", "slaveof", "migrate", "failover", "debug", "module",
        "cluster", "sentinel", "config|rewrite"
    };
    for (size_t i = 0; i < sizeof(unsupported)/sizeof(*unsupported); i++) {
        size_t len = strlen(unsupported[i]);
        if (!strncasecmp(name, unsupported[i], len) &&
            (!name[len] || name[len] == '|')) return 0;
    }
    return 1;
}

/* Only after shutdown can no longer fail, on the socket-owning root worker.
 * Callers must exit/exec, not resume request processing. Keep client objects
 * (including current_client) alive; only their transport needs explicit close.
 * Native sockets retain the existing process-exit cleanup behavior. */
void redisMuxCloseClientsForShutdown(void) {
    if (mux_worker_capabilities() & MUX_WORKER_NATIVE_SOCKETS) return;
    for (listNode *node = listFirst(server.clients); node; node = listNextNode(node)) {
        client *c = listNodeValue(node);
        if (c->conn) {
            connClose(c->conn); /* May park: do not hold a worker critical guard. */
            c->conn = NULL;
        }
    }
}
