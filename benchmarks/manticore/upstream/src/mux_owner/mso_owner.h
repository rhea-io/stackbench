#ifndef MSO_OWNER_H
#define MSO_OWNER_H

/* Owner core of Manticore's socket-mux variants: the only code that calls
 * socket-mux and the stack executor, and the only code (with the build
 * settings) that differs between backends. searchd's C++ side sees this
 * header alone, never socket_mux.h.
 *
 * Thread rules:
 * - mso_run is searchd's process entry: the entry runs on the native
 *   controller thread, with the caller's CPU affinity.
 * - mso_start (controller) starts N owners, each a stack worker with its own
 *   mux epoll and its own SO_REUSEPORT listening socket per listen address.
 *   Each owner then calls hooks->main, which must call mso_loop.
 * - mso_loop runs the owner: hooks->run (ready work and the owner's
 *   cross-thread queue), then mux_epoll_wait (0 ms if work is ready or the
 *   backend busy-polls, otherwise at most 1 ms), then dispatch: accepts on
 *   the listeners (hooks->accepted) and readiness of watched sockets
 *   (hooks->event). Nothing else ever wakes an owner.
 * - Every other mso_ function taking an owner is called by that owner only.
 *   Socket handles are the engine's own, local to their owner.
 * - mso_stop (any thread) asks every owner to stop: an owner closes its
 *   listeners and keeps looping until hooks->run returns MSO_RUN_DONE.
 *   mso_join (controller) waits for the owners and writes the final stats.
 * Errors are negative errno values. */

#include <stddef.h>
#include <stdint.h>
#include <sys/socket.h>
#include <sys/types.h>

#ifdef __cplusplus
extern "C" {
#endif

#define MSO_MAX_OWNERS 1024

/* Readiness bits passed to hooks->event and mso_watch (Linux epoll values). */
enum { MSO_IN = 0x001, MSO_OUT = 0x004, MSO_ERR = 0x008, MSO_HUP = 0x010 };

/* hooks->run results */
enum { MSO_RUN_IDLE, MSO_RUN_MORE, MSO_RUN_DONE };

struct mso_owner;

struct mso_listen {
    uint32_t ip;   /* IPv4, network byte order */
    uint16_t port; /* host byte order */
};

struct mso_config {
    unsigned owners;                /* 1..MSO_MAX_OWNERS */
    const struct mso_listen *listen;
    unsigned listen_count;
    int backlog;                    /* > 0 */
    const char *stats_path;         /* NULL, or the statistics file (copied) */
    int cpu_base;                   /* -1, or owner i runs on CPU cpu_base + i where the
                                     * backend lets the stack executor pin threads */
};

struct mso_hooks {
    /* Owner thread, after its listeners are up: runs the owner and returns
     * after mso_loop has returned. */
    void (*main)(struct mso_owner *owner, unsigned index, void *arg);
    /* In mso_loop, on the owner: run ready work, drain the cross-thread
     * queue. MSO_RUN_MORE if work is ready, MSO_RUN_IDLE if not;
     * MSO_RUN_DONE (only once stopping) when the owner may return. */
    int (*run)(void *ctx, int stopping);
    /* A watched socket's token became ready (MSO_ bits). */
    void (*event)(void *ctx, uint64_t token, unsigned events);
    /* A connection accepted on listen[listener]: non-blocking, TCP_NODELAY
     * set. The callee owns fd from now on (closes it with mso_close). */
    void (*accepted)(void *ctx, unsigned listener, int fd, const struct sockaddr_storage *peer);
};

int mso_run(int argc, char **argv, int (*entry)(int, char **));
const char *mso_backend(void);

/* error receives a message on failure */
int mso_start(const struct mso_config *config, const struct mso_hooks *hooks, void *arg,
              char *error, size_t error_size);
void mso_stop(void);
int mso_join(void);

void mso_loop(struct mso_owner *owner, void *ctx);

/* Owner only. recv/send return the byte count or -errno (mux_errno). */
ssize_t mso_recv(struct mso_owner *owner, int fd, void *buffer, size_t length);
ssize_t mso_send(struct mso_owner *owner, int fd, const void *buffer, size_t length);
/* Readiness interest in the owner's mux epoll: ADD if !registered, else MOD. */
int mso_watch(struct mso_owner *owner, int fd, uint64_t token, unsigned events, int registered);
int mso_unwatch(struct mso_owner *owner, int fd);
/* Leaves the mux epoll first (if registered), then closes. */
int mso_close(struct mso_owner *owner, int fd, int registered);

#ifdef __cplusplus
}
#endif

#endif
