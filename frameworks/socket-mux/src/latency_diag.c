#include "internal.h"

#include <rte_errno.h>
#include <rte_hash.h>
#include <rte_jhash.h>
#include <rte_mempool.h>


#define MAX_CONNECTIONS (128 * 1024)

static __thread struct rte_hash *hash;
static struct rte_mempool* tracker_pool;


int create_stream_tracker(void) {
    tracker_pool = rte_mempool_create("stream_tracker_pool", MAX_CONNECTIONS,
            sizeof(struct stream_tracker), 64, 0, NULL, NULL, NULL, NULL,
            rte_socket_id(), 0);
    return 0;
}

int create_stream_tracker_per_thread(int index)
{
    char hash_name[32];
    snprintf(hash_name, sizeof(hash_name), "stream_tracker_hash_%d", index);

    struct rte_hash_parameters hash_params = {
        .name = hash_name,
        .entries = MAX_CONNECTIONS,
        .key_len = sizeof(uint32_t),
        .hash_func = rte_jhash,
        .socket_id = rte_socket_id(),
        .extra_flag = 0,
    };

    hash = rte_hash_create(&hash_params);
    if (hash == NULL) {
        fprintf(stderr, "Unable to create the hash %s\n", rte_strerror(rte_errno));
        fflush(stderr);
        exit(-1);
    }

    return 0;
}

int add_new_flow(int fd) {
    struct stream_tracker *tracker = NULL;
    int ret = rte_mempool_get(tracker_pool, (void **)&tracker);
    if (ret < 0) {
        fprintf(stderr, "Unable to get tracker from pool\n");
        fflush(stderr);
        exit(-1);
    }
    tracker->fd = 0;
    tracker->rx_bytes = 0;

    rte_hash_add_key_data(hash, &fd, tracker);
    return 0;
}

int remove_new_flow(int fd) {
    struct stream_tracker *tracker = NULL;
    rte_hash_lookup_data(hash, &fd, (void **) &tracker);
    if (tracker == NULL) {
        fprintf(stderr, "BUG: %d not found on the tracking table \n", fd);
        exit(-1);
    }

    rte_mempool_put(tracker_pool, tracker);
    rte_hash_del_key(hash, &fd);
    return 0;
}

struct stream_tracker *get_stream_tracker(int fd) {
    struct stream_tracker *tracker = NULL;
    rte_hash_lookup_data(hash, &fd, (void **) &tracker);
    return tracker;
}
