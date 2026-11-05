/* Linked, never run: references the whole owner core so that its link line
 * carries every socket-mux, executor and backend dependency. */
#include "tfs_owner.h"

int main(int argc, char **argv)
{
    void *volatile keep[] = {
        (void *)tfs_backend_run, (void *)tfs_net_create, (void *)tfs_net_destroy,
        (void *)tfs_net_config_from_env, (void *)tfs_net_wait,
    };
    (void)keep;
    return argc > 1 && argv ? tfs_net_config_from_env(0, 0, 0) : 0;
}
