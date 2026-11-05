// A C++ consumer of the owner core: the header alone, linked with
// libtfs_owner.a and the recorded ldflags only.
#include "tfs_owner.h"

#include <cstdio>
#include <type_traits>

static_assert(std::is_standard_layout<tfs_completion>::value, "C layout");
static_assert(std::is_standard_layout<tfs_net_config>::value, "C layout");

int main()
{
    tfs_net_config config;
    tfs_net_config_default(&config);
    std::printf("PASS c++ consumer: backend=%s default_owners=%u\n", tfs_backend_name(), config.owners);
    return config.owners == 1 ? 0 : 1;
}
