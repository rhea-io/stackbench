/* Installed-package link/ABI smoke check; intentionally no hardware init. */
#include <socket_mux.h>
#include <assert.h>
#include <errno.h>
#include <runtime/runtime.h>
static int occupied_hook(void) { return 0; }
int main(void)
{
    struct caladan_thread_initializer init = {0};
    assert(!mux_caladan_in_runtime());
    assert(mux_thread_init(&init) == -EPERM);
    assert(mux_caladan_worker_fini() == -1 && mux_errno() == EPERM);
    assert(mux_caladan_run(NULL, NULL) == -1 && mux_errno() == EINVAL);
    assert(mux_socket(AF_INET, SOCK_STREAM, 0) == -1 && mux_errno() == EPERM);
    assert(mux_fini() == -1 && mux_errno() == ENOTSUP);
    /* Required runtime safety contract, checked without starting hardware. */
    assert(!runtime_set_initializers(NULL, occupied_hook, NULL));
    assert(runtime_set_initializers(NULL, occupied_hook, NULL) == -EBUSY);
    return 0;
}
