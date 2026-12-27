/* Installed adapter/provider, with only native init interposed. No EAL init. */
#include "socket_mux.h"
#include "stack_exec_backend.h"
#include <demi/libos.h>
#include <assert.h>
#include <stdlib.h>
#include <string.h>

static int calls;
int demi_init(const struct demi_args *args)
{
    ++calls;
    assert(args->argc == 1 && !strcmp(args->argv[0], "init-failure") && !args->argv[1]);
    assert(!args->callback && !args->logCallback);
    return -ENOMEM;
}
int main(int argc, char **argv)
{
    (void)argv;
    assert(!setenv("LIBOS", "catnip", 1));
    assert(!setenv("CONFIG_PATH", "/unused-simulated-init", 1));
    errno = 0;
    /* Separate CTest processes: failed native init claims the lifecycle. */
    if (argc == 1) {
        struct mux_initializer init = {.program = "init-failure"};
        assert(mux_init(&init) == -1);
    } else {
        assert(stack_exec_backend_init("init-failure", 0, NULL) == -ENOMEM);
    }
    assert(errno == ENOMEM && calls == 1);
    assert(stack_exec_backend_init("init-failure", 0, NULL) == -EALREADY);
    assert(calls == 1);
    return 0;
}
