/* Executor-only native provider stub; real libc getopt and real EAL. */
#define _GNU_SOURCE
#include "stack_exec.h"
#include "stack_exec_backend.h"
#if defined(USE_FSTACK)
#include "stack_exec_fstack.h"
#elif defined(USE_DEMIKERNEL)
#include "stack_exec_demikernel.h"
#else
#include "stack_exec_iip.h"
#endif
#include <assert.h>
#include <errno.h>
#include <getopt.h>
#include <pthread.h>
#include <stdio.h>
#include <string.h>
#include <rte_eal.h>
#include <rte_lcore.h>

static pthread_t original;
static int single, cluster, eal_argc, cleaned, calls, inits, finis;
static char **eal_argv;
static void owner(void)
{
    assert(pthread_equal(original, pthread_self()));
    assert(rte_lcore_id() == rte_get_main_lcore());
}
int stack_exec_backend_init(const char *program, int argc, char **argv)
{
    assert(pthread_equal(original, pthread_self()));
    assert(argc == 3 && !strcmp(program, "memcached"));
    assert(!strcmp(argv[0], "--conf=fixture.ini"));
    assert(!strcmp(argv[1], "--proc-id=0"));
    assert(!strcmp(argv[2], "--proc-type=primary"));
    char *native[] = {(char *)program, argv[0], argv[1], argv[2], NULL};
    const struct option options[] = {
        {"conf", required_argument, NULL, 'c'},
        {"proc-id", required_argument, NULL, 'p'},
        {"proc-type", required_argument, NULL, 't'},
        {0, 0, 0, 0}
    };
    /* Match ff_parse_args, then prove EAL preserves its completed parse. */
    optind = 0;
    assert(getopt_long(4, native, "c:p:t:", options, NULL) == 'c');
    assert(!strcmp(optarg, "fixture.ini"));
    assert(getopt_long(4, native, "c:p:t:", options, NULL) == 'p');
    assert(!strcmp(optarg, "0"));
    assert(getopt_long(4, native, "c:p:t:", options, NULL) == 't');
    assert(!strcmp(optarg, "primary"));
    assert(getopt_long(4, native, "c:p:t:", options, NULL) == -1);
    assert(optind == 4);
    assert(rte_eal_init(eal_argc, eal_argv) >= 0);
    assert(optind == 4);
    owner();
    assert(rte_lcore_count() == 1);
    if (cluster) {
        /* A provider parser after EAL can also leave libc's hidden cursor.
         * optind=1 at the executor boundary would not discard this cluster. */
        static char *partial[] = {"provider", "-xy", NULL};
        optind = 0;
        assert(getopt(2, partial, "xy") == 'x');
        assert(optind == 1);
    }
    return 0;
}
int stack_exec_backend_errno(void) { return errno; }
int stack_exec_backend_listen(int fd, int ev, const struct stack_worker_config *c)
{ (void)fd; (void)ev; (void)c; return -ENOTSUP; }
int stack_exec_backend_thread_init(const struct stack_worker_config *c)
{
    owner();
    assert(single && stack_worker_active() && c->index == 0 && c->cpu == -1);
    ++inits;
    return 0;
}
int stack_exec_backend_thread_fini(void)
{
    owner();
    assert(single && stack_worker_active());
    ++finis;
    return 0;
}
#if defined(USE_FSTACK)
int stack_exec_fstack_global_fini(void)
#elif defined(USE_DEMIKERNEL)
int stack_exec_demikernel_global_fini(void)
#else
int stack_exec_iip_global_fini(void)
#endif
{
    owner();
    assert(!stack_worker_active() && calls == 1 && inits == single && finis == single);
    assert(rte_eal_cleanup() == 0);
    ++cleaned;
    return 0;
}
static int application(int argc, char **argv)
{
    assert(argc == 9 && !argv[argc] && !strcmp(argv[0], "memcached"));
    if (single) { owner(); assert(stack_worker_active()); }
    else {
        assert(!pthread_equal(original, pthread_self()));
        assert(rte_lcore_id() == LCORE_ID_ANY && !stack_worker_active());
    }
    const struct option options[] = {{0, 0, 0, 0}};
    const char *values[] = {"198.18.0.1", "11211", "0", "1"};
    for (int i = 0; i < 4; ++i) {
        int option = getopt_long(argc, argv, "l:p:U:t:", options, NULL);
        fprintf(stderr, "application option %d: got %d, expected %c\n", i, option, "lpUt"[i]);
        assert(option == "lpUt"[i]);
        assert(optarg && !strcmp(optarg, values[i]));
    }
    assert(getopt_long(argc, argv, "l:p:U:t:", options, NULL) == -1);
    assert(optind == argc);
    ++calls;
    return 23;
}
int main(int argc, char **argv)
{
    assert(argc > 3);
    single = !strcmp(argv[1], "single");
    cluster = !strcmp(argv[2], "cluster");
    original = pthread_self();
    eal_argc = argc - 2; eal_argv = argv + 2; eal_argv[0] = argv[0];
    char *args[] = {"memcached", "-l", "198.18.0.1", "-p", "11211", "-U", "0",
                    "-t", "1", "--", "--conf=fixture.ini", "--proc-id=0",
                    "--proc-type=primary", NULL};
    int ret = single ? stack_worker_run(13, args, application)
                     : stack_controller_run(13, args, application);
    assert(ret == 23 && cleaned == 1 && calls == 1);
    puts("PASS getopt handoff");
}
