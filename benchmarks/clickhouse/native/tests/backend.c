#define _GNU_SOURCE
#include "owner.h"
#include <assert.h>
#include <errno.h>
#include <sched.h>
#include <stdio.h>
#include <string.h>

static cpu_set_t expected;

/* Simulate a backend temporarily pinning bootstrap to one of the target CPUs. */
int stack_controller_run(int argc, char **argv, int (*entry)(int, char **))
{
    cpu_set_t single;
    CPU_ZERO(&single);
    for (int i = 0; i < CPU_SETSIZE; ++i)
        if (CPU_ISSET(i, &expected)) { CPU_SET(i, &single); break; }
    assert(sched_setaffinity(0, sizeof(single), &single) == 0);
    return entry(argc, argv);
}

static int application(int argc, char **argv)
{
    (void)argc;
    (void)argv;
    cpu_set_t actual;
    assert(sched_getaffinity(0, sizeof(actual), &actual) == 0);
    assert(CPU_EQUAL(&actual, &expected));
    return 17;
}

int main(void)
{
    assert(sched_getaffinity(0, sizeof(expected), &expected) == 0);
    assert(ch_backend_name() && !strcmp(ch_backend_name(), "linux"));
    assert(ch_backend_run(0, NULL, NULL) == -EINVAL);
    assert(ch_backend_run(0, NULL, application) == 17);
    puts("PASS backend: original application CPU budget restored, name valid before init");
}
