/* Installed real-archive rejection checks; one fresh process per test case.
 * Linker tripwires fail before any EAL/FreeBSD work, even on a regression.
 */
#include <assert.h>
#include <errno.h>
#include <getopt.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
#include <ff_api.h>

static int config_calls;
int __real_ff_load_config(int argc, char *const argv[]);
int __wrap_ff_load_config(int argc, char *const argv[])
{
    config_calls++;
    return __real_ff_load_config(argc, argv);
}

int __wrap_rte_eal_init(int argc, char **argv)
{
    (void)argc;
    (void)argv;
    fputs("FAIL: reached EAL initialization\n", stderr);
    abort();
}

int __wrap_ff_freebsd_init(void)
{
    fputs("FAIL: reached FreeBSD initialization\n", stderr);
    abort();
}

#define PORT "port_list=0\n[port0]\naddr=192.0.2.2\nnetmask=255.255.255.0\n" \
    "broadcast=192.0.2.255\ngateway=192.0.2.1\n"

int main(int argc, char **argv)
{
    static const struct {
        const char *ini;
        char *type;
        char *id;
        int error;
        int outer_getopt;
    } cases[] = {
        { "lcore_mask=3\n", "primary", "0", ENOTSUP, 0 },
        { "lcore_mask=3\n", "primary", "1", ENOTSUP, 0 },
        { "lcore_mask=1\n", "secondary", "0", ENOTSUP, 0 },
        { "lcore_mask=1\n", "auto", "0", ENOTSUP, 0 },
        { "lcore_mask=1\n", NULL, "0", ENOTSUP, 0 },
        { "lcore_mask=1\nidle_sleep=1\n", "primary", "0", EINVAL, 0 },
        /* Upstream normalizes its default proc_id=-1 to zero. */
        { "lcore_mask=1\nidle_sleep=1\n", "primary", NULL, EINVAL, 0 },
        { "", "primary", "0", ENOTSUP, 0 },
        { "lcore_mask=1\n" PORT "lcore_list=0,0\n", "primary", "0", ENOTSUP, 0 },
        /* A caller may hand off while partway through a short-option cluster. */
        { "lcore_mask=1\nidle_sleep=1\n", "primary", "0", EINVAL, 1 },
        /* Single owner need not be lcore zero; native defaults assign ports. */
        { "lcore_mask=4\nidle_sleep=1\n" PORT, "primary", "0", EINVAL, 0 },
    };
    assert(argc == 2);
    unsigned n = (unsigned)atoi(argv[1]);
    assert(n < sizeof(cases) / sizeof(cases[0]));
    char filename[] = "single-init-XXXXXX";
    int fd = mkstemp(filename);
    assert(fd >= 0);
    FILE *file = fdopen(fd, "w");
    assert(file);
    assert(fprintf(file, "[dpdk]\n%s", cases[n].ini) > 0);
    assert(fclose(file) == 0);

    char *args[] = { "fstack", "--conf", filename, NULL, NULL, NULL, NULL, NULL };
    int count = 3;
    if (cases[n].type) {
        args[count++] = "--proc-type";
        args[count++] = cases[n].type;
    }
    if (cases[n].id) {
        args[count++] = "--proc-id";
        args[count++] = cases[n].id;
    }
    if (cases[n].outer_getopt) {
        char *outer[] = { "adapter", "-xy", NULL };
        assert(getopt(2, outer, "xy") == 'x');
        /* Keep the caller's argv alive across the native parser invocation. */
        assert(ff_init_single(count, args) == -cases[n].error);
    } else {
        assert(ff_init_single(count, args) == -cases[n].error);
    }
    assert(unlink(filename) == 0);
    assert(config_calls == 1);
    assert(ff_run_once() == -ENODEV);
    assert(ff_run_fini() == -ENODEV);
    ff_run(NULL, NULL);
    ff_stop_run();
    assert(ff_run_once() == -ENODEV);
    assert(ff_run_fini() == -ENODEV);
    assert(ff_init_single(0, NULL) == -EALREADY);
    assert(ff_init(0, NULL) == -EALREADY);
    assert(config_calls == 1);
    printf("PASS: single-init rejection case %u, no EAL/FreeBSD\n", n);
    return 0;
}
