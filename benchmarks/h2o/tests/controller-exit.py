#!/usr/bin/env python3
"""Cold lifecycle fixture (not TCP/provider runtime): [main.c].
Compile the actual H2O worker shutdown and main controller blocks with lifecycle
stubs. Run against pre-fix main.c to demonstrate that finalization is skipped.
"""
import os
from pathlib import Path
import shlex
import subprocess
import sys
import tempfile

source = Path(sys.argv[1]) if len(sys.argv) > 1 else Path(__file__).resolve().parents[1] / 'src/main.c'
text = source.read_text()
controller = text.split('        char **controller_argv =', 1)[1].split('\n    }\n#endif', 1)[0]
controller = 'char **controller_argv =' + controller
shutdown = text.split('    int ret = mux_workers_start(', 1)[1].split('\n#else', 1)[0]
shutdown = 'int ret = mux_workers_start(' + shutdown
# configure_and_run must still pass run_server's status back to the controller.
assert '    return run_server(0, NULL);\n}' in text
fixture = r'''
#include <errno.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sysexits.h>
#include <unistd.h>

static const char *scenario;
static void event(const char *s) { if (write(1, s, strlen(s)) < 0) _exit(99); }
static int is(const char *s) { return strcmp(scenario, s) == 0; }
static void at_exit_probe(void) { event("atexit\n"); }
struct mux_worker_group { int unused; };
static struct mux_worker_group group;
static struct { int wake_fd; } threads[] = {{-1}};
static struct {
    struct { size_t size; int *entries; } thread_map;
    int shutdown_requested;
    typeof(threads[0]) *threads;
    const char *pid_file;
} conf = {{1, NULL}, 0, threads, "fixture.pid"};
static int workers_serving;
static int mux_workers_start(struct mux_worker_group **g, size_t n, void *c, void *fn)
{
    (void)n; (void)c; (void)fn;
    event("start\n");
    *g = is("start-error") ? NULL : &group;
    return is("start-error") ? -EIO : 0;
}
static int mux_workers_join(struct mux_worker_group *g)
{ (void)g; event("join\n"); return is("join-error") ? -EIO : 0; }
static int owner_stats_start(void) { event("stats-start\n"); return 0; }
static int owner_stats_finish(void) { event("stats-finish\n"); return 0; }
static void h2o_set_signal_handler(int sig, void *fn) { (void)sig; (void)fn; }
#define on_sigterm_set_flag_notify_threads NULL
#define on_sigterm_set_flag_only NULL
#define run_loop NULL
static void evalsync_ready(void) {}
static void evalsync_measure_start(void) {}
static void evalsync_stop(void) { event("evalsync-stop\n"); }
static void evalsync_fini(void) { event("evalsync-fini\n"); }
static int fixture_unlink(const char *path) { (void)path; event("pid-unlink\n"); return 0; }
#define unlink fixture_unlink
static void fixture_free(void *p) { if (p) event("argv-free\n"); free(p); }
#define free fixture_free
#define h2o_mem_alloc malloc
static int run_server(void)
{
    void *configs = NULL;
    struct mux_worker_group *workers = NULL;
SHUTDOWN
}
static int configure_and_run(int argc, char **argv)
{
    (void)argc; (void)argv;
    event("callback\n");
    /* Model an existing early EX_CONFIG return, before workers start. */
    return is("config-error") ? EX_CONFIG : run_server();
}
static int mux_controller_run(int argc, char **argv, int (*entry)(int, char **))
{
    if (is("init-error")) return -EINVAL;
    int ret = entry(argc, argv);
    event("provider-fini\n");
    if (!ret && is("fini-error")) ret = -EIO;
    event("controller-return\n");
    return ret;
}
int main(int argc, char **argv)
{
    scenario = argc > 1 ? argv[1] : "ok";
    atexit(at_exit_probe);
    char **cmd_argv = argv;
    argc = 0;
CONTROLLER
}
'''.replace('SHUTDOWN', shutdown).replace('CONTROLLER', controller)

with tempfile.TemporaryDirectory(prefix='h2o-controller-exit-') as directory:
    root = Path(directory)
    (root / 'fixture.c').write_text(fixture)
    subprocess.run([*shlex.split(os.environ.get('CC', 'cc')), '-std=gnu11', '-Wall', '-Wextra', '-Werror',
                    str(root / 'fixture.c'), '-o', str(root / 'fixture')], check=True, timeout=30)
    for scenario, status in [('ok', 0), ('start-error', 71), ('join-error', 71),
                             ('config-error', 78), ('init-error', 71), ('fini-error', 71)]:
        result = subprocess.run([str(root / 'fixture'), scenario], capture_output=True, text=True, timeout=5)
        events = [] if scenario == 'init-error' else ['callback']
        if scenario not in ('init-error', 'config-error'):
            events += ['start'] + ([] if scenario == 'start-error' else ['stats-start', 'join'])
            events += ['stats-finish', 'evalsync-stop', 'evalsync-fini', 'pid-unlink']
        if scenario != 'init-error':
            events += ['provider-fini', 'controller-return']
        events += ['argv-free']
        assert result.stdout.splitlines() == events, (scenario, result.stdout, result.stderr)
        assert result.returncode == status, (scenario, result.returncode, result.stderr)
        if scenario in ('init-error', 'fini-error'):
            assert 'socket-mux controller failed: -' in result.stderr, result.stderr
        if scenario == 'start-error':
            assert 'socket-mux worker startup failed: -' in result.stderr, result.stderr
        print(f'PASS {scenario}: status={status}, events={",".join(events)}, no atexit')
