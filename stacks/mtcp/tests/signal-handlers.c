#define _GNU_SOURCE
#include <assert.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/wait.h>

/* Compile the production initialization and dispatcher into this test. Linker
 * section collection removes dataplane code; only configuration and module
 * loading are stubbed. Signal setup, registration and exit policy stay real.
 */
#ifndef MTCP_CORE_SOURCE
#define MTCP_CORE_SOURCE "../mtcp/core.c"
#endif
#include MTCP_CORE_SOURCE

struct mtcp_config CONFIG;
struct mtcp_manager *g_mtcp[MAX_CPUS];
addr_pool_t ap[ETH_NUM];
int num_cpus = 1;
static int module_loads;

int LoadConfiguration(const char *path) { (void)path; return 0; }
void PrintConfiguration(void) { }
void PrintInterfaceInfo(void) { }
int SetRoutingTable(const char *path) { (void)path; return 0; }
void PrintRoutingTable(void) { }
int LoadARPTable(const char *path) { (void)path; return 0; }
void PrintARPTable(void) { }
addr_pool_t CreateAddressPool(in_addr_t addr, int count)
{
	(void)addr;
	(void)count;
	abort(); /* CONFIG.eths_num is zero: no network resources in this test. */
}
void dpdk_load_module(void) { module_loads++; }

static volatile sig_atomic_t callbacks;
static volatile sig_atomic_t explicit_callbacks;

static void app_handler(int signum)
{
	assert(signum == SIGINT);
	callbacks++;
}

static void explicit_handler(int signum)
{
	assert(signum == SIGINT);
	explicit_callbacks++;
}

static void info_handler(int signum, siginfo_t *info, void *context)
{
	(void)signum;
	(void)info;
	(void)context;
	abort(); /* This disposition must never be invoked as a one-argument call. */
}

enum disposition { DEFAULT, IGNORED, CUSTOM, SIGINFO, NATIVE };
struct test_case {
	const char *name;
	enum disposition disposition;
	int repeat;
	int explicit_before;
	int explicit_after;
	int sentinel_after; /* 1=DFL, 2=IGN, 3=ERR, 4=native dispatcher. */
	int multi_process;
	int second_signal;
	int expected_status;
};

static int pin_cpu(void)
{
	cpu_set_t allowed, selected;
	int cpu;

	assert(sched_getaffinity(0, sizeof(allowed), &allowed) == 0);
	for (cpu = 0; cpu < MAX_CPUS; cpu++) {
		if (CPU_ISSET(cpu, &allowed))
			break;
	}
	/* Native HandleSignal indexes fixed per-CPU arrays by sched_getcpu(). */
	assert(cpu < MAX_CPUS);
	CPU_ZERO(&selected);
	CPU_SET(cpu, &selected);
	assert(sched_setaffinity(0, sizeof(selected), &selected) == 0);
	return cpu;
}

static void run_case(const struct test_case *test)
{
	struct sigaction action = {0};
	struct mtcp_thread_context ctx = {0};
	int cpu = pin_cpu();
	int custom = test->disposition == CUSTOM;
	int explicit = test->explicit_before || test->explicit_after;
	int has_callback = (custom || explicit) && !test->sentinel_after;

	assert(app_signal_handler == SIG_DFL);
	assert(callbacks == 0 && explicit_callbacks == 0);
	/* Install an actual process disposition BEFORE production mtcp_init. */
	switch (test->disposition) {
	case DEFAULT: assert(signal(SIGINT, SIG_DFL) != SIG_ERR); break;
	case IGNORED: assert(signal(SIGINT, SIG_IGN) != SIG_ERR); break;
	case CUSTOM: assert(signal(SIGINT, app_handler) != SIG_ERR); break;
	case NATIVE: assert(signal(SIGINT, HandleSignal) != SIG_ERR); break;
	case SIGINFO:
		action.sa_sigaction = info_handler;
		action.sa_flags = SA_SIGINFO;
		sigemptyset(&action.sa_mask);
		assert(sigaction(SIGINT, &action, NULL) == 0);
		break;
	}
	if (test->explicit_before)
		assert(mtcp_register_signal(SIGINT, explicit_handler) == SIG_DFL);

	assert(mtcp_init(NULL, NULL, NULL) == 0);
	assert(module_loads == 1);
	if (test->repeat) {
		assert(mtcp_init(NULL, NULL, NULL) == 0);
		assert(module_loads == 2);
	}
	assert(sigaction(SIGINT, NULL, &action) == 0);
	assert(!(action.sa_flags & SA_SIGINFO));
	assert(action.sa_handler == HandleSignal);
	if (test->explicit_after)
		mtcp_register_signal(SIGINT, explicit_handler);
	if (test->sentinel_after) {
		mtcp_sighandler_t sentinels[] = { SIG_DFL, SIG_DFL, SIG_IGN,
		                                 SIG_ERR, HandleSignal };
		mtcp_register_signal(SIGINT, sentinels[test->sentinel_after]);
	}
	/* Use real dispatcher state and OS delivery, including the ctx.exit branch. */
	g_pctx[0] = &ctx;
	running[0] = TRUE;
	CONFIG.multi_process = test->multi_process;
	assert(raise(SIGUSR1) == 0);
	assert(callbacks == 0 && explicit_callbacks == 0);
	assert(!ctx.interrupt && !ctx.exit);
	assert(raise(SIGINT) == 0);
	assert(ctx.exit == (!has_callback || test->multi_process));
	assert(ctx.interrupt == !test->multi_process);
	assert(callbacks == (has_callback && !explicit));
	assert(explicit_callbacks == (has_callback && explicit));
	if (has_callback)
		assert(app_signal_handler == (explicit ? explicit_handler : app_handler));
	else
		assert(app_signal_handler == SIG_DFL || app_signal_handler == SIG_IGN ||
		       app_signal_handler == SIG_ERR || app_signal_handler == HandleSignal);

	if (test->second_signal) {
		/* Exercise the existing delayed second-SIGINT policy without sleeping. */
		sigint_ts[cpu].tv_sec -= 2;
		assert(raise(SIGINT) == 0);
		assert(has_callback); /* Native default exits before returning here. */
		assert(ctx.exit);
		assert(callbacks == (!explicit ? 2 : 0));
		assert(explicit_callbacks == (explicit ? 2 : 0));
	}
}

int main(void)
{
	const struct test_case tests[] = {
		{ .name = "default", .disposition = DEFAULT },
		{ .name = "ignored uses native exit policy", .disposition = IGNORED },
		{ .name = "real OS custom handler", .disposition = CUSTOM },
		{ .name = "SA_SIGINFO uses native exit policy", .disposition = SIGINFO },
		{ .name = "native handler is not an app callback", .disposition = NATIVE },
		{ .name = "default repeat init", .disposition = DEFAULT, .repeat = 1 },
		{ .name = "ignored repeat init", .disposition = IGNORED, .repeat = 1 },
		{ .name = "custom repeat init", .disposition = CUSTOM, .repeat = 1 },
		{ .name = "SA_SIGINFO repeat init", .disposition = SIGINFO, .repeat = 1 },
		{ .name = "explicit registration before init wins", .disposition = CUSTOM,
		  .explicit_before = 1, .repeat = 1 },
		{ .name = "explicit registration after init", .disposition = DEFAULT,
		  .explicit_after = 1 },
		{ .name = "registered SIG_DFL", .disposition = CUSTOM, .sentinel_after = 1 },
		{ .name = "registered SIG_IGN", .disposition = CUSTOM, .sentinel_after = 2 },
		{ .name = "registered SIG_ERR", .disposition = CUSTOM, .sentinel_after = 3 },
		{ .name = "registered native dispatcher", .disposition = CUSTOM, .sentinel_after = 4 },
		{ .name = "custom multiprocess retains forced exit", .disposition = CUSTOM,
		  .multi_process = 1 },
		{ .name = "custom delayed second SIGINT", .disposition = CUSTOM,
		  .second_signal = 1 },
		{ .name = "default delayed second SIGINT", .disposition = DEFAULT,
		  .second_signal = 1, .expected_status = 254 },
		{ .name = "ignored delayed second SIGINT", .disposition = IGNORED,
		  .second_signal = 1, .expected_status = 254 },
	};
	size_t i;

	for (i = 0; i < sizeof(tests) / sizeof(tests[0]); i++) {
		int status;
		pid_t pid;
		fflush(NULL);
		pid = fork();
		assert(pid >= 0);
		if (pid == 0) {
			run_case(&tests[i]);
			_exit(0);
		}
		assert(waitpid(pid, &status, 0) == pid);
		if (!WIFEXITED(status) || WEXITSTATUS(status) != tests[i].expected_status) {
			fprintf(stderr, "FAIL: %s (wait status %d)\n", tests[i].name, status);
			return 1;
		}
		printf("PASS: %s\n", tests[i].name);
	}
	printf("PASS: %zu production setup/OS dispatch/ctx.exit cases\n", i);
	return 0;
}
