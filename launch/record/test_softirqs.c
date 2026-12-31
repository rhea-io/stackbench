/* Copyright (c) 2025-2026 Minhu Wang. SPDX-License-Identifier: MIT */
#define _GNU_SOURCE
#include <glob.h>
#include <net/if.h>
#include <sys/ioctl.h>
#include <sys/wait.h>

static int mock_ioctl(int, unsigned long, struct ifreq *);
#define ioctl mock_ioctl
#define glob(...) (abort(), 0) /* No failed probe may reach PHC discovery. */
#define main recorder_main
#include "linux_record.c"
#undef main
#undef glob
#undef ioctl
#undef NDEBUG
#include <assert.h>

static int calls, fail_at, failure;

static int mock_ioctl(int fd, unsigned long request, struct ifreq *ifr)
{
	struct hwtstamp_config *config = (void *)ifr->ifr_data;
	calls++;
	assert(request == (calls % 2 ? SIOCGHWTSTAMP : SIOCSHWTSTAMP));
	if (request == SIOCSHWTSTAMP)
		assert(config->rx_filter == (calls == 2 ? HWTSTAMP_FILTER_ALL : HWTSTAMP_FILTER_NONE));
	if (calls == 3) {
		assert(control == fd);
		config->rx_filter = HWTSTAMP_FILTER_ALL; /* The error alone must be fatal. */
	}
	if (calls != fail_at)
		return 0;
	errno = failure;
	return -1;
}

static void check_cleanup(void)
{
	cleanup();
	/* Only a failed readback follows a successful SET and needs a restore SET and GET. */
	assert(calls == (fail_at == 3 ? 5 : fail_at));
}

static void check_stamps(int step, int error, bool fallback)
{
	pid_t pid = fork();
	assert(pid >= 0);
	if (!pid) {
		fail_at = step;
		failure = error;
		assert(freopen("/dev/null", "w", stderr));
		assert(!atexit(check_cleanup));
		stamps("test");
		assert(software_poll && control == -1);
		exit(0);
	}
	int status;
	assert(waitpid(pid, &status, 0) == pid);
	if (!WIFEXITED(status) || WEXITSTATUS(status) != !fallback)
		errx(1, "hwtstamp step %d, errno %d: unexpected wait status %d", step, error, status);
}

int main(void)
{
	assert(!unsetenv("SB_HWTSTAMP_STATE"));
	for (int step = 1; step <= 3; step++) {
		check_stamps(step, EOPNOTSUPP, step != 3);
		check_stamps(step, ERANGE, step != 3);
		check_stamps(step, EINVAL, step != 3);
		check_stamps(step, EPERM, false);
		check_stamps(step, EIO, false);
	}
	for (int stride = 4; stride <= 8; stride += 4) {
		struct btf *btf = btf__new_empty();
		assert(btf);
		int counter = btf__add_int(btf, stride == 4 ? "unsigned int" : "unsigned long", stride, 0);
		int array = btf__add_array(btf, counter, counter, LR_SOFTIRQS);
		int stat = btf__add_struct(btf, "kernel_stat", 8 + stride * LR_SOFTIRQS);
		assert(counter > 0 && array > 0 && stat > 0);
		assert(!btf__add_field(btf, "softirqs", array, 64, 0));
		assert(btf__add_var(btf, "kstat", BTF_VAR_GLOBAL_ALLOCATED, stat) > 0);
		assert(softirqs_match(btf) == (stride == 4));
		btf__free(btf);
	}
}
