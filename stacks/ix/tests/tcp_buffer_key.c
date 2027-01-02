/*
 * Copyright (c) 2025-2026 Minhu Wang
 * SPDX-License-Identifier: MIT
 *
 * The configuration's tcp_buffer: IX's own reader of its configuration file and
 * the sizes its TCP then takes. Without the key they are the authors', in both
 * versions; with 32 MiB both directions have it, at a scale that can offer it.
 */
#include "../dp/core/cfg.c"

#include <lwip/lwipopts.h>
#include <unistd.h>

int cpu_count = 1;
unsigned int eth_rx_max_batch;
__thread bool log_is_early_boot;
int max_loglevel;

void logk(int level, const char *fmt, ...)
{
}

int net_cfg(void)
{
	return 0;
}

static int sizes(const char *key, int snd, int wnd, int scale)
{
	char path[] = "ix.cfg.XXXXXX";
	char *argv[] = { "ix", "--config", path };
	FILE *f = fdopen(mkstemp(path), "w");
	int parsed, ret, bad;

	fprintf(f, "host_addr=\"10.0.0.1/24\"\ngateway_addr=\"10.0.0.2\"\ndevices=\"0000:00:00.0\"\ncpu=[0]\n"
		"batch=64\nloader_path=\"/x\"\nmaximum_flow=64\n%s\n", key);
	fclose(f);
	ret = cfg_init(3, argv, &parsed);
	remove(path);
	bad = ret != 0 || CFG.maximum_flow != 64 || TCP_SND_BUF != snd || TCP_WND != wnd || TCP_RCV_SCALE != scale ||
	      (wnd >> scale) > 0xffff;
	printf("case %-20s: %d to send, %d to receive, scale %d\n", *key ? key : "no key", TCP_SND_BUF, TCP_WND,
	       TCP_RCV_SCALE);
	if (bad)
		fprintf(stderr, "FAIL [%s]: expected %d, %d and %d\n", *key ? key : "no key", snd, wnd, scale);
	return bad;
}

static int batch_setting(unsigned batch)
{
	char path[] = "ix.cfg.XXXXXX";
	char *argv[] = { "ix", "--config", path };
	FILE *f = fdopen(mkstemp(path), "w");
	int p[2], saved, parsed, ret, bad;
	char buf[512];
	size_t n = 0;

	fprintf(f, "host_addr=\"10.0.0.1/24\"\ngateway_addr=\"10.0.0.2\"\ndevices=\"0000:00:00.0\"\ncpu=[0]\n"
		"batch=%u\nloader_path=\"/x\"\nmaximum_flow=64\n", batch);
	fclose(f);
	fflush(stderr);
	if (pipe(p) != 0) {
		remove(path);
		return 1;
	}
	saved = dup(STDERR_FILENO);
	dup2(p[1], STDERR_FILENO);
	close(p[1]);
	ret = cfg_init(3, argv, &parsed);
	fflush(stderr);
	dup2(saved, STDERR_FILENO);
	close(saved);
	remove(path);
	for (ssize_t r; n + 1 < sizeof(buf) && (r = read(p[0], buf + n, sizeof(buf) - 1 - n)) > 0; )
		n += (size_t)r;
	buf[n] = '\0';
	close(p[0]);
#ifdef NETSTACKBENCH_FIXED
	char want[64];
	snprintf(want, sizeof(want), "sb: setting batch=%u\n", batch);
	bad = ret != 0 || eth_rx_max_batch != batch || strstr(buf, want) == NULL;
#else
	bad = ret != 0 || eth_rx_max_batch != batch || strstr(buf, "sb: setting ") != NULL;
#endif
	if (bad)
		fprintf(stderr, "FAIL [batch=%u]: ret=%d eth_rx_max_batch=%u stderr='%s'\n",
			batch, ret, eth_rx_max_batch, buf);
	return bad;
}

int main(void)
{
	int failed = sizes("", 65536, 2990080, 7);

	failed += sizes("tcp_buffer=33554432", 33554432, 33554432, 10);
	failed += sizes("", 65536, 2990080, 7);
	failed += batch_setting(32);
	failed += batch_setting(64);
	failed += batch_setting(128);
	if (!failed)
		printf("PASS: tcp_buffer_key\n");
	return failed != 0;
}
