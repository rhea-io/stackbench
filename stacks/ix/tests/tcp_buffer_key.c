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

int main(void)
{
	int failed = sizes("", 65536, 2990080, 7);

	failed += sizes("tcp_buffer=33554432", 33554432, 33554432, 10);
	failed += sizes("", 65536, 2990080, 7);
	if (!failed)
		printf("PASS: tcp_buffer_key\n");
	return failed != 0;
}
