/* Copyright (c) 2025-2026 Minhu Wang. SPDX-License-Identifier: MIT */
#define _GNU_SOURCE
#include <elf.h>
#include <err.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <linux/membarrier.h>
#include <sched.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <sys/uio.h>
#include <time.h>
#include <unistd.h>
#include <x86intrin.h>
#include <bpf/bpf.h>
#include <bpf/libbpf.h>
#include "linux_record.h"
#include "linux_record.skel.h"

#define WORDS (1U << 18)
#define TAKEN (1U << 17)
static struct lr_counters record;
static struct linux_record *skel;
static struct lr_taken *taken;
static __u64 *frames;
static int out;
static volatile sig_atomic_t stop;

static void on_signal(int sig) { stop = sig; }

static unsigned number(const char *s, unsigned min, unsigned max)
{
	char *end;
	unsigned long n = strtoul(s, &end, 10);
	if (s == end || *end || n < min || n > max)
		errx(1, "expected %u to %u, got %s", min, max, s);
	return n;
}

/* Ubuntu 6.8.0-149-generic: only do_softirq.part.0 calls __do_softirq. */
static void check_kernel(void)
{
	FILE *f = fopen("/sys/kernel/notes", "r");
	Elf64_Nhdr h;
	char hex[41] = "missing";
	if (!f)
		err(1, "kernel notes");
	while (fread(&h, sizeof(h), 1, f)) {
		if (h.n_type == NT_GNU_BUILD_ID && h.n_namesz == 4 && h.n_descsz == 20) {
			unsigned char note[24];
			if (!fread(note, sizeof(note), 1, f))
				break;
			if (memcmp(note, "GNU", 4))
				continue;
			for (int i = 0; i < 20; i++)
				sprintf(hex + 2 * i, "%02x", note[4 + i]);
			break;
		}
		if (fseek(f, ((h.n_namesz + 3) & ~3U) + ((h.n_descsz + 3) & ~3U), SEEK_CUR))
			err(1, "skip kernel note");
	}
	fclose(f);
	if (strcmp(hex, "ad6268088487555e3370af5898f6857cd19f93e0"))
		errx(1, "unknown kernel build ID %s", hex);
	f = fopen("/proc/sys/kernel/bpf_stats_enabled", "r");
	if (!f || fgetc(f) != '0')
		errx(1, "kernel.bpf_stats_enabled must be 0");
	fclose(f);
}

static void attach(void)
{
	int n = libbpf_num_possible_cpus();
	if (n < 1 || n > (int)LR_MAX_CPUS || record.server_cpu >= (unsigned)n)
		errx(1, "server CPU %u, possible CPUs %d, limit %u", record.server_cpu, n, LR_MAX_CPUS);
	record.cpus = n;
	skel = linux_record__open();
	if (!skel)
		err(1, "open linux_record");
	skel->rodata->server_cpu = record.server_cpu;
	skel->rodata->server_tid = record.tid;
	skel->rodata->port = record.port;
	skel->rodata->ring_mask = WORDS - 1;
	skel->rodata->taken_mask = TAKEN - 1;
	if (bpf_program__set_autoload(skel->progs.on_frames, record.port != 0) ||
	    (record.port && (bpf_map__set_max_entries(skel->maps.entries, n) ||
			     bpf_map__set_value_size(skel->maps.entries, WORDS * sizeof(*frames)))) ||
	    bpf_map__set_value_size(skel->maps.taken, TAKEN * sizeof(*taken)))
		err(1, "configure BPF programs and rings");
	if (linux_record__load(skel))
		err(1, "load linux_record");
	taken = mmap(NULL, TAKEN * sizeof(*taken), PROT_READ, MAP_SHARED, bpf_map__fd(skel->maps.taken), 0);
	if (taken == MAP_FAILED)
		err(1, "map T");
	if (record.port) {
		frames = mmap(NULL, WORDS * sizeof(*frames) * n, PROT_READ, MAP_SHARED, bpf_map__fd(skel->maps.entries), 0);
		if (frames == MAP_FAILED)
			err(1, "map F");
		frames += WORDS * record.server_cpu;
	}
	if (linux_record__attach(skel))
		err(1, "attach linux_record");
}

static void block(unsigned tag, void *data, unsigned bytes)
{
	struct lr_block h = { tag, bytes };
	struct iovec v[] = { { &h, sizeof(h) }, { data, bytes } };
	ssize_t n = writev(out, v, 2);
	if (n < 0)
		err(1, "write %c", tag);
	if ((size_t)n != sizeof(h) + bytes)
		errx(1, "short write of %c", tag);
}

static unsigned long long now(void)
{
	struct timespec t;
	if (clock_gettime(CLOCK_MONOTONIC, &t))
		err(1, "CLOCK_MONOTONIC");
	return t.tv_sec * 1000000000ULL + t.tv_nsec;
}

static unsigned long long sample(void)
{
	struct lr_clock c;
	c.tsc_before = __rdtsc();
	_mm_lfence();
	c.monotonic_ns = now();
	_mm_lfence();
	c.tsc_after = __rdtsc();
	block('K', &c, sizeof(c));
	return c.monotonic_ns;
}

static int drain(unsigned tag, void *ring, unsigned size, unsigned count,
		 unsigned long long *tail, unsigned long long *head)
{
	unsigned long long t = *tail, h = __atomic_load_n(head, __ATOMIC_ACQUIRE);
	if (t == h)
		return 0;
	while (t != h) {
		unsigned from = t & (count - 1), k = h - t;
		if (k > count - from)
			k = count - from;
		block(tag, (char *)ring + from * size, k * size);
		t += k;
	}
	__atomic_store_n(tail, t, __ATOMIC_RELEASE);
	return 1;
}

static int pass(void)
{
	struct lr_cpu *cpu = &skel->bss->cpu;
	struct lr_ring *r = &skel->bss->rings[record.server_cpu];
	int any = drain('T', taken, sizeof(*taken), TAKEN, &cpu->tail, &cpu->head);
	return any | (frames && drain('F', frames, sizeof(*frames), WORDS, &r->tail, &r->head));
}

static void finish(void)
{
	struct bpf_program *p;
	struct lr_cpu *c = &record.cpu;
	skel->bss->active = 0;
	record.end = now();
	/* Wait for every program that saw active = 1 to leave its RCU read section. */
	if (syscall(SYS_membarrier, MEMBARRIER_CMD_GLOBAL, 0, 0))
		err(1, "global membarrier");
	pass();
	*c = skel->bss->cpu;
	memcpy(record.rings, skel->bss->rings, sizeof(record.rings));
	if (c->running != record.tid) {
		struct lr_taken last = { c->since, record.end, c->running ? LR_THREAD : LR_IDLE, c->running };
		block('T', &last, sizeof(last));
	}
	sample();
	if (c->lost || c->too_deep || c->unmatched > 1)
		errx(1, "T lost %llu, too_deep %u, unmatched %u", c->lost, c->too_deep, c->unmatched);
	for (unsigned i = 0; i < record.cpus; i++) {
		struct lr_ring *r = &record.rings[i];
		if (r->lost || r->cut_lists || r->not_linear || r->unstamped || (i != record.server_cpu && r->head))
			errx(1, "F CPU %u: head %llu, lost %llu, cut_lists %llu, not_linear %llu, unstamped %llu",
			     i, r->head, r->lost, r->cut_lists, r->not_linear, r->unstamped);
	}
	bpf_object__for_each_program(p, skel->obj) {
		struct bpf_prog_info info = {};
		__u32 n = sizeof(info);
		if (!bpf_program__autoload(p))
			continue;
		if (bpf_prog_get_info_by_fd(bpf_program__fd(p), &info, &n))
			err(1, "%s info", bpf_program__name(p));
		if (info.recursion_misses)
			errx(1, "%s recursion_misses %llu", bpf_program__name(p), info.recursion_misses);
	}
	block('C', &record, sizeof(record));
}

int main(int argc, char **argv)
{
	cpu_set_t set;
	char path[64];
	if (argc != 5 && argc != 6)
		errx(2, "usage: %s TID SERVER_CPU READER_CPU OUT [PORT]", argv[0]);
	record.tid = number(argv[1], 1, INT_MAX);
	record.server_cpu = number(argv[2], 0, LR_MAX_CPUS - 1);
	unsigned reader = number(argv[3], 0, CPU_SETSIZE - 1);
	if (reader == record.server_cpu)
		errx(1, "reader must run on another CPU");
	if (argc == 6)
		record.port = number(argv[5], 1, 65535);
	check_kernel();
	CPU_ZERO(&set);
	CPU_SET(reader, &set);
	if (sched_setaffinity(0, sizeof(set), &set))
		err(1, "pin reader to CPU %u", reader);
	snprintf(path, sizeof(path), "/proc/%u", record.tid);
	int thread = open(path, O_DIRECTORY | O_PATH);
	if (thread < 0)
		err(1, "%s", path);
	signal(SIGINT, on_signal);
	signal(SIGTERM, on_signal);
	attach();
	out = open(argv[4], O_CREAT | O_EXCL | O_WRONLY, 0644);
	if (out < 0)
		err(1, "%s", argv[4]);
	unsigned long long last = sample();
	skel->bss->cpu.since = record.begin = now();
	/* Until the first switch the server is taken to run: one that polls may see none at all. */
	skel->bss->cpu.running = record.tid;
	skel->bss->active = 1;
	if (puts("ready") < 0 || fflush(stdout))
		err(1, "ready");
	while (!stop) {
		if (now() - last >= 50000000) {
			if (faccessat(thread, "stat", F_OK, 0)) {
				if (errno == ESRCH || errno == ENOENT)
					break;
				err(1, "%s/stat", path);
			}
			last = sample();
		}
		if (!pass())
			usleep(1000);
	}
	finish();
	if (close(out)) {
		int error = errno;
		unlink(argv[4]);
		errx(1, "close: %s", strerror(error));
	}
	return 0;
}
