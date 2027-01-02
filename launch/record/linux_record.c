/* Copyright (c) 2025-2026 Minhu Wang. SPDX-License-Identifier: MIT */
#define _GNU_SOURCE
#include <err.h>
#include <errno.h>
#include <fcntl.h>
#include <glob.h>
#include <limits.h>
#include <linux/membarrier.h>
#include <linux/net_tstamp.h>
#include <linux/sockios.h>
#include <net/if.h>
#include <sys/ioctl.h>
#include <sched.h>
#include <signal.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/uio.h>
#include <time.h>
#include <unistd.h>
#include <x86intrin.h>
#include <bpf/bpf.h>
#include <bpf/btf.h>
#include <bpf/libbpf.h>
#include <infiniband/verbs.h>
#include "linux_record.h"
#include "linux_record.skel.h"

#define WORDS (1U << 18)
#define TAKEN (1U << 17)
#define BUF_SIZE ((size_t)64 << 20)
_Static_assert(sizeof(struct lr_marks) == 17 * 8, "lr_marks size");
static struct lr_counters record;
static struct linux_record *skel;
static struct lr_taken *taken;
static __u64 *frames;
static int out;
static struct ibv_context *card;
static char *buf;
static size_t used;
static clockid_t phc;
static int control = -1;
static bool software_poll;
static struct ifreq nic;
static struct hwtstamp_config saved;
static char *pending;
static struct lr_marks window;
static __u64 *marks, written[256];
#define load(p) __atomic_load_n(p, __ATOMIC_ACQUIRE)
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

static const struct btf_type *resolved(const struct btf *btf, __u32 id)
{
	return btf__type_by_id(btf, btf__resolve_type(btf, id));
}

/* CO-RE relocates the start of softirqs, but Clang unrolls the reads at a fixed stride. */
static bool softirqs_match(const struct btf *btf)
{
	int id = btf__find_by_name_kind(btf, "kstat", BTF_KIND_VAR);
	if (id < 0)
		return false;
	const struct btf_type *stat = resolved(btf, btf__type_by_id(btf, id)->type);
	if (!stat || !btf_is_struct(stat))
		return false;
	for (unsigned i = 0; i < btf_vlen(stat); i++) {
		const struct btf_member *m = &btf_members(stat)[i];
		if (strcmp(btf__name_by_offset(btf, m->name_off), "softirqs"))
			continue;
		const struct btf_type *a = resolved(btf, m->type);
		if (!a || !btf_is_array(a) || btf_array(a)->nelems != LR_SOFTIRQS)
			return false;
		const struct btf_type *t = resolved(btf, btf_array(a)->type);
		return t && btf_is_int(t) && t->size == 4 && btf_int_bits(t) == 32 && !btf_int_encoding(t);
	}
	return false;
}

static void check_kernel(void)
{
	FILE *f = fopen("/proc/sys/kernel/bpf_stats_enabled", "r");
	if (!f || fgetc(f) != '0')
		errx(1, "kernel.bpf_stats_enabled must be 0");
	fclose(f);
	struct btf *btf = btf__load_vmlinux_btf();
	if (!btf)
		err(1, "load vmlinux BTF");
	if (!softirqs_match(btf))
		errx(1, "vmlinux BTF: expected kstat.softirqs to be %d unsigned 32-bit counters", LR_SOFTIRQS);
	btf__free(btf);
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
	skel->rodata->clock_stamp = software_poll;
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
	if (!skel->links.on_resched_enter || !skel->links.on_resched_exit)
		errx(1, "missing reschedule tracepoint link");
	skel->bss->cpu.reschedule_traced = 1;
}

static void block(unsigned tag, void *data, unsigned bytes)
{
	struct lr_block h = { tag, bytes };
	if (buf) {
		size_t need = sizeof(h) + bytes;
		if (need > BUF_SIZE - used)
			errx(1, "output buffer full (%zu bytes)", BUF_SIZE);
		memcpy(buf + used, &h, sizeof(h));
		memcpy(buf + used + sizeof(h), data, bytes);
		used += need;
		written[tag] += bytes;
		return;
	}
	struct iovec v[] = { { &h, sizeof(h) }, { data, bytes } };
	ssize_t n = writev(out, v, 2);
	if (n < 0)
		err(1, "write %c", tag);
	if ((size_t)n != sizeof(h) + bytes)
		errx(1, "short write of %c", tag);
	written[tag] += bytes;
}

static void flush_buf(void)
{
	for (size_t off = 0; off < used; ) {
		ssize_t n = write(out, buf + off, used - off);
		if (n < 0 && errno == EINTR) continue;
		if (n < 0) err(1, "write output");
		if (!n) errx(1, "short write of output");
		off += (size_t)n;
	}
}

static struct ibv_context *open_card(const char *pci)
{
	struct ibv_device **list = ibv_get_device_list(NULL);
	if (!list)
		err(1, "ibv_get_device_list");
	struct ibv_context *ctx = NULL;
	for (struct ibv_device **d = list; *d && !ctx; d++) {
		char link[PATH_MAX], path[PATH_MAX];
		snprintf(link, sizeof(link), "%s/device", (*d)->ibdev_path);
		if (realpath(link, path) && !strcmp(basename(path), pci) && !(ctx = ibv_open_device(*d)))
			err(1, "ibv_open_device %s", pci);
	}
	ibv_free_device_list(list);
	if (!ctx)
		errx(1, "no InfiniBand device at %s", pci);
	return ctx;
}

static int restore(void)
{
	struct hwtstamp_config config = saved;
	int fd = control;
	control = -1;
	nic.ifr_data = (void *)&config;
	int failed = ioctl(fd, SIOCSHWTSTAMP, &nic) || ioctl(fd, SIOCGHWTSTAMP, &nic) ||
		     memcmp(&config, &saved, sizeof(saved));
	return close(fd) || failed;
}

static void cleanup(void)
{
	if (pending) unlink(pending);
	if (control >= 0 && restore())
		warnx("cannot restore %s timestamps", nic.ifr_name);
}

static bool unsupported_hwtstamp(int error)
{
	return error == EOPNOTSUPP || error == ERANGE || error == EINVAL;
}

static bool enable_hwtstamp(int fd)
{
	nic.ifr_data = (void *)&saved;
	if (ioctl(fd, SIOCGHWTSTAMP, &nic)) {
		if (unsupported_hwtstamp(errno))
			return false;
		err(1, "get %s timestamps", nic.ifr_name);
	}
	/* The query launcher must be able to undo a successful SET even after a crash. */
	const char *state = getenv("SB_HWTSTAMP_STATE");
	if (state) {
		struct stat st;
		if (stat(state, &st))
			err(1, "hwtstamp snapshot %s", state);
		if (!S_ISREG(st.st_mode))
			errx(1, "hwtstamp snapshot %s is not a regular file", state);
	}
	struct hwtstamp_config config = saved;
	config.rx_filter = HWTSTAMP_FILTER_ALL;
	nic.ifr_data = (void *)&config;
	if (ioctl(fd, SIOCSHWTSTAMP, &nic)) {
		if (unsupported_hwtstamp(errno))
			return false;
		err(1, "set %s timestamps", nic.ifr_name);
	}
	return true;
}

static void stamps(const char *name)
{
	if (snprintf(nic.ifr_name, IFNAMSIZ, "%s", name) >= IFNAMSIZ)
		errx(1, "invalid interface %s", name);
	int fd = socket(AF_INET, SOCK_DGRAM, 0);
	if (fd < 0)
		err(1, "socket");
	if (!enable_hwtstamp(fd)) {
		if (close(fd))
			err(1, "close %s timestamp socket", name);
		software_poll = true;
		return;
	}
	control = fd;
	struct hwtstamp_config actual = {0};
	nic.ifr_data = (void *)&actual;
	if (ioctl(fd, SIOCGHWTSTAMP, &nic))
		err(1, "verify %s timestamps", name);
	if (actual.rx_filter != HWTSTAMP_FILTER_ALL)
		errx(1, "%s timestamps rx_filter %d after setting HWTSTAMP_FILTER_ALL", name, actual.rx_filter);
	char path[128];
	glob_t g;
	snprintf(path, sizeof(path), "/sys/class/net/%s/device/ptp/ptp*", name);
	if (glob(path, 0, NULL, &g))
		errx(1, "no clock at %s", path);
	snprintf(path, sizeof(path), "/dev%s", strrchr(g.gl_pathv[0], '/'));
	globfree(&g);
	int ptp = open(path, O_RDONLY);
	if (ptp < 0) err(1, "%s", path);
	phc = (clockid_t)((~(unsigned)ptp << 3) | 3U); /* Linux FD_TO_CLOCKID */
}

static void snapshot(unsigned tag)
{
	char tid[16];
	snprintf(tid, sizeof(tid), "%u", record.tid);
	const char *paths[] = { "/proc/interrupts", "/proc/softirqs", "/proc/net/netstat", "/proc/net/snmp",
		"/proc/net/softnet_stat", "/proc/%s/status", "/proc/%s/schedstat",
		"/sys/class/net/%s/statistics/rx_packets", "/sys/class/net/%s/statistics/rx_dropped" };
	for (int i = tag == 'A' ? 8 : 0; i >= 0 && i < 9; i += tag == 'A' ? -1 : 1) {
		char path[128], *text = NULL, *data;
		size_t size = 0;
		snprintf(path, sizeof(path), paths[i], i < 7 ? tid : nic.ifr_name);
		FILE *f = fopen(path, "r");
		int bytes;
		if (!f || getdelim(&text, &size, 0, f) < 0 || ferror(f) || fclose(f) ||
		    (bytes = asprintf(&data, "%s%c%s", path, 0, text)) < 0)
			err(1, "%s", path);
		block(tag, data, bytes);
		free(text);
		free(data);
	}
}

static unsigned long long now(clockid_t id)
{
	struct timespec t;
	if (clock_gettime(id, &t))
		err(1, "clock_gettime(%s)", id == CLOCK_MONOTONIC ? "CLOCK_MONOTONIC" :
		    id == CLOCK_REALTIME ? "CLOCK_REALTIME" : "PHC");
	return t.tv_sec * 1000000000ULL + t.tv_nsec;
}

static __u64 unix_ns(__u64 edge)
{
	__u64 best = ULLONG_MAX, utc = 0;
	for (int i = 0; i < 4; i++) {
		__u64 before = now(CLOCK_MONOTONIC);
		__u64 realtime = now(CLOCK_REALTIME);
		__u64 width = now(CLOCK_MONOTONIC) - before;
		if (width < best) {
			best = width;
			utc = realtime - (before + width / 2 - edge);
		}
	}
	if (best > 10000)
		errx(1, "CLOCK_REALTIME bracket %llu ns exceeds 10 us", best);
	return utc;
}

static struct lr_clock tightest(clockid_t id)
{
	struct lr_clock best = {}, c;
	for (int i = 0; i < 4; i++) {
		c.tsc_before = __rdtsc();
		_mm_lfence();
		c.ns = now(id);
		_mm_lfence();
		c.tsc_after = __rdtsc();
		if (!i || c.tsc_after - c.tsc_before < best.tsc_after - best.tsc_before)
			best = c;
	}
	return best;
}

static unsigned long long sample(void)
{
	struct lr_clock c = tightest(CLOCK_MONOTONIC);
	window.clocks++;
	block('K', &c, sizeof(c));
	if (marks && !software_poll) {
		struct lr_clock p = tightest(phc);
		window.pairs++;
		block('P', &p, sizeof(p));
	}
	return c.ns;
}

/* Without the fences a TSC read can pass the card's answer: 0.3 to 0.6 us of error. */
static void sample_card(void)
{
	struct lr_clock best = {}, c;
	for (int i = 0; i < 4; i++) {
		struct ibv_values_ex v = { .comp_mask = IBV_VALUES_MASK_RAW_CLOCK };
		_mm_lfence();
		c.tsc_before = __rdtsc();
		_mm_lfence();
		int e = ibv_query_rt_values_ex(card, &v);
		_mm_lfence();
		c.tsc_after = __rdtsc();
		if (e) errx(1, "ibv_query_rt_values_ex: %s", strerror(e));
		if (!(v.comp_mask & IBV_VALUES_MASK_RAW_CLOCK)) errx(1, "card has no raw clock");
		c.ns = (unsigned long long)v.raw_clock.tv_nsec;
		if (!i || c.tsc_after - c.tsc_before < best.tsc_after - best.tsc_before)
			best = c;
	}
	block('N', &best, sizeof(best));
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

/* Word offsets in Masstree's Marks. Only wanted is written by the reader. */
enum { ON = 0, REQUESTS = 9, WANTED = 16, INVALID_ADMISSION = 32 };
static const unsigned index_word[] = { 4, 7, 8 }, size[] = { 8, 8, 64 };
static const unsigned offset[] = { 4096, 528384, 1052672 };

static int drain_marks(void)
{
	int any = 0;
	for (int i = 0; i < 3; i++) {
		__u64 start = window.emptied[i], *head = &marks[index_word[i]];
		unsigned count = i == 2 ? 4096 : 65536;
		window.made[i] = load(head);
		if (window.made[i] - start < count)
			any |= drain("SRX"[i], (char *)marks + offset[i], size[i], count, &window.emptied[i], &window.made[i]);
		if (load(head) - start >= count)
			errx(1, "%c overrun", "SRX"[i]);
	}
	return any;
}

/* The owner checks wanted between rounds, even when idle (1 ms epoll timeout).
 * Keep sampling and draining every stream until its final release of on. */
static int close_marks(__u64 t)
{
	static __u64 deadline;
	if (!deadline) {
		if (load(&marks[ON]) != 1 || load(&marks[WANTED]) != 1)
			errx(1, "marks not running at window end");
		__atomic_store_n(&marks[WANTED], 0, __ATOMIC_RELEASE);
		deadline = t + 1000000000;
	}
	__u64 on = load(&marks[ON]);
	if (on > 1 || load(&marks[WANTED]))
		errx(1, "invalid marks state at window end");
	if (on) {
		if (t >= deadline)
			errx(1, "marks owner did not stop within one second");
		return 0;
	}
	window.end = now(CLOCK_MONOTONIC);
	window.counted_end_unix_ns = unix_ns(window.end);
	if (load(&marks[INVALID_ADMISSION]))
		errx(1, "invalid send admission");
	window.requests = load(&marks[REQUESTS]);
	drain_marks();
	return 1;
}

static int pass(void)
{
	struct lr_cpu *cpu = &skel->bss->cpu;
	struct lr_ring *r = &skel->bss->rings[record.server_cpu];
	int any = drain('T', taken, sizeof(*taken), TAKEN, &cpu->tail, &cpu->head);
	return any | (frames && drain('F', frames, sizeof(*frames), WORDS, &r->tail, &r->head));
}

static void finish_marks(struct lr_cpu *c, struct lr_ring *r)
{
	if (c->head != c->tail || (c->tail + (c->running != record.tid)) * sizeof(struct lr_taken) != written['T'] ||
	    r->head != r->tail || r->tail * 8 != written['F'])
		errx(1, "incomplete T/F");
	for (int i = 0; i < 3; i++)
		if (window.made[i] != window.emptied[i] || window.emptied[i] * size[i] != written[(int)"SRX"[i]])
			errx(1, "incomplete %c", "SRX"[i]);
	if (software_poll) {
		struct {
			struct lr_marks marks;
			__u64 flags;
		} m = { .marks = window, .flags = LR_FLAG_SOFTWARE_POLL };
		_Static_assert(sizeof(m) == 18 * 8, "software_poll M size");
		block('M', &m, sizeof(m));
		return;
	}
	if (control < 0 || restore())
		errx(1, "cannot restore %s timestamps", nic.ifr_name);
	block('M', &window, sizeof(window));
}

static void finish(void)
{
	struct bpf_program *p;
	struct lr_cpu *c = &record.cpu;
	__u64 deadline = now(CLOCK_MONOTONIC) + 1000000000;
	__atomic_store_n(&skel->bss->active, LR_LAST, __ATOMIC_RELEASE);
	while (load(&skel->bss->active)) {
		if (marks && stop)
			errx(1, "interrupted at window end");
		if (now(CLOCK_MONOTONIC) >= deadline)
			errx(1, "no end of last piece within one second, reschedule begin %llu",
			     load(&skel->bss->reschedule_begin));
		pass();
	}
	record.end = now(CLOCK_MONOTONIC);
	if (marks)
		snapshot('B');
	/* Wait for every program that saw active != 0 to leave its RCU read section. */
	if (syscall(SYS_membarrier, MEMBARRIER_CMD_GLOBAL, 0, 0))
		err(1, "global membarrier");
	pass();
	if (skel->bss->full) errx(1, "F: all four consecutive connection slots are occupied");
	if (skel->bss->reschedule_duplicate || skel->bss->reschedule_unmatched || skel->bss->reschedule_begin)
		errx(1, "T reschedule: duplicate %u, unmatched %u, open since %llu",
		     skel->bss->reschedule_duplicate, skel->bss->reschedule_unmatched, skel->bss->reschedule_begin);
	*c = skel->bss->cpu;
	memcpy(record.rings, skel->bss->rings, sizeof(record.rings));
	if (c->running != record.tid) {
		struct lr_taken last = { c->since, record.end, c->running ? LR_THREAD : LR_IDLE, c->running };
		block('T', &last, sizeof(last));
	}
	sample();
	if (card) sample_card();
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
		window.recursion_misses += info.recursion_misses;
		if (info.recursion_misses)
			errx(1, "%s recursion_misses %llu", bpf_program__name(p), info.recursion_misses);
	}
	if (marks) finish_marks(c, &record.rings[record.server_cpu]);
	block('C', &record, sizeof(record));
}

int main(int argc, char **argv)
{
	sigset_t empty;
	if (sigemptyset(&empty) || sigprocmask(SIG_SETMASK, &empty, NULL))
		err(1, "clear signal mask");
	cpu_set_t set;
	char path[64];
	__u64 after = 0, delay = 0, length = 0;
	if (argc != 5 && argc != 6 && argc != 11)
		errx(2, "usage: %s TID SERVER_CPU READER_CPU OUT [PORT [MARKS_FD INTERFACE AFTER_REQUESTS DELAY_MS WINDOW_MS]]", argv[0]);
	record.tid = number(argv[1], 1, INT_MAX);
	record.server_cpu = number(argv[2], 0, LR_MAX_CPUS - 1);
	unsigned reader = number(argv[3], 0, CPU_SETSIZE - 1);
	if (reader == record.server_cpu)
		errx(1, "reader must run on another CPU");
	if (argc >= 6)
		record.port = number(argv[5], 1, 65535);
	if (argc == 11) {
		marks = mmap(NULL, 1314816, PROT_READ | PROT_WRITE, MAP_SHARED, number(argv[6], 0, INT_MAX), 0);
		if (marks == MAP_FAILED || atexit(cleanup))
			err(1, "map marks");
		after = number(argv[8], 1, UINT_MAX);
		delay = number(argv[9], 0, UINT_MAX) * 1000000ULL;
		length = 1000000000ULL + number(argv[10], 1, UINT_MAX) * 1000000ULL;
		signal(SIGPIPE, SIG_IGN);
	}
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
	if (marks)
		stamps(argv[7]);
	const char *pci = !marks ? getenv("SB_CARD") : NULL;
	if (pci && *pci) {
		card = open_card(pci);
		buf = mmap(NULL, BUF_SIZE, PROT_READ | PROT_WRITE,
			   MAP_PRIVATE | MAP_ANONYMOUS | MAP_POPULATE, -1, 0);
		if (buf == MAP_FAILED)
			err(1, "map buffer");
	}
	struct lr_clock a = tightest(CLOCK_MONOTONIC);
	attach();
	struct lr_clock b = tightest(CLOCK_MONOTONIC);
	if (b.ns <= a.ns || b.tsc_before <= a.tsc_before ||
	    b.tsc_before - a.tsc_before > ULLONG_MAX / 100000)
		errx(1, "invalid TSC calibration");
	__u64 gap = (b.tsc_before - a.tsc_before) * 100000 / (b.ns - a.ns);
	if (!gap)
		errx(1, "zero stop threshold");
	window.stop_threshold = gap;
	/* To record and discard. Never unlink the device. */
	bool discard = !strcmp(argv[4], "/dev/null");
	out = open(argv[4], discard ? O_WRONLY : O_CREAT | O_EXCL | O_WRONLY, 0644);
	if (out < 0)
		err(1, "%s", argv[4]);
	if (marks) {
		pending = discard ? NULL : argv[4];
		snapshot('A');
	}
	unsigned long long last = sample(), last_card = last;
	if (card) sample_card();
	skel->bss->cpu.since = record.begin = now(CLOCK_MONOTONIC);
	/* Until the first switch the server is taken to run: one that polls may see none at all. */
	skel->bss->cpu.running = record.tid;
	skel->bss->active = 1;
	if (puts("ready") < 0 || fflush(stdout))
		err(1, "ready");
	__u64 prev = card ? __rdtsc() : 0;
	while (!stop) {
		__u64 t = now(CLOCK_MONOTONIC);
		if (marks && !window.begin && load(&marks[REQUESTS]) >= after)
			window.begin = t + delay;
		if (window.begin && t >= window.begin) {
			if (!window.active_start_unix_ns)
				window.active_start_unix_ns = unix_ns(window.begin);
			__u64 counted = window.begin + 1000000000;
			if (!window.counted_start_unix_ns && t >= counted)
				window.counted_start_unix_ns = unix_ns(counted);
			if (t >= window.begin + length && close_marks(t)) {
				if (faccessat(thread, "stat", F_OK, 0))
					err(1, "%s/stat at window end", path);
				break;
			}
		}
		if (t - last >= 50000000) {
			if (faccessat(thread, "stat", F_OK, 0)) {
				if (errno == ESRCH || errno == ENOENT)
					break;
				err(1, "%s/stat", path);
			}
			last = sample();
		} else if (card && t - last_card >= 1000000000) {
			sample_card();
			last_card = t;
		}
		pass();
		if (marks) drain_marks();
		/* Spin for 1 ms. Never count the time spent writing a block. */
		if (!card)
			prev = __rdtsc();
		for (__u64 end = prev + 10 * gap; prev < end;) {
			__u64 next = __rdtsc();
			if ((marks || card) && next - prev >= gap) {
				window.stops++;
				block('W', (__u64[]){ prev, next }, 16);
				if (!card)
					next = __rdtsc();
			}
			prev = next;
		}
	}
	if (card) {
		__u64 next = __rdtsc();
		if (next - prev >= gap) block('W', (__u64[]){ prev, next }, 16);
	}
	if (marks && (stop || !window.end))
		errx(1, "stopped before the end");
	finish();
	if (buf) flush_buf();
	if (close(out)) {
		int error = errno;
		if (!pending && !discard) unlink(argv[4]);
		errx(1, "close: %s", strerror(error));
	}
	if (marks && stop)
		errx(1, "interrupted at window end");
	pending = NULL;
	return 0;
}
