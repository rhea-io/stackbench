/* Simulated IOKernel/KSCHED at syscall boundaries only. Native init,
 * scheduler/stealing/preemption, assembly, allocators, timers and TCP are real.
 * No root, NIC, hugepages or /dev/ksched required. Not a live-network test. */
#include <fcntl.h>
#include <pthread.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <base/fd_transfer.h>
#include "../../runtime/defs.h"
#define __user
#include "../../ksched/ksched.h"

#define CHECK(c) do { if (!(c)) { \
 fprintf(stderr, "mock boundary failed: %s\n", #c); abort(); \
} } while (0)
static int peer;
static bool registered, hold_grants;
static unsigned int starts, parks;

/* Test-only grant control, not a runtime scheduler interface. */
void mock_hold_grants(bool hold)
{
	store_release(&hold_grants, hold);
}

void *__wrap_mem_map_shm_rdonly(mem_key_t key, void *base, size_t len,
                               size_t pgsize)
{
	void *p = mmap(NULL, len, PROT_READ | PROT_WRITE,
	               MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	CHECK(p != MAP_FAILED);
	if (key == IOKERNEL_INFO_KEY) {
		struct iokernel_info *info = p;
		bitmap_init(info->managed_cores, NCPU, true);
		info->cycles_per_us = 1000;
		info->managed_numa_node = -1;
		info->transparent_hugepages = true;
		info->host_mac.addr[0] = 2;
		info->host_mac.addr[5] = 1;
	} else {
		CHECK(key == INGRESS_MBUF_SHM_KEY);
	}
	return p;
}

static void *fake_iokernel(void *unused)
{
	struct control_hdr *hdr;
	struct thread_spec *spec;
	struct shm_region r;
	size_t len;
	int fd;
	CHECK(recv_fd(peer, &fd) == 0);
	CHECK(read(peer, &len, sizeof(len)) == sizeof(len));
	r.base = mmap(NULL, len, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
	CHECK(r.base != MAP_FAILED);
	close(fd);
	r.len = len;
	hdr = r.base;
	CHECK(hdr->version_no == CONTROL_HDR_VERSION);
	CHECK(hdr->thread_count == 2);
	spec = shmptr_to_ptr(&r, hdr->thread_specs,
	                     hdr->thread_count * sizeof(*spec));
	CHECK(spec != NULL);
	for (unsigned int i = 0; i < hdr->thread_count; i++) {
		CHECK(spec[i].tid > 0);
		for (unsigned int j = 0; j < i; j++)
			CHECK(spec[j].tid != spec[i].tid);
		struct q_ptrs *q = shmptr_to_ptr(&r, spec[i].q_ptrs, sizeof(*q));
		CHECK(q != NULL);
		store_release(&q->curr_grant_gen, 1);
	}
	store_release(&registered, true);
	/* Keep the control connection open until process exit. No NIC traffic. */
	char c;
	CHECK(read(peer, &c, 1) == 0);
	return NULL;
}

int __wrap_connect(int fd, const struct sockaddr *addr, socklen_t len)
{
	int pair[2];
	pthread_t server;
	CHECK(addr->sa_family == AF_UNIX);
	CHECK(!strcmp(((const struct sockaddr_un *)addr)->sun_path, CONTROL_SOCK_PATH));
	CHECK(socketpair(AF_UNIX, SOCK_STREAM, 0, pair) == 0);
	CHECK(dup2(pair[0], fd) == fd);
	close(pair[0]);
	peer = pair[1];
	CHECK(pthread_create(&server, NULL, fake_iokernel, NULL) == 0);
	pthread_detach(server);
	return 0;
}

extern int __real_open(const char *, int, ...);
int __wrap_open(const char *path, int flags, ...)
{
	if (!strcmp(path, "/dev/ksched"))
		return __real_open("/dev/null", O_RDWR);
	mode_t permissions = 0;
	if (flags & O_CREAT) {
		va_list ap;
		va_start(ap, flags);
		permissions = va_arg(ap, int);
		va_end(ap);
	}
	return __real_open(path, flags, permissions);
}

int __wrap_ioctl(int fd, unsigned long request, ...)
{
	CHECK(request == KSCHED_IOC_GET_USER_API_VER);
	return KSCHED_USER_API_VER;
}

int __wrap_syscall_ioctl(int fd, unsigned long request, void *arg)
{
	if (request == KSCHED_IOC_GETTID)
		return thread_gettid();
	CHECK(request == KSCHED_IOC_START || request == KSCHED_IOC_PARK);
	while (!load_acquire(&registered))
		sched_yield();
	if (request == KSCHED_IOC_START) {
		__atomic_add_fetch(&starts, 1, __ATOMIC_RELEASE);
	} else {
		__atomic_add_fetch(&parks, 1, __ATOMIC_RELEASE);
		/* The migration test releases this only after another real scheduler
		 * steals the ceded task. No timing-dependent migration assertion. */
		while (load_acquire(&hold_grants))
			usleep(1000);
		/* Advance the generation to acknowledge a cede request. */
		struct q_ptrs *q = myk()->q_ptrs;
		store_release(&q->curr_grant_gen, q->curr_grant_gen + 1);
	}
	return this_thread_id();
}

void mock_verify_grants(void)
{
	CHECK(load_acquire(&starts) == 2);
	CHECK(load_acquire(&parks) > 0);
}

extern int __real_memfd_create(const char *, unsigned int);
int __wrap_memfd_create(const char *name, unsigned int flags)
{
	return __real_memfd_create(name, flags & ~MFD_HUGETLB);
}
