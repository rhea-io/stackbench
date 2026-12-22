/*
 * SIMULATED send ring pool test, with AddressSanitizer. Real: sockets/
 * mempool.c (mempool_create_datastore(), mempool_datastore_alloc() and
 * mempool_datastore_free()). Simulated: ix_alloc_pages(), here anonymous
 * memory instead of 2 MB hugepages.
 *
 * The send_buf datastore kern.c's ix_enable() creates at send_buffer
 * 32 MiB and maximum_flow 80: 80 rings in 1281 pages of 2 MB (2.50 GiB).
 * One thread takes all 80, each with its 32 MiB to itself, and an 81st
 * fails; it returns them, and another thread takes all 80 again (no
 * thread keeps any), and an 81st fails. Its sock_buf datastore at SPDK's
 * sock_bufs, 376832: a thread takes them all, returns them and takes them again.
 */

#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/mman.h>

#include "internal.h"

#define CHECK(cond, ...)                                                    \
	do {                                                                \
		if (!(cond)) {                                              \
			fprintf(stderr, "%s:%d: FAILED %s: ", __FILE__, __LINE__, #cond); \
			fprintf(stderr, __VA_ARGS__);                       \
			fprintf(stderr, "\n");                              \
			exit(1);                                            \
		}                                                           \
	} while (0)

#define RING (32 << 20)
#define FLOWS 80
#define SOCK_BUFS 376832

static struct mempool_datastore rings;

void *ix_alloc_pages(long nrpages)
{
	void *addr = mmap(NULL, nrpages * PGSIZE_2MB, PROT_READ | PROT_WRITE,
			  MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE, -1, 0);

	return addr == MAP_FAILED ? NULL : addr;
}

/* Takes every ring, checks that each has its 32 MiB to itself, that one
 * more fails, and returns them. */
static void *take_all(void *name)
{
	static unsigned char *got[FLOWS];
	uintptr_t lo = (uintptr_t) rings.buf, hi = lo + (uintptr_t) rings.nr_pages * PGSIZE_2MB;
	int i, j;

	for (i = 0; i < FLOWS; i++) {
		got[i] = mempool_datastore_alloc(&rings);
		CHECK(got[i], "%s: ring %d of %d not taken", (char *) name, i + 1, FLOWS);
		CHECK((uintptr_t) got[i] >= lo && (uintptr_t) got[i] + RING <= hi,
		      "%s: ring %d outside the datastore", (char *) name, i);
		for (j = 0; j < i; j++)
			CHECK((uintptr_t) got[i] + RING <= (uintptr_t) got[j] ||
			      (uintptr_t) got[j] + RING <= (uintptr_t) got[i],
			      "%s: rings %d and %d overlap", (char *) name, j, i);
		/* Its first and last byte, read back before it is returned. */
		got[i][0] = (unsigned char) i;
		got[i][RING - 1] = (unsigned char) i;
	}
	CHECK(!mempool_datastore_alloc(&rings), "%s: a ring beyond the %d", (char *) name, FLOWS);
	for (i = 0; i < FLOWS; i++) {
		CHECK(got[i][0] == (unsigned char) i && got[i][RING - 1] == (unsigned char) i,
		      "%s: ring %d overwritten", (char *) name, i);
		mempool_datastore_free(&rings, got[i]);
	}
	return NULL;
}

static void in_thread(char *name)
{
	pthread_t t;

	CHECK(pthread_create(&t, NULL, take_all, name) == 0, "pthread_create");
	CHECK(pthread_join(t, NULL) == 0, "pthread_join");
}

/* Takes every sock_buf of the datastore into a list; returns how many. */
static long take_sock_bufs(struct mempool *pool, struct sock_buf_list *list)
{
	struct sock_buf *buf;
	long n = 0;

	STAILQ_INIT(list);
	while ((buf = mempool_alloc(pool))) {
		buf->len = n++;
		STAILQ_INSERT_TAIL(list, buf, entry);
	}
	return n;
}

static void sock_bufs_case(void)
{
	static struct mempool_datastore bufs;
	static struct mempool pool;
	struct sock_buf_list list;
	struct sock_buf *buf;
	long n, i;

	CHECK(mempool_create_datastore(&bufs, SOCK_BUFS, sizeof(struct sock_buf), 0, 2 * MEMPOOL_DEFAULT_CHUNKSIZE,
				       "sock_buf") == 0 && mempool_create(&pool, &bufs) == 0, "sock_buf datastore");
	n = take_sock_bufs(&pool, &list);
	CHECK(n >= SOCK_BUFS, "%ld sock_bufs of %d", n, SOCK_BUFS);
	for (i = 0; (buf = STAILQ_FIRST(&list)); i++) {
		CHECK(buf->len == (uint64_t) i, "sock_buf %ld taken twice", i);
		STAILQ_REMOVE_HEAD(&list, entry);
		mempool_free(&pool, buf);
	}
	CHECK(i == n && take_sock_bufs(&pool, &list) == n, "not all %ld sock_bufs come back", n);
	printf("SIMULATED case 4 (sock_bufs %d: a thread takes %ld in %d pages, twice): ok\n", SOCK_BUFS, n, bufs.nr_pages);
}

int main(void)
{
	setvbuf(stdout, NULL, _IONBF, 0);

	/* As kern.c's ix_enable(): maximum_flow rings of SND_BUF_SIZE, chunks of 1. */
	CHECK(mempool_create_datastore(&rings, FLOWS, RING, 0, 1, "send_buf") == 0, "datastore");
	CHECK(rings.nr_elems == FLOWS && rings.nr_pages == 1281 && rings.elem_len == RING + MEMPOOL_INITIAL_OFFSET,
	      "%u elements of %zu bytes in %d pages", rings.nr_elems, rings.elem_len, rings.nr_pages);
	printf("SIMULATED case 1 (maximum_flow %d at 32 MiB: %u rings in %d pages, %.2f GiB): ok\n", FLOWS,
	       rings.nr_elems, rings.nr_pages, rings.nr_pages * 2.0 / 1024);

	in_thread("first thread");
	printf("SIMULATED case 2 (one thread takes all %d rings, an 81st fails): ok\n", FLOWS);
	in_thread("second thread");
	printf("SIMULATED case 3 (another thread takes all %d again, an 81st fails): ok\n", FLOWS);

	sock_bufs_case();

	printf("SIMULATED: all IX send ring pool cases passed\n");
	return 0;
}
