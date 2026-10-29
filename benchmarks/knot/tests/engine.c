#include "knot_bench.h"

#include <assert.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static _Thread_local unsigned guarded, registered, read_depth;
static unsigned enters, exits, registrations, unregistrations;
static bool testing;
static int fail_allocation = -1, allocation;

int kb_guard_enter(void) { assert(!guarded); guarded = 1; ++enters; return 17; }
void kb_guard_exit(int token)
{
	assert(token == 17 && guarded && !read_depth);
	guarded = 0;
	++exits;
}
void __real_urcu_memb_register_thread(void);
void __real_urcu_memb_unregister_thread(void);
void __real_urcu_memb_read_lock(void);
void __real_urcu_memb_read_unlock(void);
void *__real_mp_alloc(void *, size_t);
void __wrap_urcu_memb_register_thread(void)
{
	assert(guarded && !registered);
	__real_urcu_memb_register_thread();
	registered = 1;
	++registrations;
}
void __wrap_urcu_memb_unregister_thread(void)
{
	assert(guarded && registered && !read_depth);
	__real_urcu_memb_unregister_thread();
	registered = 0;
	++unregistrations;
}
void __wrap_urcu_memb_read_lock(void)
{
	if (!testing) { __real_urcu_memb_read_lock(); return; }
	assert(guarded && registered);
	__real_urcu_memb_read_lock();
	++read_depth;
}
void __wrap_urcu_memb_read_unlock(void)
{
	if (!testing) { __real_urcu_memb_read_unlock(); return; }
	assert(guarded && registered && read_depth);
	--read_depth;
	__real_urcu_memb_read_unlock();
}
void *__wrap_mp_alloc(void *pool, size_t size)
{
	if (!testing) { return __real_mp_alloc(pool, size); }
	assert(guarded);
	if (allocation++ == fail_allocation) { return NULL; }
	return __real_mp_alloc(pool, size);
}
static const uint8_t request[] = {
	0x12,0x34,0x01,0x00,0x00,0x01,0,0,0,0,0,0,
	3,'w','w','w',7,'e','x','a','m','p','l','e',4,'t','e','s','t',0,0,1,0,1
};
struct work { struct kb_engine *engine; struct kb_query *query; unsigned id; };
static void *answer_on_thread(void *opaque)
{
	struct work *work = opaque;
	uint8_t input[sizeof(request)], output[KB_WIRE_MAX];
	memcpy(input, request, sizeof(input));
	input[1] = work->id;
	struct sockaddr_storage remote = {.ss_family=AF_INET};
	for (unsigned i = 0; i < 100; ++i) {
		size_t size = kb_answer(work->engine, work->query, input, sizeof(input), output, &remote, &remote);
		assert(size > 12 && output[0] == 0x12 && output[1] == work->id && (output[2] & 0x84) == 0x84);
		assert(!guarded && !registered && !read_depth);
	}
	return NULL;
}
int main(int argc, char **argv)
{
	assert(argc == 2);
	char file[] = "knot-contract-XXXXXX";
	int fd = mkstemp(file);
	assert(fd >= 0);
	FILE *config = fdopen(fd, "w");
	assert(config);
	fprintf(config, "zone:\n  - domain: example.test\n    file: %s\n", argv[1]);
	assert(fclose(config) == 0);
	struct kb_engine *engine = kb_engine_load(file);
	assert(engine);
	testing = true;
	struct kb_query *query = kb_query_new(false);
	assert(query && !registered);
	/* The same logical worker's pool survives movement to actual native threads.
	 * Every synchronous answer registers on the executing native thread. */
	for (unsigned i = 0; i < 4; ++i) {
		struct work work = {engine, query, i};
		pthread_t thread;
		assert(pthread_create(&thread, NULL, answer_on_thread, &work) == 0);
		assert(pthread_join(thread, NULL) == 0);
	}
	uint8_t output[KB_WIRE_MAX], input[sizeof(request)];
	struct sockaddr_storage remote = {.ss_family=AF_INET};
	/* Fail every early pool allocation, including both begin allocations. */
	for (int failure = 0; failure < 12; ++failure) {
		fail_allocation = failure;
		allocation = 0;
		(void)kb_answer(engine, query, request, sizeof(request), output, &remote, &remote);
		assert(!guarded && !registered && !read_depth);
	}
	fail_allocation = -1;
	for (unsigned feature = 0; feature < 4; ++feature) {
		memcpy(input, request, sizeof(input));
		if (feature < 2) { input[2] = (feature ? 5 : 4) << 3; }
		else { input[sizeof(input) - 3] = feature == 2 ? 251 : 252; }
		assert(kb_answer(engine, query, input, sizeof(input), output, &remote, &remote) == 0);
		assert(!guarded && !registered);
	}
	/* A malformed ordinary query still finishes/flushes within the boundary. */
	(void)kb_answer(engine, query, request, 17, output, &remote, &remote);
	kb_query_free(query);
	query = kb_query_new(true);
	assert(query && registered);
	for (unsigned i = 0; i < 10; ++i) {
		assert(kb_answer(engine, query, request, sizeof(request), output, &remote, &remote) > 12);
		assert(!guarded && registered && !read_depth);
	}
	kb_query_free(query);
	assert(enters == exits && registrations == unregistrations && !registered);
	testing = false;
	kb_engine_free(engine);
	assert(unlink(file) == 0);
	puts("PASS real query guard/RCU balance, native-thread migration, allocation failures and forbidden dispatch");
	return 0;
}
