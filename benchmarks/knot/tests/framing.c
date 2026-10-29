#include "knot_bench.h"

#include <assert.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static size_t live_bytes, live_allocations, last_allocation;
static bool fail_allocation;
void *kb_malloc(size_t size)
{
	last_allocation = size;
	if (fail_allocation) { return NULL; }
	size_t *allocation = malloc(sizeof(size_t) + size);
	assert(allocation);
	*allocation = size;
	live_bytes += size;
	++live_allocations;
	return allocation + 1;
}
void kb_free(void *ptr)
{
	if (ptr == NULL) { return; }
	size_t *allocation = (size_t *)ptr - 1;
	assert(live_allocations && live_bytes >= *allocation);
	live_bytes -= *allocation;
	--live_allocations;
	free(allocation);
}
struct fake_owner {
	const uint8_t *input;
	size_t size, offset, stride, sent;
	uint8_t output[64];
	int error, calls;
};
static ssize_t receive(void *opaque, int fd, void *buf, size_t size)
{
	struct fake_owner *owner = opaque;
	assert(fd == 7 && size > 0);
	if (++owner->calls % 3 == 0) { owner->error = EAGAIN; return -1; }
	if (size > owner->stride) { size = owner->stride; }
	if (size > owner->size - owner->offset) { size = owner->size - owner->offset; }
	memcpy(buf, owner->input + owner->offset, size);
	owner->offset += size;
	return size;
}
static ssize_t transmit(void *opaque, int fd, const void *buf, size_t size)
{
	struct fake_owner *owner = opaque;
	assert(fd == 7 && size > 0);
	if (++owner->calls % 3 == 0) { owner->error = EAGAIN; return -1; }
	if (size > owner->stride) { size = owner->stride; }
	assert(owner->sent + size <= sizeof(owner->output));
	memcpy(owner->output + owner->sent, buf, size);
	owner->sent += size;
	return size;
}
static int error(void *opaque) { return ((struct fake_owner *)opaque)->error; }
static ssize_t fatal(void *opaque, int fd, void *buf, size_t size)
{
	(void)fd; (void)buf; (void)size;
	((struct fake_owner *)opaque)->error = ECONNRESET;
	return -1;
}
static ssize_t fatal_send(void *opaque, int fd, const void *buf, size_t size)
{
	return fatal(opaque, fd, (void *)buf, size);
}
static void empty(struct kb_connection *client)
{
	kb_next_query(client);
	assert(!client->input && !client->output && !client->output_size && !client->body_size);
	assert(!live_bytes && !live_allocations);
}
static void lifecycle(void)
{
	/* Idle connections and partial length prefixes own only small metadata. */
	assert(sizeof(struct kb_connection) < 512);
	struct kb_connection idle[1024] = {{0}};
	for (unsigned i = 0; i < 1024; ++i) { assert(!idle[i].input && !idle[i].output); }
	uint8_t packet[KB_WIRE_MAX + 2] = {255, 255};
	struct fake_owner owner = {.input=packet, .size=sizeof(packet), .stride=1};
	struct kb_io io = {&owner, receive, transmit, error};
	struct kb_connection client = {.fd=7};
	assert(kb_receive(&client, &io) == 0 && !live_bytes);
	assert(kb_receive(&client, &io) == 0);
	assert(client.body_size == KB_WIRE_MAX && last_allocation == KB_WIRE_MAX);
	assert(live_bytes == KB_WIRE_MAX && live_allocations == 1);
	owner.stride = KB_WIRE_MAX;
	int result = 0;
	for (unsigned step = 0; step < 4 && !result; ++step) { result = kb_receive(&client, &io); }
	assert(result == 1 && client.body_used == KB_WIRE_MAX);
	uint8_t scratch[KB_WIRE_MAX] = {1, 2, 3};
	assert(kb_response(&client, scratch, KB_WIRE_MAX) == 0);
	assert(!client.input && live_bytes == KB_WIRE_MAX + 2 && live_allocations == 1);
	assert(client.output[0] == 255 && client.output[1] == 255);
	assert(!memcmp(client.output + 2, scratch, KB_WIRE_MAX));
	empty(&client); /* Disconnect with a maximum-sized pending answer. */
	/* Disconnect/error at every prefix/body boundary. */
	packet[0] = 0; packet[1] = 12;
	for (unsigned offset = 0; offset < 14; ++offset) {
		owner = (struct fake_owner){.input=packet, .size=offset, .stride=1};
		while ((result = kb_receive(&client, &io)) == 0) {}
		assert(result == -1);
		empty(&client);
	}
	owner = (struct fake_owner){.input=packet, .size=14, .stride=2};
	fail_allocation = true;
	assert(kb_receive(&client, &io) == -1 && !client.input);
	empty(&client);
	fail_allocation = false;
	owner.offset = owner.calls = 0;
	assert(kb_receive(&client, &io) == 0 && client.input);
	io.recv = fatal;
	assert(kb_receive(&client, &io) == -1);
	empty(&client);
	io.recv = receive;
	/* Failed output allocation drops the consumed input too. */
	owner.offset = owner.calls = 0;
	assert(kb_receive(&client, &io) == 0 && client.input);
	fail_allocation = true;
	assert(kb_response(&client, scratch, 12) == -1 && !client.input && !client.output);
	empty(&client);
	fail_allocation = false;
	for (unsigned invalid = 0; invalid < 2; ++invalid) {
		owner.offset = owner.calls = 0;
		assert(kb_receive(&client, &io) == 0 && client.input);
		assert(kb_response(&client, scratch, invalid ? KB_WIRE_MAX + 1 : 0) == -1);
		empty(&client);
	}
	assert(kb_response(&client, scratch, 12) == 0);
	io.send = fatal_send;
	assert(kb_transmit(&client, &io) == -1);
	empty(&client);
}
int main(void)
{
	uint8_t a[14] = {0, 12, 1, 2, 3}, b[15] = {0, 13, 9, 8, 7};
	struct fake_owner owners[2] = {{.input=a, .size=14, .stride=1}, {.input=b, .size=15, .stride=2}};
	struct kb_connection clients[2] = {{.fd=7}, {.fd=7}};
	struct kb_io io[2];
	bool complete[2] = {false, false};
	for (unsigned i = 0; i < 2; ++i) { io[i] = (struct kb_io){&owners[i], receive, transmit, error}; }
	for (unsigned step = 0; step < 100 && !(complete[0] && complete[1]); ++step) {
		/* Different scheduling interleavings, same engine-local descriptor. */
		for (unsigned i = 0; i < 2; ++i) {
			if (!complete[i]) {
				int result = kb_receive(&clients[i], &io[i]);
				assert(result >= 0);
				complete[i] = result == 1;
			}
		}
	}
	assert(complete[0] && complete[1]);
	assert(clients[0].body_size == 12 && clients[1].body_size == 13);
	assert(!memcmp(clients[0].input, a + 2, 12));
	assert(!memcmp(clients[1].input, b + 2, 13));
	uint8_t scratch[13];
	for (unsigned i = 0; i < 2; ++i) {
		memcpy(scratch, owners[i].input + 2, owners[i].size - 2);
		assert(kb_response(&clients[i], scratch, owners[i].size - 2) == 0);
		/* Start a partial send before the next client reuses worker scratch. */
		assert(kb_transmit(&clients[i], &io[i]) == 0);
	}
	memset(scratch, 0xff, sizeof(scratch));
	for (unsigned i = 0; i < 2; ++i) {
		int result = 0;
		for (unsigned step = 0; step < 100 && result == 0; ++step) { result = kb_transmit(&clients[i], &io[i]); }
		assert(result == 1);
		assert(owners[i].sent == owners[i].size);
		assert(!memcmp(owners[i].output, owners[i].input, owners[i].size));
		kb_next_query(&clients[i]);
		assert(clients[i].fd == 7 && clients[i].output_size == 0 && clients[i].prefix_used == 0);
		assert(!clients[i].input && !clients[i].output);
		/* EOF after a completed query, then a fatal network error. */
		assert(kb_receive(&clients[i], &io[i]) <= 0);
		io[i].recv = fatal;
		assert(kb_receive(&clients[i], &io[i]) == -1);
	}
	assert(!live_bytes && !live_allocations);
	for (unsigned length = 0; length < 12; ++length) {
		uint8_t invalid[2] = {0, length};
		struct fake_owner owner = {.input=invalid, .size=2, .stride=2};
		struct kb_io bad = {&owner, receive, transmit, error};
		struct kb_connection client = {.fd=7};
		assert(kb_receive(&client, &bad) == -1);
		empty(&client);
	}
	lifecycle();
	puts("PASS owner-local fds, fragments, partial sends, independent response bytes, lazy exact allocations and disconnect/error cleanup");
	return 0;
}
