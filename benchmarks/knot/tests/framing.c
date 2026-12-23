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
/* The peer has sent <arrived> of <size> bytes, then closed if that is all of
 * them. A call moves at most <stride> bytes; the output holds <room> in all. */
struct fake_owner {
	const uint8_t *input;
	size_t size, arrived, offset, stride, sent, room;
	uint8_t output[128];
	int error, recvs, sends;
};
static ssize_t receive(void *opaque, int fd, void *buf, size_t size)
{
	struct fake_owner *owner = opaque;
	assert(fd == 7 && size > 0);
	++owner->recvs;
	if (owner->offset == owner->arrived && owner->arrived < owner->size) { owner->error = EAGAIN; return -1; }
	if (size > owner->stride) { size = owner->stride; }
	if (size > owner->arrived - owner->offset) { size = owner->arrived - owner->offset; }
	memcpy(buf, owner->input + owner->offset, size);
	owner->offset += size;
	return size;
}
static ssize_t transmit(void *opaque, int fd, const void *buf, size_t size)
{
	struct fake_owner *owner = opaque;
	assert(fd == 7 && size > 0);
	++owner->sends;
	if (owner->sent == owner->room) { owner->error = EAGAIN; return -1; }
	if (size > owner->room - owner->sent) { size = owner->room - owner->sent; }
	assert(owner->room <= sizeof(owner->output));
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
/* The worker's buffers, which every connection uses in turn. */
static uint8_t scratch[KB_WIRE_MAX], frame[KB_WIRE_MAX + 2];
static void empty(struct kb_connection *client)
{
	kb_next_query(client);
	assert(!client->input && !client->output && !client->output_size && !client->output_used);
	assert(!client->prefix_used && !client->body_used && !client->body_size);
	assert(!live_bytes && !live_allocations);
}
/* A query that is there whole is read, answered and sent in one step: two
 * reads, one send, no allocation. The next one stays for the next event. */
static void whole_queries(void)
{
	uint8_t packet[3 * 15];
	for (unsigned i = 0; i < 3; ++i) { memset(packet + 15 * i, 'a' + i, 15); packet[15 * i] = 0; packet[15 * i + 1] = 13; }
	struct fake_owner owner = {.input=packet, .size=sizeof(packet), .arrived=sizeof(packet), .stride=100, .room=100};
	struct kb_io io = {&owner, receive, transmit, error};
	struct kb_connection client = {.fd=7};
	for (int i = 0; i < 3; ++i) {
		assert(kb_receive(&client, &io, scratch) == 1);
		assert(owner.recvs == 2 * (i + 1) && owner.offset == 15u * (i + 1));
		assert(!client.input && client.body_size == 13 && !memcmp(scratch, packet + 15 * i + 2, 13));
		memcpy(frame + 2, scratch, 13);
		assert(kb_respond(&client, &io, frame, 13) == 1 && owner.sends == i + 1);
		assert(!live_allocations && !client.output && !client.prefix_used && !client.body_size);
	}
	assert(!last_allocation && owner.sent == sizeof(packet) && !memcmp(owner.output, packet, sizeof(packet)));
	assert(kb_receive(&client, &io, scratch) == -1); /* The peer's close. */
	empty(&client);
}
/* Length and body in separate segments, and a trickling client: every event
 * takes what is there. Only a body in parts gets a buffer, of its own size,
 * which another connection's use of the scratch can't touch. */
static void query_in_parts(void)
{
	uint8_t packet[14] = {0, 12, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12};
	struct fake_owner owner = {.input=packet, .size=14, .arrived=2, .stride=100};
	struct kb_io io = {&owner, receive, transmit, error};
	struct kb_connection client = {.fd=7};
	assert(kb_receive(&client, &io, scratch) == 0 && client.prefix_used == 2 && !live_allocations);
	owner.arrived = 14;
	assert(kb_receive(&client, &io, scratch) == 1 && !client.input && !memcmp(scratch, packet + 2, 12));
	empty(&client);
	for (unsigned stride = 1; stride <= 14; ++stride) {
		owner = (struct fake_owner){.input=packet, .size=14, .stride=stride};
		int result = 0;
		for (unsigned arrived = 1; arrived <= 14; ++arrived) {
			assert(result == 0);
			owner.arrived = arrived;
			memset(scratch, 0xff, sizeof(scratch));
			result = kb_receive(&client, &io, scratch);
			/* All that arrived is read, whatever one call returns. */
			assert(owner.offset == arrived);
			assert(live_allocations == (arrived > 2 ? 1u : 0u) && live_bytes == (arrived > 2 ? 12u : 0u));
		}
		assert(result == 1 && client.input && !memcmp(client.input, packet + 2, 12));
		empty(&client);
	}
}
/* An answer that doesn't fit: only the rest is kept, apart from the frame. */
static void answer_in_parts(void)
{
	uint8_t answer[12] = {1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12}, wire[14] = {0, 12};
	memcpy(wire + 2, answer, 12);
	for (size_t room = 0; room < 14; ++room) {
		struct fake_owner owner = {.room=room};
		struct kb_io io = {&owner, receive, transmit, error};
		struct kb_connection client = {.fd=7};
		memcpy(frame + 2, answer, 12);
		assert(kb_respond(&client, &io, frame, 12) == 0 && owner.sends == 1 && owner.sent == room);
		assert(client.output && client.output_size == 14 - room && live_bytes == 14 - room && live_allocations == 1);
		memset(frame, 0xff, 14); /* The next connection's answer. */
		assert(kb_transmit(&client, &io) == 0 && owner.sent == room); /* Still no room. */
		int result = 0;
		while (owner.room < 14) {
			assert(result == 0);
			++owner.room;
			result = kb_transmit(&client, &io);
		}
		assert(result == 1 && owner.sent == 14 && !memcmp(owner.output, wire, 14));
		empty(&client);
	}
}
/* Two connections on the same engine-local descriptor of two owners, their
 * parts interleaved over the same worker buffers. */
static void interleaved(void)
{
	uint8_t a[14] = {0, 12, 1, 2, 3}, b[15] = {0, 13, 9, 8, 7};
	struct fake_owner owners[2] = {{.input=a, .size=14, .stride=1}, {.input=b, .size=15, .stride=2}};
	struct kb_connection clients[2] = {{.fd=7}, {.fd=7}};
	struct kb_io io[2];
	int result[2] = {0, 0};
	for (unsigned i = 0; i < 2; ++i) { io[i] = (struct kb_io){&owners[i], receive, transmit, error}; }
	for (unsigned arrived = 1; arrived <= 15; ++arrived) {
		for (unsigned i = 0; i < 2; ++i) {
			if (arrived > owners[i].size) { continue; }
			owners[i].arrived = arrived;
			result[i] = kb_receive(&clients[i], &io[i], scratch);
			assert(result[i] == (arrived == owners[i].size));
		}
	}
	for (unsigned i = 0; i < 2; ++i) {
		assert(clients[i].body_size == 12 + i && !memcmp(clients[i].input, owners[i].input + 2, 12 + i));
		memcpy(frame + 2, clients[i].input, 12 + i);
		owners[i].room = 5; /* A part goes before the next answer uses the frame. */
		assert(kb_respond(&clients[i], &io[i], frame, 12 + i) == 0);
	}
	for (unsigned i = 0; i < 2; ++i) {
		owners[i].room = 100;
		assert(kb_transmit(&clients[i], &io[i]) == 1);
		assert(owners[i].sent == owners[i].size && !memcmp(owners[i].output, owners[i].input, owners[i].size));
		kb_next_query(&clients[i]);
		assert(clients[i].fd == 7);
	}
	assert(!live_bytes && !live_allocations);
}
static void lifecycle(void)
{
	/* Idle connections and partial length prefixes own only small metadata. */
	assert(sizeof(struct kb_connection) < 512);
	uint8_t packet[KB_WIRE_MAX + 2] = {255, 255};
	struct fake_owner owner = {.input=packet, .size=sizeof(packet), .arrived=1, .stride=1000};
	struct kb_io io = {&owner, receive, transmit, error};
	struct kb_connection client = {.fd=7};
	assert(kb_receive(&client, &io, scratch) == 0 && !live_bytes);
	owner.arrived = 2;
	assert(kb_receive(&client, &io, scratch) == 0 && client.body_size == KB_WIRE_MAX && !live_bytes);
	owner.arrived = 3;
	assert(kb_receive(&client, &io, scratch) == 0 && live_bytes == KB_WIRE_MAX && live_allocations == 1);
	owner.arrived = sizeof(packet);
	assert(kb_receive(&client, &io, scratch) == 1 && client.body_used == KB_WIRE_MAX);
	/* The largest answer, of which nothing goes out; then the peer is gone. */
	memset(frame + 2, 3, KB_WIRE_MAX);
	assert(kb_respond(&client, &io, frame, KB_WIRE_MAX) == 0 && !client.input);
	assert(live_bytes == KB_WIRE_MAX + 2 && live_allocations == 1);
	assert(client.output[0] == 255 && client.output[1] == 255 && !memcmp(client.output, frame, KB_WIRE_MAX + 2));
	empty(&client);
	/* Disconnect/error at every prefix/body boundary. */
	packet[0] = 0; packet[1] = 12;
	for (unsigned offset = 0; offset < 14; ++offset) {
		for (unsigned stop = 0; stop < 2; ++stop) {
			owner = (struct fake_owner){.input=packet, .size=offset + 1, .arrived=offset, .stride=1};
			io.recv = receive;
			if (offset) { assert(kb_receive(&client, &io, scratch) == 0); }
			if (stop) { io.recv = fatal; } else { owner.size = offset; }
			assert(kb_receive(&client, &io, scratch) == -1);
			empty(&client);
		}
	}
	io.recv = receive;
	/* No memory for a body in parts, or for the rest of an answer. */
	owner = (struct fake_owner){.input=packet, .size=14, .arrived=5, .stride=100, .room=4};
	fail_allocation = true;
	assert(kb_receive(&client, &io, scratch) == -1 && !client.input);
	empty(&client);
	owner.offset = 0; owner.arrived = 14;
	assert(kb_receive(&client, &io, scratch) == 1);
	assert(kb_respond(&client, &io, frame, 12) == -1 && !client.output);
	empty(&client);
	fail_allocation = false;
	/* No answer, or none that a length can tell, closes and sends nothing. */
	owner.sends = 0;
	for (unsigned invalid = 0; invalid < 2; ++invalid) {
		owner.offset = 0; owner.arrived = 5;
		assert(kb_receive(&client, &io, scratch) == 0 && client.input);
		assert(kb_respond(&client, &io, frame, invalid ? KB_WIRE_MAX + 1 : 0) == -1 && !owner.sends);
		empty(&client);
	}
	owner.sent = 0;
	assert(kb_respond(&client, &io, frame, 12) == 0 && client.output);
	io.send = fatal_send;
	assert(kb_transmit(&client, &io) == -1);
	empty(&client);
	assert(kb_respond(&client, &io, frame, 12) == -1);
	empty(&client);
	for (unsigned length = 0; length < 12; ++length) {
		uint8_t invalid[2] = {0, length};
		owner = (struct fake_owner){.input=invalid, .size=2, .arrived=2, .stride=2};
		assert(kb_receive(&client, &io, scratch) == -1);
		empty(&client);
	}
}
int main(void)
{
	whole_queries();
	query_in_parts();
	answer_in_parts();
	interleaved();
	lifecycle();
	puts("PASS owner-local fds, whole queries in two reads and one send without allocation, one per step; queries and answers in parts at every boundary, exact allocations and disconnect/error cleanup");
	return 0;
}
