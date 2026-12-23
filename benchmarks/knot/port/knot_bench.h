#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/socket.h>
#include <sys/types.h>

#define KB_WIRE_MAX 65535u
struct kb_engine;
struct kb_query;
struct kb_engine *kb_engine_load(const char *config);
void kb_engine_free(struct kb_engine *engine);
struct kb_query *kb_query_new(bool native_tls);
void kb_query_free(struct kb_query *query);
/* Complete synchronous DNS lifecycle; only wire bytes escape this boundary. */
size_t kb_answer(struct kb_engine *, struct kb_query *, const uint8_t *, size_t,
                 uint8_t *, const struct sockaddr_storage *, const struct sockaddr_storage *);
int kb_guard_enter(void);
void kb_guard_exit(int token);
void *kb_malloc(size_t size);
void *kb_calloc(size_t count, size_t size);
void kb_free(void *ptr);

struct kb_connection {
	int fd;
	uint64_t deadline;
	struct sockaddr_storage remote, local;
	size_t prefix_used, body_used, body_size, output_used, output_size;
	uint8_t prefix[2], *input, *output;
};
struct kb_io {
	void *owner;
	ssize_t (*recv)(void *, int, void *, size_t);
	ssize_t (*send)(void *, int, const void *, size_t);
	int (*error)(void *);
};
/* Every step: -1 close, 0 incomplete, 1 complete. */
/* Read one query, its length and then its body, as far as they are there. The
 * body is in input, if set, else in the worker's scratch (KB_WIRE_MAX bytes):
 * only a body that comes in parts gets a buffer of its own. */
int kb_receive(struct kb_connection *, const struct kb_io *, uint8_t *scratch);
/* Drop the consumed query and send the answer of <size> bytes at frame + 2 with
 * its length in front in one call; the connection keeps what doesn't fit. */
int kb_respond(struct kb_connection *, const struct kb_io *, uint8_t *frame, size_t size);
/* Send more of the answer the connection kept. */
int kb_transmit(struct kb_connection *, const struct kb_io *);
/* Release any pending buffers, for reuse or final connection cleanup. */
void kb_next_query(struct kb_connection *);
int kb_controller(int argc, char **argv);
int kb_run(int argc, char **argv);
const char *kb_backend(void);
