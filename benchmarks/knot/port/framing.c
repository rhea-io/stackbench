#include "knot_bench.h"

#include <errno.h>
#include <string.h>

static int transient(const struct kb_io *io)
{
	int error = io->error(io->owner);
	return error == EAGAIN || error == EWOULDBLOCK || error == EINTR;
}

int kb_receive(struct kb_connection *c, const struct kb_io *io)
{
	void *target;
	size_t remaining;
	bool prefix = c->prefix_used < 2;
	if (prefix) {
		target = c->prefix + c->prefix_used;
		remaining = 2 - c->prefix_used;
	} else {
		target = c->input + c->body_used;
		remaining = c->body_size - c->body_used;
	}
	ssize_t n = io->recv(io->owner, c->fd, target, remaining);
	if (n < 0) {
		return transient(io) ? 0 : -1;
	}
	if (n == 0 || (size_t)n > remaining) {
		return -1;
	}
	if (prefix) {
		c->prefix_used += n;
		if (c->prefix_used == 2) {
			c->body_size = ((size_t)c->prefix[0] << 8) | c->prefix[1];
			if (c->body_size < 12) {
				return -1;
			}
			c->input = kb_malloc(c->body_size);
			if (c->input == NULL) {
				return -1;
			}
		}
	} else {
		c->body_used += n;
	}
	return c->body_size > 0 && c->body_used == c->body_size;
}

int kb_transmit(struct kb_connection *c, const struct kb_io *io)
{
	size_t remaining = c->output_size - c->output_used;
	ssize_t n = io->send(io->owner, c->fd, c->output + c->output_used, remaining);
	if (n < 0) {
		return transient(io) ? 0 : -1;
	}
	if (n == 0 || (size_t)n > remaining) {
		return -1;
	}
	c->output_used += n;
	return c->output_used == c->output_size;
}

int kb_response(struct kb_connection *c, const uint8_t *answer, size_t size)
{
	kb_free(c->input);
	c->input = NULL;
	if (size == 0 || size > KB_WIRE_MAX || c->output != NULL) {
		return -1;
	}
	c->output = kb_malloc(size + 2);
	if (c->output == NULL) {
		return -1;
	}
	c->output[0] = size >> 8;
	c->output[1] = size & 255;
	memcpy(c->output + 2, answer, size);
	c->output_size = size + 2;
	return 0;
}

void kb_next_query(struct kb_connection *c)
{
	kb_free(c->input);
	kb_free(c->output);
	c->input = c->output = NULL;
	c->prefix_used = c->body_used = c->body_size = 0;
	c->output_used = c->output_size = 0;
}
