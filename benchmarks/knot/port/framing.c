#include "knot_bench.h"

#include <errno.h>
#include <string.h>

static int transient(const struct kb_io *io)
{
	int error = io->error(io->owner);
	return error == EAGAIN || error == EWOULDBLOCK || error == EINTR;
}

/* Bytes read, 0 when none are there now, -1 to close. */
static ssize_t receive(const struct kb_connection *c, const struct kb_io *io, void *target, size_t size)
{
	ssize_t n = io->recv(io->owner, c->fd, target, size);
	if (n < 0) {
		return transient(io) ? 0 : -1;
	}
	return n == 0 || (size_t)n > size ? -1 : n;
}

/* Bytes taken, 0 when there is no room now, -1 to close. */
static ssize_t transmit(const struct kb_connection *c, const struct kb_io *io, const void *data, size_t size)
{
	ssize_t n = io->send(io->owner, c->fd, data, size);
	if (n < 0) {
		return transient(io) ? 0 : -1;
	}
	return n == 0 || (size_t)n > size ? -1 : n;
}

int kb_receive(struct kb_connection *c, const struct kb_io *io, uint8_t *scratch)
{
	while (c->prefix_used < 2) {
		ssize_t n = receive(c, io, c->prefix + c->prefix_used, 2 - c->prefix_used);
		if (n <= 0) {
			return n;
		}
		c->prefix_used += n;
		if (c->prefix_used == 2) {
			c->body_size = ((size_t)c->prefix[0] << 8) | c->prefix[1];
			if (c->body_size < 12) {
				return -1;
			}
		}
	}
	uint8_t *body = c->input ? c->input : scratch;
	while (c->body_used < c->body_size) {
		ssize_t n = receive(c, io, body + c->body_used, c->body_size - c->body_used);
		if (n < 0) {
			return -1;
		}
		if (n == 0) {
			/* Other connections use the scratch before the rest is here. */
			if (c->input == NULL && c->body_used > 0) {
				c->input = kb_malloc(c->body_size);
				if (c->input == NULL) {
					return -1;
				}
				memcpy(c->input, scratch, c->body_used);
			}
			return 0;
		}
		c->body_used += n;
	}
	return 1;
}

int kb_respond(struct kb_connection *c, const struct kb_io *io, uint8_t *frame, size_t size)
{
	kb_next_query(c);
	if (size == 0 || size > KB_WIRE_MAX) {
		return -1;
	}
	frame[0] = size >> 8;
	frame[1] = size & 255;
	size += 2;
	ssize_t n = transmit(c, io, frame, size);
	if (n < 0 || (size_t)n == size) {
		return n < 0 ? -1 : 1;
	}
	c->output = kb_malloc(size - n);
	if (c->output == NULL) {
		return -1;
	}
	memcpy(c->output, frame + n, size - n);
	c->output_size = size - n;
	return 0;
}

int kb_transmit(struct kb_connection *c, const struct kb_io *io)
{
	ssize_t n = transmit(c, io, c->output + c->output_used, c->output_size - c->output_used);
	if (n < 0) {
		return -1;
	}
	c->output_used += n;
	return c->output_used == c->output_size;
}

void kb_next_query(struct kb_connection *c)
{
	if (c->input || c->output) {
		kb_free(c->input);
		kb_free(c->output);
		c->input = c->output = NULL;
	}
	c->prefix_used = c->body_used = c->body_size = 0;
	c->output_used = c->output_size = 0;
}
