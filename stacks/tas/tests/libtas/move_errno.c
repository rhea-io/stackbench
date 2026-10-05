/* Hardware-free regression linked against the real control.c. Only the
 * low-level move request and completion are injected; no runtime certification. */
#include <assert.h>
#include <errno.h>
#include <stdio.h>
#include "../../lib/sockets/internal.h"

static struct socket sock;
static struct flextcp_context old_ctx, new_ctx;
static int immediate_error, async_status, requests, polls, waits;

struct flextcp_context *flextcp_sockctx_get(void)
{
  return &new_ctx;
}

int flextcp_connection_move(struct flextcp_context *ctx,
    struct flextcp_connection *conn)
{
  assert(ctx == &new_ctx && conn == &sock.data.connection.c);
  assert(sock.sp_lock != 0);
  requests++;
  return immediate_error;
}

int flextcp_context_wait(struct flextcp_context *ctx, int timeout_ms)
{
  assert(ctx == &new_ctx && timeout_ms == -1 && sock.sp_lock == 0);
  waits++;
  return 0;
}

int flextcp_sockctx_poll(struct flextcp_context *ctx)
{
  assert(ctx == &new_ctx && sock.sp_lock == 0);
  /* Complete on the second poll, exercising the asynchronous wait path. */
  if (++polls == 2) {
    socket_lock(&sock);
    sock.data.connection.move_status = async_status;
    socket_unlock(&sock);
  }
  return 0;
}

int main(void)
{
  sock.type = SOCK_CONNECTION;
  sock.data.connection.status = SOC_CONNECTED;
  sock.data.connection.ctx = &old_ctx;
  socket_lock(&sock);

  async_status = -1;
  for (int i = 0; i < 2; i++) {
    polls = waits = 0;
    errno = i == 0 ? 0 : EAGAIN;
    assert(tas_sock_move(&sock) == -1 && errno == EIO);
    assert(sock.data.connection.ctx == &old_ctx && sock.sp_lock != 0);
    assert(polls == 2 && waits == 1);
  }

  immediate_error = -1;
  polls = waits = 0;
  errno = 0;
  assert(tas_sock_move(&sock) == -1 && errno == EINVAL);
  assert(sock.data.connection.ctx == &old_ctx && sock.sp_lock != 0);
  assert(polls == 0 && waits == 0);

  immediate_error = async_status = 0;
  assert(tas_sock_move(&sock) == 0);
  assert(sock.data.connection.ctx == &new_ctx && sock.sp_lock != 0);
  assert(polls == 2 && waits == 1 && requests == 4);

  polls = waits = 0;
  assert(tas_sock_move(&sock) == 0);
  assert(sock.data.connection.ctx == &new_ctx && sock.sp_lock != 0);
  assert(polls == 0 && waits == 0 && requests == 4);

  sock.data.connection.status = SOC_CONNECTING;
  assert(tas_sock_move(&sock) == -1 && errno == ENOTCONN);
  sock.type = SOCK_LISTENER;
  assert(tas_sock_move(&sock) == -1 && errno == ENOTCONN);
  assert(requests == 4 && sock.sp_lock != 0);
  socket_unlock(&sock);
  puts("move errno regression: PASS");
  return 0;
}
