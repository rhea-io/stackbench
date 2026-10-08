/*
 * Copyright 2019 University of Washington, Max Planck Institute for
 * Software Systems, and The University of Texas at Austin
 *
 * Permission is hereby granted, free of charge, to any person obtaining
 * a copy of this software and associated documentation files (the
 * "Software"), to deal in the Software without restriction, including
 * without limitation the rights to use, copy, modify, merge, publish,
 * distribute, sublicense, and/or sell copies of the Software, and to
 * permit persons to whom the Software is furnished to do so, subject to
 * the following conditions:
 *
 * The above copyright notice and this permission notice shall be
 * included in all copies or substantial portions of the Software.
 *
 * THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND,
 * EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF
 * MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT.
 * IN NO EVENT SHALL THE AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY
 * CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN ACTION OF CONTRACT,
 * TORT OR OTHERWISE, ARISING FROM, OUT OF OR IN CONNECTION WITH THE
 * SOFTWARE OR THE USE OR OTHER DEALINGS IN THE SOFTWARE.
 */

#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <time.h>

#include <tas_ll.h>
#include <tas_sockets.h>

#include "../testutils.h"
#include "fulltest.h"

/* Real daemon/ring tests: no synthetic completions. */
static int listen_result(struct flextcp_context *ctx, unsigned type,
    struct flextcp_listener *listener)
{
  struct flextcp_event ev;
  int n;

  do {
    n = flextcp_context_poll(ctx, 1, &ev);
  } while (n == 0);
  if (n != 1 || ev.event_type != type)
    return -1;
  if (type == FLEXTCP_EV_LISTEN_OPEN)
    return ev.ev.listen_open.listener != listener || ev.ev.listen_open.status;
  return ev.ev.listen_close.listener != listener || ev.ev.listen_close.status;
}

static int test_1_tas(void *data)
{
  int nret;
  alarm(30);

  /* connect to tas */
  if (flextcp_init() != 0) {
    fprintf(stderr, "flextcp_init failed\n");
    return 1;
  }

  /* create context */
  struct flextcp_context context;
  if (flextcp_context_create(&context) != 0) {
    fprintf(stderr, "flextcp_context_create failed\n");
    return 1;
  }

  /* prepare listener */
  struct flextcp_listener listen;
  if (flextcp_listen_open(&context, &listen, 1234, 32,
              FLEXTCP_LISTEN_REUSEPORT) != 0)
  {
    fprintf(stderr, "flextcp_listen_open failed\n");
    return 1;
  }

  /* wait for listener to open */
  struct flextcp_event evs[32];
  int n;
  do {
    if ((n = flextcp_context_poll(&context, 1, evs)) < 0) {
      fprintf(stderr, "flextcp_context_poll failed\n");
      return 1;
    }

    if (n == 0)
      continue;

    if (n == 1 && evs[0].event_type == FLEXTCP_EV_LISTEN_OPEN &&
        evs[0].ev.listen_open.status == 0)
      break;

    fprintf(stderr, "unexpected event: %u\n", evs[0].event_type);
    return 1;
  } while (1);

  /* Removing one reuseport member must not remove or corrupt its sibling. */
  struct flextcp_listener sibling;
  if (flextcp_listen_open(&context, &sibling, 1234, 8,
          FLEXTCP_LISTEN_REUSEPORT) != 0 ||
      listen_result(&context, FLEXTCP_EV_LISTEN_OPEN, &sibling) != 0 ||
      flextcp_listen_close(&context, &sibling) != 0 ||
      listen_result(&context, FLEXTCP_EV_LISTEN_CLOSED, &sibling) != 0)
    return 1;

  /* A SYN-only backlog owns packet storage, but no accepted connection. */
  struct sockaddr_in backlog_addr = {.sin_family = AF_INET,
      .sin_port = htons(1235), .sin_addr.s_addr = htonl(0xc0a80101)};
  if (flextcp_listen_open(&context, &sibling, 1235, 8, 0) != 0 ||
      listen_result(&context, FLEXTCP_EV_LISTEN_OPEN, &sibling) != 0)
    return 1;
  int backlog_peer = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0);
  if (backlog_peer < 0 ||
      connect(backlog_peer, (struct sockaddr *) &backlog_addr,
          sizeof(backlog_addr)) != -1 || errno != EINPROGRESS)
    return 1;
  do {
    n = flextcp_context_poll(&context, 1, evs);
  } while (n == 0);
  if (n != 1 || evs[0].event_type != FLEXTCP_EV_LISTEN_NEWCONN ||
      evs[0].ev.listen_newconn.listener != &sibling ||
      flextcp_listen_close(&context, &sibling) != 0 ||
      listen_result(&context, FLEXTCP_EV_LISTEN_CLOSED, &sibling) != 0)
    return 1;
  close(backlog_peer);

  /* create linux socket */
  int sock;
  if ((sock = socket(AF_INET, SOCK_STREAM, 0)) < 0) {
    perror("socket failed");
    return 1;
  }

  /* set socket to nonblocking */
  int flag;
  if ((flag = fcntl(sock, F_GETFL, 0)) == -1) {
    perror("fcntl getfl failed");
    return 1;
  }
  flag |= O_NONBLOCK;
  if (fcntl(sock, F_SETFL, flag) == -1) {
    perror("fcntl setfl failed");
    return 1;
  }

  /* connect to listener */
  struct sockaddr_in addr;
  addr.sin_family = AF_INET;
  addr.sin_addr.s_addr = htonl(0xc0a80101);
  addr.sin_port = htons(1234);
  if (connect(sock, (struct sockaddr *) &addr, sizeof(addr)) != -1 && errno == EINPROGRESS) {
    perror("connect failed");
    return 1;
  }

  /* wait for newconn event */
  do {
    if ((n = flextcp_context_poll(&context, 1, evs)) < 0) {
      fprintf(stderr, "flextcp_context_poll failed\n");
      return 1;
    }

    if (n == 0)
      continue;

    if (n == 1 && evs[0].event_type == FLEXTCP_EV_LISTEN_NEWCONN)
      break;

    fprintf(stderr, "unexpected event: %u\n", evs[0].event_type);
    return 1;
  } while (1);

  /* accept connection */
  struct flextcp_connection conn;
  if (flextcp_listen_accept(&context, &listen, &conn) != 0) {
    fprintf(stderr, "accept failed");
    return 1;
  }

  /* wait for accepted event */
  do {
    if ((n = flextcp_context_poll(&context, 1, evs)) < 0) {
      fprintf(stderr, "flextcp_context_poll failed\n");
      return 1;
    }

    if (n == 0)
      continue;

    if (n == 1 && evs[0].event_type == FLEXTCP_EV_LISTEN_ACCEPT &&
        evs[0].ev.listen_accept.status == 0)
      break;

    fprintf(stderr, "unexpected event: %u\n", evs[0].event_type);
    return 1;
  } while (1);

  /* wait for connection to be established */
  socklen_t slen;
  do {
    slen = sizeof(nret);
    if (getsockopt(sock, SOL_SOCKET, SO_ERROR, &nret, &slen) != 0) {
      perror("getsockopt failed");
      return 1;
    }

    if (nret == 0)
      break;
  } while (1);

  /* Queue unused accept cookies on two contexts. Closing must cancel them,
   * including a request the slow path might see only after the close ACK. */
  struct flextcp_context other;
  struct flextcp_connection pending[2];
  if (flextcp_context_create(&other) != 0 ||
      flextcp_listen_accept(&context, &listen, &pending[0]) != 0 ||
      flextcp_listen_accept(&other, &listen, &pending[1]) != 0 ||
      flextcp_listen_close(&other, &listen) != 0)
    return 1;
  int closed = 0, cancelled[2] = {0, 0};
  while (!closed || !cancelled[0] || !cancelled[1]) {
    for (int c = 0; c < 2; c++) {
      n = flextcp_context_poll(c == 0 ? &context : &other, 1, evs);
      if (n == 0)
        continue;
      if (n != 1)
        return 1;
      if (evs[0].event_type == FLEXTCP_EV_LISTEN_CLOSED && c == 0 &&
          evs[0].ev.listen_close.listener == &listen &&
          evs[0].ev.listen_close.status == 0 && !closed) {
        closed = 1;
      } else if (evs[0].event_type == FLEXTCP_EV_LISTEN_ACCEPT &&
          evs[0].ev.listen_accept.conn == &pending[c] &&
          evs[0].ev.listen_accept.status != 0 && !cancelled[c]) {
        cancelled[c] = 1;
      } else {
        fprintf(stderr, "unexpected close event: %u\n", evs[0].event_type);
        return 1;
      }
    }
  }

  /* A fresh Linux connection must now be refused by the real TCP path. */
  int probe = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0);
  if (probe < 0)
    return 1;
  errno = 0;
  int cr = connect(probe, (struct sockaddr *) &addr, sizeof(addr));
  if (cr != -1 || (errno != EINPROGRESS && errno != ECONNREFUSED))
    return 1;
  if (errno == EINPROGRESS) {
    struct pollfd pfd = {.fd = probe, .events = POLLOUT};
    slen = sizeof(nret);
    if (poll(&pfd, 1, 3000) != 1 ||
        getsockopt(probe, SOL_SOCKET, SO_ERROR, &nret, &slen) != 0 ||
        nret != ECONNREFUSED)
      return 1;
  }
  close(probe);

  /* Reuse the same cookie/port immediately; old accepted traffic below must
   * remain intact. Repeat to catch stale reuseport member/backlog ownership. */
  for (int i = 0; i < 16; i++) {
    if (flextcp_listen_open(&context, &listen, 1234, 8,
            i & 1 ? FLEXTCP_LISTEN_REUSEPORT : 0) != 0 ||
        listen_result(&context, FLEXTCP_EV_LISTEN_OPEN, &listen) != 0 ||
        flextcp_listen_close(&context, &listen) != 0 ||
        listen_result(&context, FLEXTCP_EV_LISTEN_CLOSED, &listen) != 0)
      return 1;
  }

  /* send some data */
  static char buffer[1024 * 32];
  ssize_t data_sent;
  do {
    data_sent = write(sock, buffer, sizeof(buffer));
  } while (data_sent == -1 && errno == EAGAIN);
  if (data_sent == -1) {
    perror("send failed");
    return 1;
  }

  /* wait for data event */
  ssize_t data_rxd = 0;

  while (data_rxd < data_sent) {
    time_t start_time = time(NULL);
    size_t rx_done = 0;
    do {
      if ((n = flextcp_context_poll(&context, 32, evs)) < 0) {
        fprintf(stderr, "flextcp_context_poll failed\n");
        return 1;
      }

      int i;
      for (i = 0; i < n; i++) {
        if (evs[i].event_type != FLEXTCP_EV_CONN_RECEIVED) {
          fprintf(stderr, "unexpected event: %u\n", evs[i].event_type);
          return 1;
        }

        rx_done += evs[i].ev.conn_received.len;
      }
    } while (time(NULL) - start_time < 1);

    if (flextcp_connection_rx_done(&context, &conn, rx_done) != 0) {
      fprintf(stderr, "flextcp_connection_rx_done failed\n");
      return 1;
    }

    data_rxd += rx_done;
  }

  fprintf(stderr, "success\n");
  return 0;
}

static int test_1_linux(void *data)
{
  return 0;
}

static int socket_listener(int reuseport)
{
  struct sockaddr_in addr = {.sin_family = AF_INET,
      .sin_port = htons(1234), .sin_addr.s_addr = htonl(INADDR_ANY)};
  int fd = tas_socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0);
  if (fd < 0)
    return -1;
  if ((reuseport && tas_setsockopt(fd, SOL_SOCKET, SO_REUSEPORT,
          &reuseport, sizeof(reuseport)) != 0) ||
      tas_bind(fd, (struct sockaddr *) &addr, sizeof(addr)) != 0 ||
      tas_listen(fd, 8) != 0) {
    tas_close(fd);
    return -1;
  }
  return fd;
}

static int test_socket_close(void *data)
{
  int a, b, c;
  alarm(30);
  if (tas_init() != 0)
    return 1;
  for (int i = 0; i < 16; i++) {
    a = socket_listener(1);
    b = socket_listener(1);
    if (a < 0 || b < 0)
      return 1;
    /* Two EAGAIN calls share one hidden native accept descriptor. */
    for (int j = 0; j < 2; j++) {
      if (tas_accept(a, NULL, NULL) != -1 || errno != EAGAIN)
        return 1;
    }
    if (tas_close(a) != 0)
      return 1;
    /* The surviving reuseport listener still owns the port. */
    if (socket_listener(0) != -1)
      return 1;
    if (tas_accept(b, NULL, NULL) != -1 || errno != EAGAIN)
      return 1;
    /* Complete the hidden accept without returning it to the application.
     * Close must retain its cookie through ACCEPT and connection-close ACKs. */
    struct sockaddr_in addr = {.sin_family = AF_INET,
        .sin_port = htons(1234), .sin_addr.s_addr = htonl(0xc0a80101)};
    int peer = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0);
    if (peer < 0 || connect(peer, (struct sockaddr *) &addr, sizeof(addr)) != -1 ||
        errno != EINPROGRESS)
      return 1;
    struct pollfd pfd = {.fd = peer, .events = POLLOUT};
    int error;
    socklen_t error_len = sizeof(error);
    if (poll(&pfd, 1, 3000) != 1 ||
        getsockopt(peer, SOL_SOCKET, SO_ERROR, &error, &error_len) != 0 ||
        error != 0 || tas_close(b) != 0)
      return 1;
    close(peer);
    c = socket_listener(0);
    if (c < 0 || tas_close(c) != 0)
      return 1;
  }
  return 0;
}

int main(int argc, char *argv[])
{
  int ret = full_testcase(test_1_tas, test_1_linux, NULL);
  return ret != 0 ? ret : full_testcase(test_socket_close, test_1_linux, NULL);
}
