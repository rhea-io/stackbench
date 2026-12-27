/*
 * Copyright (c) 2025-2026 Minhu Wang
 *
 * Permission is hereby granted, free of charge, to any person obtaining a copy
 * of this software and associated documentation files (the "Software"), to deal
 * in the Software without restriction, including without limitation the rights
 * to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
 * copies of the Software, and to permit persons to whom the Software is
 * furnished to do so, subject to the following conditions:
 *
 * The above copyright notice and this permission notice shall be included in
 * all copies or substantial portions of the Software.
 *
 * THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
 * IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
 * FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
 * AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
 * LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
 * OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
 * SOFTWARE.
 */

/* Hardware-free test verifying that EPOLLOUT (and POLLOUT) is cleared when
 * a socket's send buffer becomes full and restored once fast-path TX bumps
 * free space again, for both tas_send and tas_sendmsg. */
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/socket.h>
#include <sys/uio.h>

#include <tas_sockets.h>

#include "../testutils.h"
#include "harness.h"

#define TEST_IP    0x0a010203
#define TEST_PORT  12345
#define TEST_LIP   0x0a010201
#define TEST_LPORT 23456

static int failures;

#define CHECK(cond, fmt, ...) do { \
  if (!(cond)) { \
    fprintf(stderr, "FAIL: " fmt "\n", ##__VA_ARGS__); \
    failures++; \
  } \
} while (0)

static int open_nonblock_conn(uint32_t flow_id, uint16_t lport,
    uint32_t tx_len, uint64_t *opaque_out)
{
  int fd, flag, ret, status;
  struct sockaddr_in addr;
  void *rxbuf, *txbuf;
  socklen_t slen;

  fd = tas_socket(AF_INET, SOCK_STREAM, 0);
  if (fd < 0)
    return -1;

  flag = tas_fcntl(fd, F_GETFL, 0);
  if (flag < 0 || tas_fcntl(fd, F_SETFL, flag | O_NONBLOCK) < 0)
    return -1;

  memset(&addr, 0, sizeof(addr));
  addr.sin_family = AF_INET;
  addr.sin_addr.s_addr = htonl(TEST_IP);
  addr.sin_port = htons(TEST_PORT);
  ret = tas_connect(fd, (struct sockaddr *) &addr, sizeof(addr));
  if (ret != -1 || errno != EINPROGRESS)
    return -1;

  if (harness_aout_pull_connopen_op(0, opaque_out, TEST_IP, TEST_PORT, 0) != 0)
    return -1;

  rxbuf = test_zalloc(1024);
  txbuf = test_zalloc(tx_len);
  if (harness_ain_push_connopened(0, *opaque_out, 1024, rxbuf, tx_len,
          txbuf, flow_id, TEST_LIP, lport, 0) != 0)
    return -1;

  slen = sizeof(status);
  if (tas_getsockopt(fd, SOL_SOCKET, SO_ERROR, &status, &slen) != 0 ||
      status != 0)
    return -1;

  return fd;
}

static void test_send_path(void)
{
  uint64_t opaque = 0;
  int fd, epfd, n;
  ssize_t sret;
  struct epoll_event ev, out;
  struct pollfd pfd;
  char payload[1024];

  memset(payload, 'A', sizeof(payload));
  fd = open_nonblock_conn(1, TEST_LPORT, 1024, &opaque);
  CHECK(fd >= 0, "send: failed to open simulated connection");
  if (fd < 0)
    return;

  epfd = tas_epoll_create1(0);
  CHECK(epfd >= 0, "send: tas_epoll_create1 failed");
  ev.events = EPOLLOUT;
  ev.data.fd = fd;
  CHECK(tas_epoll_ctl(epfd, EPOLL_CTL_ADD, fd, &ev) == 0,
      "send: tas_epoll_ctl ADD failed");

  /* Initially writable. */
  n = tas_epoll_wait(epfd, &out, 1, 0);
  CHECK(n == 1 && (out.events & EPOLLOUT),
      "send: initial epoll_wait n=%d events=0x%x (expected EPOLLOUT)",
      n, n > 0 ? out.events : 0);

  /* Half-fill send buffer: still writable. */
  sret = tas_send(fd, payload, 512, 0);
  CHECK(sret == 512, "send: first 512 bytes returned %zd", sret);
  n = tas_epoll_wait(epfd, &out, 1, 0);
  CHECK(n == 1 && (out.events & EPOLLOUT),
      "send: half-full epoll_wait n=%d (expected 1 with EPOLLOUT)", n);

  /* Fill remaining 512 bytes: send buffer now 1024/1024 full. */
  sret = tas_send(fd, payload, 512, 0);
  CHECK(sret == 512, "send: second 512 bytes returned %zd", sret);
  n = tas_epoll_wait(epfd, &out, 1, 0);
  CHECK(n == 0,
      "send: full send buffer still reported ready by epoll_wait "
      "(n=%d events=0x%x, expected 0)", n, n > 0 ? out.events : 0);

  /* Another send fails with EAGAIN and epoll/poll must report not writable. */
  errno = 0;
  sret = tas_send(fd, payload, 64, 0);
  CHECK(sret == -1 && errno == EAGAIN,
      "send: full send returned %zd errno=%d (expected -1 EAGAIN)",
      sret, errno);
  n = tas_epoll_wait(epfd, &out, 1, 0);
  CHECK(n == 0,
      "send: after EAGAIN epoll_wait still returned n=%d events=0x%x "
      "(expected 0)", n, n > 0 ? out.events : 0);

  pfd.fd = fd;
  pfd.events = POLLOUT;
  pfd.revents = 0;
  n = tas_poll(&pfd, 1, 0);
  CHECK(n == 0,
      "send: after EAGAIN poll still returned n=%d revents=0x%x (expected 0)",
      n, pfd.revents);

  /* Peer ACK frees 256 bytes: EPOLLOUT must return. */
  CHECK(harness_arx_push(0, 0, opaque, 0, 0, 256, 0) == 0,
      "send: harness_arx_push failed");
  n = tas_epoll_wait(epfd, &out, 1, 0);
  CHECK(n == 1 && (out.events & EPOLLOUT),
      "send: after 256B TX bump epoll_wait returned n=%d events=0x%x "
      "(expected EPOLLOUT)", n, n > 0 ? out.events : 0);

  /* Requesting 512 bytes writes the available 256 and clears EPOLLOUT again. */
  sret = tas_send(fd, payload, 512, 0);
  CHECK(sret == 256, "send: short send after bump returned %zd (expected 256)",
      sret);
  n = tas_epoll_wait(epfd, &out, 1, 0);
  CHECK(n == 0,
      "send: after refilling 256B epoll_wait returned n=%d (expected 0)", n);
}

static void test_sendmsg_path(void)
{
  uint64_t opaque = 0;
  int fd, epfd, n;
  ssize_t sret;
  struct epoll_event ev, out;
  char a[512], b[512];
  struct iovec iov[2];
  struct msghdr msg;

  memset(a, 'B', sizeof(a));
  memset(b, 'C', sizeof(b));
  fd = open_nonblock_conn(2, TEST_LPORT + 1, 1024, &opaque);
  CHECK(fd >= 0, "sendmsg: failed to open simulated connection");
  if (fd < 0)
    return;

  epfd = tas_epoll_create1(0);
  CHECK(epfd >= 0, "sendmsg: tas_epoll_create1 failed");
  ev.events = EPOLLOUT;
  ev.data.fd = fd;
  CHECK(tas_epoll_ctl(epfd, EPOLL_CTL_ADD, fd, &ev) == 0,
      "sendmsg: tas_epoll_ctl ADD failed");

  n = tas_epoll_wait(epfd, &out, 1, 0);
  CHECK(n == 1 && (out.events & EPOLLOUT),
      "sendmsg: initial epoll_wait n=%d (expected 1)", n);

  /* Fill all 1024 bytes in one gather sendmsg. */
  iov[0].iov_base = a;
  iov[0].iov_len = sizeof(a);
  iov[1].iov_base = b;
  iov[1].iov_len = sizeof(b);
  memset(&msg, 0, sizeof(msg));
  msg.msg_iov = iov;
  msg.msg_iovlen = 2;

  sret = tas_sendmsg(fd, &msg, 0);
  CHECK(sret == 1024, "sendmsg: 1024B gather returned %zd", sret);
  n = tas_epoll_wait(epfd, &out, 1, 0);
  CHECK(n == 0,
      "sendmsg: full send buffer still reported ready by epoll_wait "
      "(n=%d events=0x%x, expected 0)", n, n > 0 ? out.events : 0);

  /* Follow-up sendmsg returns EAGAIN and EPOLLOUT remains clear. */
  iov[0].iov_len = 64;
  msg.msg_iovlen = 1;
  errno = 0;
  sret = tas_sendmsg(fd, &msg, 0);
  CHECK(sret == -1 && errno == EAGAIN,
      "sendmsg: full sendmsg returned %zd errno=%d (expected -1 EAGAIN)",
      sret, errno);
  n = tas_epoll_wait(epfd, &out, 1, 0);
  CHECK(n == 0,
      "sendmsg: after EAGAIN epoll_wait still returned n=%d (expected 0)", n);

  /* Peer ACK frees 512 bytes: EPOLLOUT returns and stays set after 256B send. */
  CHECK(harness_arx_push(0, 0, opaque, 0, 0, 512, 0) == 0,
      "sendmsg: harness_arx_push failed");
  n = tas_epoll_wait(epfd, &out, 1, 0);
  CHECK(n == 1 && (out.events & EPOLLOUT),
      "sendmsg: after 512B TX bump epoll_wait returned n=%d (expected 1)", n);

  iov[0].iov_len = 256;
  sret = tas_sendmsg(fd, &msg, 0);
  CHECK(sret == 256, "sendmsg: 256B send returned %zd", sret);
  n = tas_epoll_wait(epfd, &out, 1, 0);
  CHECK(n == 1 && (out.events & EPOLLOUT),
      "sendmsg: with 256B still free epoll_wait returned n=%d (expected 1)", n);
}

int main(void)
{
  struct harness_params params = {
    .num_ctxs = 1,
    .fp_cores = 2,
    .arx_len = 1024,
    .atx_len = 1024,
    .ain_len = 1024,
    .aout_len = 1024,
  };

  harness_prepare(&params);
  if (tas_init() != 0) {
    fprintf(stderr, "FAIL: tas_init failed\n");
    return 1;
  }

  test_send_path();
  test_sendmsg_path();

  if (failures != 0) {
    fprintf(stderr, "epollout_full test: %d failure(s)\n", failures);
    return 1;
  }
  puts("epollout_full test: PASS");
  return 0;
}
