/* SPDX-License-Identifier: MIT */
/* Copyright (c) 2025-2026 Minhu Wang */

/* Hardware-free test for uxsocket_accept()/uxsocket_receive() initialization
 * of struct application (app->req_rx, need_reg_ctx_done, etc.) when malloc
 * returns non-zeroed memory. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/eventfd.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

#ifndef NETSTACKBENCH_FIXED
/* Poisoned req_rx makes recvmsg fail in the original. Disable assertions as
 * in the package because uxsocket_receive checks the control buffer before rx < 0. */
#define NDEBUG
#endif
#include "../../tas/slow/appif.c"
#ifndef NETSTACKBENCH_FIXED
#undef NDEBUG
#include <assert.h>
#endif

struct configuration config;
struct flexnic_info *tas_info = NULL;
void *tas_shm = NULL;
struct dataplane_context **ctxs = NULL;
int kernel_notifyfd = -1;

static int poison_malloc = 0;

void *__real_malloc(size_t sz);
void *__wrap_malloc(size_t sz)
{
  void *p = __real_malloc(sz);
  if (p != NULL && poison_malloc) {
    memset(p, 0x5a, sz);
  }
  return p;
}

void notify_slowpath_core(void) {}

static uint8_t shm_buf[65536];
static uintptr_t shm_bump = 0;

int packetmem_alloc(size_t length, uintptr_t *off,
    struct packetmem_handle **handle)
{
  if (shm_bump + length > sizeof(shm_buf)) {
    return -1;
  }
  *off = shm_bump;
  shm_bump += length;
  *handle = (struct packetmem_handle *)(uintptr_t)(*off + 1);
  return 0;
}

void packetmem_free(struct packetmem_handle *handle)
{
  (void)handle;
}

int nicif_appctx_add(uint16_t appid, uint32_t db, uint64_t *rxq_base,
    uint32_t rxq_len, uint64_t *txq_base, uint32_t txq_len, int evfd)
{
  (void)appid; (void)db; (void)rxq_base; (void)rxq_len;
  (void)txq_base; (void)txq_len; (void)evfd;
  return 0;
}

unsigned appif_ctx_poll(struct application *app, struct app_context *ctx)
{
  (void)app; (void)ctx;
  return 0;
}

int main(void)
{
  struct flexnic_info info;
  struct dataplane_context dp_ctx;
  struct dataplane_context *dp_ptrs[1] = { &dp_ctx };
  struct sockaddr_un sa;
  socklen_t sa_len;
  int cfd = -1, app_evfd = -1, ret = 1;
  struct app_doorbell db = { .id = 1, .next = NULL };
  struct application *app = NULL;
  uint8_t *p;

  memset(&info, 0, sizeof(info));
  memset(&dp_ctx, 0, sizeof(dp_ctx));
  memset(&config, 0, sizeof(config));
  info.cores_num = 1;
  tas_info = &info;
  tas_shm = shm_buf;
  ctxs = dp_ptrs;
  config.app_kin_len = 4096;
  config.app_kout_len = 4096;

  kernel_notifyfd = eventfd(0, EFD_NONBLOCK);
  dp_ctx.evfd = eventfd(0, EFD_NONBLOCK);
  app_evfd = eventfd(0, EFD_NONBLOCK);
  epfd = epoll_create1(0);
  if (kernel_notifyfd < 0 || dp_ctx.evfd < 0 || app_evfd < 0 || epfd < 0) {
    perror("eventfd/epoll_create1");
    return 2;
  }

  nbqueue_init(&ux_to_poll);
  nbqueue_init(&poll_to_ux);
  free_doorbells = &db;

  uxfd = socket(AF_UNIX, SOCK_STREAM, 0);
  if (uxfd < 0) {
    perror("socket");
    return 2;
  }

  memset(&sa, 0, sizeof(sa));
  sa.sun_family = AF_UNIX;
  snprintf(sa.sun_path + 1, sizeof(sa.sun_path) - 1,
      "tas_test_appif_init_%ld", (long)getpid());
  sa_len = (socklen_t)(offsetof(struct sockaddr_un, sun_path) + 1 +
      strlen(sa.sun_path + 1));
  if (bind(uxfd, (struct sockaddr *)&sa, sa_len) != 0 || listen(uxfd, 4) != 0) {
    perror("bind/listen");
    return 2;
  }

  cfd = socket(AF_UNIX, SOCK_STREAM, 0);
  if (cfd < 0 || connect(cfd, (struct sockaddr *)&sa, sa_len) != 0) {
    perror("connect");
    return 2;
  }

  /* Poison malloc() so uninitialized fields in struct application are non-zero. */
  poison_malloc = 1;
  uxsocket_accept();
  poison_malloc = 0;

  /* Drain the two fd-passing messages sent by uxsocket_accept(). */
  for (int i = 0; i < 2; i++) {
    uint8_t buf[16];
    union {
      char buf[CMSG_SPACE(sizeof(int) * 4)];
      struct cmsghdr align;
    } cu;
    struct iovec iov = { .iov_base = buf, .iov_len = sizeof(buf) };
    struct msghdr msg = {
      .msg_iov = &iov, .msg_iovlen = 1,
      .msg_control = cu.buf, .msg_controllen = sizeof(cu.buf),
    };
    if (recvmsg(cfd, &msg, 0) <= 0) {
      perror("client recvmsg");
      return 2;
    }
    for (struct cmsghdr *cm = CMSG_FIRSTHDR(&msg); cm != NULL;
         cm = CMSG_NXTHDR(&msg, cm)) {
      if (cm->cmsg_level == SOL_SOCKET && cm->cmsg_type == SCM_RIGHTS) {
        size_t nfds = (cm->cmsg_len - CMSG_LEN(0)) / sizeof(int);
        int *fds = (int *)CMSG_DATA(cm);
        for (size_t k = 0; k < nfds; k++) {
          close(fds[k]);
        }
      }
    }
  }

  p = nbqueue_deq(&ux_to_poll);
  if (p == NULL) {
    fprintf(stderr, "FAIL: uxsocket_accept did not enqueue application\n");
    goto out;
  }
  app = (struct application *)(p - offsetof(struct application, nqe));

  /* Send a valid context request with an eventfd to uxsocket_receive(). */
  {
    struct kernel_uxsock_request req = { .rxq_len = 4096, .txq_len = 4096 };
    union {
      char buf[CMSG_SPACE(sizeof(int))];
      struct cmsghdr align;
    } su;
    struct iovec iov = { .iov_base = &req, .iov_len = sizeof(req) };
    struct msghdr msg = {
      .msg_iov = &iov, .msg_iovlen = 1,
      .msg_control = su.buf, .msg_controllen = sizeof(su.buf),
    };
    memset(&su, 0, sizeof(su));
    struct cmsghdr *cm = CMSG_FIRSTHDR(&msg);
    cm->cmsg_level = SOL_SOCKET;
    cm->cmsg_type = SCM_RIGHTS;
    cm->cmsg_len = CMSG_LEN(sizeof(int));
    memcpy(CMSG_DATA(cm), &app_evfd, sizeof(int));
    if (sendmsg(cfd, &msg, 0) != (ssize_t)sizeof(req)) {
      perror("client sendmsg");
      return 2;
    }
  }

  size_t req_rx = app->req_rx;
  uxsocket_receive(app);

  if (app->closed || app->need_reg_ctx == NULL) {
    fprintf(stderr, "FAIL: TAS took no request from the application: it counted "
        "%zu bytes of it before the first had arrived (closed=%d)\n",
        req_rx, (int)app->closed);
    goto out;
  }

  printf("PASS: an application connects although malloc() returns used memory\n");
  ret = 0;

out:
  if (cfd >= 0) close(cfd);
  if (uxfd >= 0) close(uxfd);
  if (epfd >= 0) close(epfd);
  if (app_evfd >= 0) close(app_evfd);
  if (dp_ctx.evfd >= 0) close(dp_ctx.evfd);
  if (kernel_notifyfd >= 0) close(kernel_notifyfd);
  return ret;
}
