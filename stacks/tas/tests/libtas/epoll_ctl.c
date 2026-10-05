/* Hardware-free control-path regression, linked against the real epoll.c.
 * FD lookup and migration are injected, not a TAS runtime certification. */
#include <assert.h>
#include <errno.h>
#include <stdio.h>
#include "../../lib/sockets/internal.h"
#include <tas_sockets.h>

#define EPFD 10
#define SOCKFD 11
#define LINUXFD 12

static struct epoll ep;
static struct socket sock, replacement;
static struct socket *fd_sock = &sock;
static int moves, move_error, fail_alloc, linux_error, replace_during_move;
static uint64_t replacement_id;

void *__real_calloc(size_t n, size_t size);
void *__wrap_calloc(size_t n, size_t size)
{
  if (fail_alloc)
    return NULL;
  return __real_calloc(n, size);
}

int flextcp_fd_elookup(int fd, struct epoll **p)
{
  if (fd != EPFD)
    return -1;
  assert(ep.sp_lock == 0);
  epoll_lock(&ep);
  *p = &ep;
  return 0;
}

int flextcp_fd_slookup(int fd, struct socket **p)
{
  if (fd != SOCKFD)
    return -1;
  assert(fd_sock->sp_lock == 0);
  socket_lock(fd_sock);
  *p = fd_sock;
  return 0;
}

void flextcp_fd_erelease(int fd, struct epoll *p)
{
  assert(fd == EPFD && p == &ep && ep.sp_lock != 0);
  epoll_unlock(p);
}

void flextcp_fd_srelease(int fd, struct socket *p)
{
  assert(fd == SOCKFD && p == fd_sock && p->sp_lock != 0);
  socket_unlock(p);
}

int tas_libc_epoll_ctl(int epfd, int op, int fd, struct epoll_event *event)
{
  (void) op;
  (void) event;
  assert(epfd == EPFD && fd == LINUXFD);
  errno = linux_error;
  return linux_error ? -1 : 0;
}

int tas_move_conn(int fd)
{
  assert(fd == SOCKFD && ep.sp_lock == 0 && fd_sock->sp_lock == 0);
  assert(fd_sock->type == SOCK_CONNECTION);
  assert(fd_sock->data.connection.status == SOC_CONNECTED);
  assert(ep.num_tas == 1 && fd_sock->eps != NULL);
  moves++;
  if (replace_during_move) {
    struct epoll_event event = {.events = EPOLLIN, .data.u64 = 456};
    uint64_t old_id = fd_sock->eps->registration_id;
    int error = move_error;
    int replace_object = replace_during_move == 2;
    replace_during_move = 0;
    assert(tas_epoll_ctl(EPFD, EPOLL_CTL_DEL, fd, NULL) == 0);
    if (replace_object) {
      fd_sock = &replacement;
      fd_sock->type = SOCK_CONNECTION;
      fd_sock->data.connection.status = SOC_CONNECTED;
    }
    move_error = 0;
    assert(tas_epoll_ctl(EPFD, EPOLL_CTL_ADD, fd, &event) == 0);
    replacement_id = fd_sock->eps->registration_id;
    assert(replacement_id > old_id);
    move_error = error;
  }
  /* Model a polled callback changing the binding from inactive to active. */
  if (move_error == EIO)
    flextcp_epoll_set(fd_sock, EPOLLIN);
  errno = move_error;
  return move_error ? -1 : 0;
}

static void ctl(int op, int error)
{
  struct epoll_event event = {.events = EPOLLIN, .data.u64 = 123};
  errno = 0;
  assert(tas_epoll_ctl(EPFD, op, SOCKFD,
      op == EPOLL_CTL_DEL ? NULL : &event) == (error ? -1 : 0));
  if (error)
    assert(errno == error);
  assert(ep.sp_lock == 0 && fd_sock->sp_lock == 0);
}

static void empty(void)
{
  assert(ep.num_tas == 0 && ep.num_active == 0);
  assert(ep.inactive == NULL && ep.active_first == NULL);
  assert(ep.active_last == NULL && sock.eps == NULL);
  assert(replacement.eps == NULL);
}

int main(void)
{
  struct epoll_event event = {.events = EPOLLONESHOT};
  sock.type = SOCK_CONNECTION;
  sock.data.connection.status = SOC_CONNECTED;

  ctl(EPOLL_CTL_DEL, ENOENT);
  ctl(EPOLL_CTL_MOD, ENOENT);
  ctl(-1, EINVAL);
  assert(tas_epoll_ctl(EPFD, EPOLL_CTL_ADD, SOCKFD, &event) == -1);
  assert(errno == EINVAL);
  fail_alloc = 1;
  ctl(EPOLL_CTL_ADD, ENOMEM);
  fail_alloc = 0;
  empty();
  assert(moves == 0);

  ctl(EPOLL_CTL_ADD, 0);
  assert(ep.num_tas == 1 && ep.inactive == sock.eps && moves == 1);
  assert(sock.eps->data.u64 == 123);
  ctl(EPOLL_CTL_ADD, EEXIST);
  assert(ep.num_tas == 1 && moves == 1);
  ctl(EPOLL_CTL_MOD, 0);
  ctl(EPOLL_CTL_DEL, 0);
  ctl(EPOLL_CTL_DEL, ENOENT);
  empty();
  assert(moves == 1);

  /* Both inactive and callback-activated registrations must roll back. */
  move_error = EBUSY;
  ctl(EPOLL_CTL_ADD, EBUSY);
  empty();
  move_error = EIO;
  ctl(EPOLL_CTL_ADD, EIO);
  empty();
  assert(moves == 3);
  move_error = 0;
  ctl(EPOLL_CTL_ADD, 0);
  assert(ep.num_tas == 1 && ep.num_active == 1 && moves == 4);
  ctl(EPOLL_CTL_DEL, 0);
  empty();

  /* Non-connected sockets remain registerable and must not migrate. */
  move_error = ENOTCONN;
  sock.type = SOCK_LISTENER;
  ctl(EPOLL_CTL_ADD, 0);
  ctl(EPOLL_CTL_MOD, 0);
  ctl(EPOLL_CTL_DEL, 0);
  sock.type = SOCK_SOCKET;
  ctl(EPOLL_CTL_ADD, 0);
  ctl(EPOLL_CTL_DEL, 0);
  sock.type = SOCK_CONNECTION;
  for (int status = SOC_CONNECTING; status <= SOC_CLOSED; status++) {
    if (status == SOC_CONNECTED)
      continue;
    sock.data.connection.status = status;
    ctl(EPOLL_CTL_ADD, 0);
    ctl(EPOLL_CTL_DEL, 0);
  }
  empty();
  assert(moves == 4);

  event.events = EPOLLIN;
  assert(tas_epoll_ctl(EPFD, EPOLL_CTL_ADD, LINUXFD, &event) == 0);
  assert(ep.num_linux == 1);
  linux_error = EEXIST;
  assert(tas_epoll_ctl(EPFD, EPOLL_CTL_ADD, LINUXFD, &event) == -1);
  assert(errno == EEXIST && ep.num_linux == 1);
  linux_error = 0;
  assert(tas_epoll_ctl(EPFD, EPOLL_CTL_DEL, LINUXFD, NULL) == 0);
  assert(ep.num_linux == 0 && moves == 4);
  assert(tas_epoll_ctl(-1, EPOLL_CTL_ADD, SOCKFD, &event) == -1);
  assert(errno == EBADF);
  empty();
  /* An unsuccessful outer ADD must not delete a newer binding, whether
   * the fd still names the same socket or has been reused for another one. */
  sock.data.connection.status = SOC_CONNECTED;
  move_error = EBUSY;
  for (int mode = 1; mode <= 2; mode++) {
    replace_during_move = mode;
    ctl(EPOLL_CTL_ADD, EBUSY);
    assert(ep.num_tas == 1 && fd_sock->eps != NULL);
    assert(fd_sock->eps->registration_id == replacement_id);
    assert(fd_sock->eps->data.u64 == 456);
    if (mode == 1) {
      assert(fd_sock == &sock && ep.num_active == 1);
      assert(ep.active_first == sock.eps && ep.active_last == sock.eps);
      assert(ep.inactive == NULL);
    } else {
      assert(fd_sock == &replacement && sock.eps == NULL);
      assert(ep.num_active == 0 && ep.inactive == replacement.eps);
      assert(ep.active_first == NULL && ep.active_last == NULL);
    }
    ctl(EPOLL_CTL_DEL, 0);
    empty();
  }
  assert(moves == 8);
  puts("epoll_ctl regression: PASS");
  return 0;
}
