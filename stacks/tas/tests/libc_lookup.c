#define _GNU_SOURCE
#include <assert.h>
#include <dlfcn.h>
#include <fcntl.h>
#include <sys/eventfd.h>
#include <unistd.h>

#include "../lib/sockets/internal.h"

static unsigned int dlopen_calls;

/* Match executables that deliberately prohibit runtime library loading. */
void *dlopen(const char *filename, int flags)
{
  (void) filename;
  (void) flags;
  dlopen_calls++;
  return NULL;
}

int main(void)
{
  struct epoll_event event = { .events = EPOLLIN };
  struct epoll_event ready;
  struct pollfd pollfd;
  uint64_t value = 1;
  int epfd, fd, copy;

  epfd = tas_libc_epoll_create1(EPOLL_CLOEXEC);
  assert(epfd >= 0);
  fd = eventfd(0, EFD_CLOEXEC | EFD_NONBLOCK);
  assert(fd >= 0);
  event.data.fd = fd;
  assert(tas_libc_epoll_ctl(epfd, EPOLL_CTL_ADD, fd, &event) == 0);
  pollfd = (struct pollfd) { .fd = fd, .events = POLLIN };
  assert(tas_libc_poll(&pollfd, 1, 0) == 0);
  assert(tas_libc_epoll_wait(epfd, &ready, 1, 0) == 0);

  assert(write(fd, &value, sizeof(value)) == sizeof(value));
  assert(tas_libc_poll(&pollfd, 1, 0) == 1);
  assert(pollfd.revents == POLLIN);
  assert(tas_libc_epoll_wait(epfd, &ready, 1, 0) == 1);
  assert(ready.data.fd == fd && ready.events == EPOLLIN);

  copy = tas_libc_dup(fd);
  assert(copy >= 0);
  assert(tas_libc_dup2(fd, copy) == copy);
  assert(tas_libc_dup3(fd, copy, O_CLOEXEC) == copy);
  assert(fcntl(copy, F_GETFD) == FD_CLOEXEC);
  assert(tas_libc_close(copy) == 0);
  assert(tas_libc_epoll_ctl(epfd, EPOLL_CTL_DEL, fd, NULL) == 0);
  assert(tas_libc_close(fd) == 0);
  assert(tas_libc_close(epfd) == 0);
  assert(dlopen_calls == 0);
  return 0;
}
