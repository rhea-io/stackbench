#include <assert.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
#include <sys/eventfd.h>
#include <ix/atomic.h>
#include <ix/types.h>

#include "internal.h"
#include "ix/bitmap.h"
#include "log.h"

struct ix_file_handle* fds = NULL;
// static DEFINE_BITMAP(fds_bitmap[MAX_CORES], CORE_MAX_SOCKS) = {};
unsigned long *fds_bitmap[MAX_CORES] = {};

/* A free descriptor of the calling CPU. A full table fails with EMFILE and
 * changes no slot or bitmap word: -1 plus the CPU's base would be the last
 * descriptor of the CPU before it. */
int alloc_fd() {
    int fd = bitmap_search(fds_bitmap[coreid], CORE_MAX_SOCKS, NULL);

    if (fd < 0) {
        errno = EMFILE;
        return -1;
    }
    bitmap_set(fds_bitmap[coreid], fd);
    return fd + coreid * CORE_MAX_SOCKS;
}

int free_fd(int fd) {
    bitmap_clear(fds_bitmap[coreid], fd % CORE_MAX_SOCKS);
    return 0;
}

int ix_es_alloc(struct epoll_socket** epoll_socket) {
    struct epoll_socket* es;

    if ((es = allocate_epoll_socket()) == NULL) {
        errno = ENOMEM;
        return -1;
    }

    *epoll_socket = es;
    return 0;
}

int ix_socket_alloc(struct socket** socket) {
    struct socket* s;
    int fd;

    if ((s = allocate_socket()) == NULL) {
        errno = ENOMEM;
        return -1;
    }

    if ((fd = alloc_fd()) < 0) {
        free_socket(s);
        return -1;
    }

    assert(fd < MAX_SOCKS);

#if defined(SOCK_LOCK)
    spin_lock(&fds[fd].lock);
#endif
    mb();

    spin_lock_init(&s->lock);
    socket_lock(s);

    if (fds[fd].type != FD_UNUSED) {
        log_err("fd %d is not free!, abort");
        exit(-1);
    }

    fds[fd].data.s = s;
    fds[fd].type = FD_SOCKET;
    fds[fd].owner = coreid;
    *socket = s;

#if defined(SOCK_LOCK)
    spin_unlock(&fds[fd].lock);
#endif
    return fd;
}

int ix_fd_slookup(int fd, struct socket** socket, bool released) {
    struct socket *s;
    int ret = 0;

    if (fd < 0 || fd >= MAX_SOCKS) {
        errno = EBADF;
        return -1;
    }

#if defined(SOCK_LOCK)
    spin_lock(&fds[fd].lock);
#endif

    if ((!released && fds[fd].type != FD_SOCKET) || (released && ((fds[fd].type != FD_RELEASED) && (fds[fd].type != FD_SOCKET)))) {
        errno = EBADF;
        ret = -1;
        log_debug("invalid fd %d, type: %x\n", fd, fds[fd].type);
        goto out;
    }

    s = fds[fd].data.s;
    socket_lock(s);
    *socket = s;

out:
#if defined(SOCK_LOCK)
    spin_unlock(&fds[fd].lock);
#endif
    return ret;
}

int ix_epoll_alloc(struct epoll** epoll) {
    struct epoll* e;
    int fd;

    if ((e = allocate_epoll()) == NULL) {
        errno = ENOMEM;
        return -1;
    }

    if ((fd = alloc_fd()) < 0) {
        free_epoll(e);
        return -1;
    }
    assert(fd < MAX_SOCKS);

    if (fds[fd].type != FD_UNUSED) {
        log_err("fd %d is not free!, abort");
        exit(-1);
    }

    // This fd has not been exposed to outside world yet. But still
    // lock it to prevent user uses a invalid fd.
#if defined(SOCK_LOCK)
    spin_lock(&fds[fd].lock);
#endif
    mb();

    epoll_lock(e);
    fds[fd].type = FD_EPOLL;
    fds[fd].data.e = e;
    fds[fd].owner = coreid;

    *epoll = e;

#if defined(SOCK_LOCK)
    spin_unlock(&fds[fd].lock);
#endif
    return fd;
}

int ix_fd_elookup(int fd, struct epoll** epoll) {
    int ret = 0;
    struct epoll* e;

    if (fd < 0 || fd >= MAX_SOCKS) {
        errno = EBADF;
        return -1;
    }

#if defined(SOCK_LOCK)
    spin_lock(&fds[fd].lock);
#endif

    if (fds[fd].type != FD_EPOLL) {
        errno = EBADF;
        ret = -1;
        goto out;
    }

    e = fds[fd].data.e;
    epoll_lock(e);
    *epoll = e;

out:
#if defined(SOCK_LOCK)
    spin_unlock(&fds[fd].lock);
#endif
    return ret;
}

void ix_fd_srelease(struct socket* s) {
    socket_unlock(s);
}

void ix_fd_erelease(struct epoll* e) {
    epoll_unlock(e);
}

int ix_fd_remove(int fd) {
    if (fds[fd].owner != coreid) {
        log_err("try to close a fd (%d) that belong to the core %d\n!", fd, fds[fd].owner);
        return -1;
    }

    fds[fd].type = FD_UNUSED;
    fds[fd].data.s = NULL;
    fds[fd].owner = -1;

    // mb();

    // retun this descriptor back to OS.
    free_fd(fd);
    return 0;
}

/** For sock free, we must hold both file descriptor lock and sock lock to prevent race condition. So we cannot use `ix_fd_slookup` or `ix_fd_elookup`.
*   Thread  A                  Thread  B
*    lock fd
*    lock sock
*    release fd
*                                lock fd
*                                lock sock (blocked)
*    free sock
*                                BUG
*/
int ix_fd_close(int fd) {
    struct socket* s;
    struct epoll* e;
    int ret = 0, no_release = 0;

    if (fd < 0 || fd >= MAX_SOCKS) {
        errno = EBADF;
        return -1;
    }

#if defined(SOCK_LOCK)
    spin_lock(&fds[fd].lock);
#endif


    switch(fds[fd].type) {
    case FD_SOCKET:
        s = fds[fd].data.s;
        socket_lock(s);
        no_release = ix_sock_close(s);
        break;
    case FD_EPOLL:
        e = fds[fd].data.e;
        epoll_lock(e);
        ix_epoll_close(e);
        break;
    default:
        log_warn("try to call ix_close for a non-ix socket %d, type: %d.\n", fd, fds[fd].type);
        errno = EBADF;
        ret = -1;
        goto out;
    }

    if (no_release) {
        fds[fd].type = FD_RELEASED;
    } else {
        if (ix_fd_remove(fd)) {
            log_err("fail to close fd from ix_fd_close\n");
        }
    }

out:
#if defined(SOCK_LOCK)
    spin_unlock(&fds[fd].lock);
#endif
    return ret;
}
