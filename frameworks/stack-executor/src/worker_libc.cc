/* Worker-executable link wrappers, not a pthread/TLS shim. Guard the entire
 * library call, including allocator calls internal to libc/libstdc++. Native
 * control threads never touch GS. Nothing here may call a parking backend API.
 * Ordinary new/delete wrappers are required: --wrap=malloc alone does NOT
 * intercept allocation inside the dynamically linked C++ runtime. */
#include "stack_exec.h"
#include <cstdlib>
#include <cstdio>
#include <cstdarg>
#include <cstring>
#include <ctime>
#include <netdb.h>

#ifdef STACK_EXEC_WORKER_ERRNO
extern "C" int *__real___errno_location(void);
class worker_libc_guard {
    // Construct first, destroy last: both errno transfers must be pinned.
    stack_worker_guard critical_;
    int *logical_;
    int *native_;
public:
    worker_libc_guard() : logical_(stack_worker_errno_location()),
                          native_(__real___errno_location()) {
        if (logical_) *native_ = *logical_;
    }
    ~worker_libc_guard() { if (logical_) *logical_ = *native_; }
};
extern "C" int *__wrap___errno_location(void)
{
    stack_worker_guard guard;
    int *slot = stack_worker_errno_location();
    return slot ? slot : __real___errno_location();
}
#else
using worker_libc_guard = stack_worker_guard;
#endif

#define WRAP(ret, name, args, call) \
    extern "C" ret __real_##name args; \
    extern "C" ret __wrap_##name args { worker_libc_guard guard; return __real_##name call; }
WRAP(void*, malloc, (size_t n), (n))
WRAP(void*, calloc, (size_t n, size_t s), (n, s))
WRAP(void*, realloc, (void* p, size_t n), (p, n))
WRAP(void, free, (void* p), (p))
WRAP(char*, strdup, (const char* s), (s))
WRAP(FILE*, fopen, (const char* p, const char* m), (p, m))
WRAP(int, fclose, (FILE* f), (f))
WRAP(int, getaddrinfo, (const char* n, const char* s, const struct addrinfo* h, struct addrinfo** r), (n, s, h, r))
WRAP(void, freeaddrinfo, (struct addrinfo* a), (a))
WRAP(int, posix_memalign, (void** p, size_t a, size_t n), (p, a, n))
WRAP(void*, _Znwm, (size_t n), (n))
WRAP(void*, _Znam, (size_t n), (n))
WRAP(void, _ZdlPv, (void* p), (p))
WRAP(void, _ZdaPv, (void* p), (p))
WRAP(void, _ZdlPvm, (void* p, size_t n), (p, n))
WRAP(void, _ZdaPvm, (void* p, size_t n), (p, n))
WRAP(int, fflush, (FILE* f), (f))
WRAP(int, puts, (const char* s), (s))
WRAP(int, fputs, (const char* s, FILE* f), (s, f))
WRAP(size_t, fwrite, (const void* p, size_t s, size_t n, FILE* f), (p, s, n, f))
WRAP(int, fputc, (int c, FILE* f), (c, f))
WRAP(int, putchar, (int c), (c))
WRAP(void, perror, (const char* s), (s))
WRAP(double, strtod, (const char* s, char** e), (s, e))
WRAP(long, strtol, (const char* s, char** e, int b), (s, e, b))
WRAP(long long, strtoll, (const char* s, char** e, int b), (s, e, b))
WRAP(unsigned long, strtoul, (const char* s, char** e, int b), (s, e, b))
WRAP(unsigned long long, strtoull, (const char* s, char** e, int b), (s, e, b))
WRAP(int, vfprintf, (FILE* s, const char* f, va_list a), (s, f, a))
WRAP(int, vprintf, (const char* f, va_list a), (f, a))
WRAP(int, vsnprintf, (char* s, size_t n, const char* f, va_list a), (s, n, f, a))
WRAP(int, vsprintf, (char* s, const char* f, va_list a), (s, f, a))

// Do not nest errno bridges around the v-form: call libc directly once.
#ifdef STACK_EXEC_WORKER_ERRNO
#define VFORM(name) __real_##name
#else
#define VFORM(name) name
#endif

#define VARIADIC(name, args, last, call) \
    extern "C" int __wrap_##name args { \
        worker_libc_guard guard; va_list a; va_start(a, last); \
        int r = call; va_end(a); return r; \
    }
VARIADIC(printf, (const char* f, ...), f, VFORM(vprintf)(f, a))
VARIADIC(fprintf, (FILE* s, const char* f, ...), f, VFORM(vfprintf)(s, f, a))
VARIADIC(sprintf, (char* s, const char* f, ...), f, VFORM(vsprintf)(s, f, a))
VARIADIC(snprintf, (char* s, size_t n, const char* f, ...), f, VFORM(vsnprintf)(s, n, f, a))

// GCC/glibc can redirect calls even with -fno-builtin (fortify and C23).
WRAP(long, __isoc23_strtol, (const char* s, char** e, int b), (s, e, b))
WRAP(long long, __isoc23_strtoll, (const char* s, char** e, int b), (s, e, b))
WRAP(unsigned long, __isoc23_strtoul, (const char* s, char** e, int b), (s, e, b))
WRAP(unsigned long long, __isoc23_strtoull, (const char* s, char** e, int b), (s, e, b))
WRAP(int, __vsnprintf_chk, (char* s, size_t n, int flag, size_t size, const char* f, va_list a), (s, n, flag, size, f, a))
WRAP(int, __vsprintf_chk, (char* s, int flag, size_t size, const char* f, va_list a), (s, flag, size, f, a))
WRAP(int, __vfprintf_chk, (FILE* s, int flag, const char* f, va_list a), (s, flag, f, a))
VARIADIC(__printf_chk, (int flag, const char* f, ...), f, __real___vfprintf_chk(stdout, flag, f, a))
VARIADIC(__fprintf_chk, (FILE* s, int flag, const char* f, ...), f, __real___vfprintf_chk(s, flag, f, a))
VARIADIC(__sprintf_chk, (char* s, int flag, size_t size, const char* f, ...), f, __real___vsprintf_chk(s, flag, size, f, a))
VARIADIC(__snprintf_chk, (char* s, size_t n, int flag, size_t size, const char* f, ...), f, __real___vsnprintf_chk(s, n, flag, size, f, a))

#ifdef STACK_EXEC_WORKER_ERRNO
#include <cerrno>
#include <fcntl.h>
#include <unistd.h>
#include <sys/epoll.h>
#include <sys/file.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/uio.h>
#include <sys/ioctl.h>
#include <dirent.h>
#include <linux/fs.h>
#include <linux/sockios.h>
#include <linux/vfio.h>
#if defined(USE_CALADAN)
#include <base/compiler.h>
#define __user
#include <ksched/ksched.h>
#undef __user
#endif

/* Native descriptors ONLY, never backend dispatch. The opt-in profile requires
 * nonblocking sockets/control fds, epoll timeout 0, and local control files.
 * No poll/select/sleep, TLS socket, NBD, or blocking-lock support is enabled.
 * ioctl supports only the pointer/no-argument commands inventoried below;
 * unknown commands fail with ENOTSUP rather than guessing a variadic type.
 * Inventory: installed SPDK 23.05 nvmf_tgt_userspace + worker patch 0008,
 * lib/jsonrpc, lib/rpc, lib/event and lib/util native control paths. */
WRAP(ssize_t, read, (int fd, void *p, size_t n), (fd, p, n))
WRAP(ssize_t, write, (int fd, const void *p, size_t n), (fd, p, n))
WRAP(ssize_t, readv, (int fd, const struct iovec *v, int n), (fd, v, n))
WRAP(ssize_t, writev, (int fd, const struct iovec *v, int n), (fd, v, n))
WRAP(ssize_t, recv, (int fd, void *p, size_t n, int flags), (fd, p, n, flags))
WRAP(ssize_t, send, (int fd, const void *p, size_t n, int flags), (fd, p, n, flags))
WRAP(ssize_t, recvmsg, (int fd, struct msghdr *m, int flags), (fd, m, flags))
WRAP(ssize_t, sendmsg, (int fd, const struct msghdr *m, int flags), (fd, m, flags))
WRAP(int, accept, (int fd, struct sockaddr *a, socklen_t *n), (fd, a, n))
WRAP(int, accept4, (int fd, struct sockaddr *a, socklen_t *n, int flags), (fd, a, n, flags))
WRAP(int, socket, (int domain, int type, int protocol), (domain, type, protocol))
WRAP(int, bind, (int fd, const struct sockaddr *a, socklen_t n), (fd, a, n))
WRAP(int, connect, (int fd, const struct sockaddr *a, socklen_t n), (fd, a, n))
WRAP(int, listen, (int fd, int n), (fd, n))
WRAP(int, getpeername, (int fd, struct sockaddr *a, socklen_t *n), (fd, a, n))
WRAP(int, getsockname, (int fd, struct sockaddr *a, socklen_t *n), (fd, a, n))
WRAP(int, getsockopt, (int fd, int level, int opt, void *p, socklen_t *n), (fd, level, opt, p, n))
WRAP(int, setsockopt, (int fd, int level, int opt, const void *p, socklen_t n), (fd, level, opt, p, n))
WRAP(int, socketpair, (int domain, int type, int protocol, int *fds), (domain, type, protocol, fds))
WRAP(int, close, (int fd), (fd))
WRAP(int, epoll_create, (int n), (n))
WRAP(int, epoll_create1, (int flags), (flags))
WRAP(int, epoll_ctl, (int fd, int op, int target, struct epoll_event *ev), (fd, op, target, ev))
WRAP(int, epoll_wait, (int fd, struct epoll_event *ev, int n, int timeout), (fd, ev, n, timeout))
WRAP(int, access, (const char *p, int mode), (p, mode))
WRAP(DIR*, opendir, (const char *p), (p))
WRAP(struct dirent*, readdir, (DIR *d), (d))
WRAP(int, closedir, (DIR *d), (d))
WRAP(ssize_t, readlink, (const char *p, char *buf, size_t n), (p, buf, n))
WRAP(int, unlink, (const char *p), (p))
WRAP(int, flock, (int fd, int op), (fd, op))
WRAP(int, ftruncate, (int fd, off_t n), (fd, n))
WRAP(off_t, lseek, (int fd, off_t n, int whence), (fd, n, whence))
WRAP(int, stat, (const char *p, struct stat *s), (p, s))
WRAP(int, fstat, (int fd, struct stat *s), (fd, s))
WRAP(void*, mmap, (void *p, size_t n, int prot, int flags, int fd, off_t off), (p, n, prot, flags, fd, off))
WRAP(int, munmap, (void *p, size_t n), (p, n))
WRAP(size_t, fread, (void *p, size_t s, size_t n, FILE *f), (p, s, n, f))
WRAP(char*, fgets, (char *p, int n, FILE *f), (p, n, f))
WRAP(void*, aligned_alloc, (size_t a, size_t n), (a, n))
WRAP(void*, reallocarray, (void *p, size_t n, size_t s), (p, n, s))
WRAP(char*, strndup, (const char *p, size_t n), (p, n))
WRAP(int, __open_2, (const char *p, int flags), (p, flags))
WRAP(ssize_t, __read_chk, (int fd, void *p, size_t n, size_t size), (fd, p, n, size))
WRAP(size_t, __fread_chk, (void *p, size_t size, size_t s, size_t n, FILE *f), (p, size, s, n, f))

extern "C" int __real_open(const char *, int, ...);
extern "C" int __wrap_open(const char *p, int flags, ...)
{
    worker_libc_guard guard;
    if ((flags & O_CREAT) || (flags & O_TMPFILE) == O_TMPFILE) {
        va_list a; va_start(a, flags);
        mode_t mode = va_arg(a, mode_t);
        va_end(a);
        return __real_open(p, flags, mode);
    }
    return __real_open(p, flags);
}

extern "C" int __real_fcntl(int, int, ...);
extern "C" int __wrap_fcntl(int fd, int cmd, ...)
{
    worker_libc_guard guard;
    // Enumerate argument types, never fetch a nonexistent third argument.
    switch (cmd) {
    case F_DUPFD: case F_DUPFD_CLOEXEC: case F_SETFD: case F_SETFL:
    case F_SETOWN: case F_SETSIG: case F_SETLEASE: case F_NOTIFY:
    case F_SETPIPE_SZ: case F_ADD_SEALS: {
        va_list a; va_start(a, cmd); int arg = va_arg(a, int); va_end(a);
        return __real_fcntl(fd, cmd, arg);
    }
    case F_GETLK: case F_SETLK:
    case F_OFD_GETLK: case F_OFD_SETLK: {
        va_list a; va_start(a, cmd);
        struct flock *arg = va_arg(a, struct flock *); va_end(a);
        return __real_fcntl(fd, cmd, arg);
    }
    case F_GETOWN_EX: case F_SETOWN_EX: {
        va_list a; va_start(a, cmd);
        struct f_owner_ex *arg = va_arg(a, struct f_owner_ex *); va_end(a);
        return __real_fcntl(fd, cmd, arg);
    }
    case F_GETFD: case F_GETFL: case F_GETOWN: case F_GETSIG:
    case F_GETLEASE: case F_GETPIPE_SZ: case F_GET_SEALS:
        return __real_fcntl(fd, cmd);
    case F_SETLKW: case F_OFD_SETLKW:
        *__real___errno_location() = ENOTSUP;
        return -1;
    default:
        // Unknown commands cannot safely be forwarded as a guessed va_arg.
        *__real___errno_location() = EINVAL;
        return -1;
    }
}
extern "C" int __real_ioctl(int, unsigned long, ...);
extern "C" int __wrap_ioctl(int fd, unsigned long request, ...)
{
    worker_libc_guard guard;
    switch (request) {
    case FIOCLEX: case FIONCLEX:
#if defined(USE_CALADAN)
    case KSCHED_IOC_GET_USER_API_VER:
#endif
        return __real_ioctl(fd, request);
#if defined(USE_CALADAN)
    case KSCHED_IOC_UINTR_SETUP_USER: {
        va_list a; va_start(a, request);
        auto handler = va_arg(a, void (*)(void)); va_end(a);
        return __real_ioctl(fd, request, handler);
    }
#endif
    case FIONBIO: case FIONREAD: case SIOCGIFFLAGS:
    case BLKGETSIZE64: case BLKSSZGET:
    case VFIO_IOMMU_MAP_DMA: case VFIO_IOMMU_UNMAP_DMA: {
        va_list a; va_start(a, request);
        void *arg = va_arg(a, void *); va_end(a);
        return __real_ioctl(fd, request, arg);
    }
    default:
        // Includes blocking NBD_DO_IT and untyped device-specific commands.
        *__real___errno_location() = ENOTSUP;
        return -1;
    }
}

#endif
