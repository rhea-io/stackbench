/* Offline return-slot fixture, not a live socket engine. Compile the actual
 * wrapper with native kernel headers; section GC drops unrelated syscalls.
 * kern_fcntl below models kern_descrip.c: getters/dup write td_retval[0],
 * successful setters leave it untouched. No ff_init, EAL, or NIC access. */
#include "../lib/ff_syscall_wrapper.c"

static struct thread fixture_thread;
__thread struct thread *pcurthread = &fixture_thread;
static int file_flags = O_RDWR;
static int descriptor_flags;

int
kern_fcntl(struct thread *td, int fd, int cmd, intptr_t arg)
{
    if (fd != 42)
        return EBADF;
    switch (cmd) {
    case F_GETFL:
        td->td_retval[0] = file_flags;
        break;
    case F_SETFL:
        file_flags = (file_flags & O_ACCMODE) | (arg & ~O_ACCMODE);
        break;
    case F_GETFD:
        td->td_retval[0] = descriptor_flags;
        break;
    case F_SETFD:
        descriptor_flags = arg & FD_CLOEXEC;
        break;
    case F_DUPFD:
        td->td_retval[0] = arg;
        break;
    default:
        return EINVAL;
    }
    return 0;
}
