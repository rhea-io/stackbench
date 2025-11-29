# Socket MUX

It's a wrapper library to help port applications on several userspace network stacks published on recent acadamic conferences. Currently it supports IX, mTCP, TAS and Linux, and implements basic I/O (e.g, `listen`, `accept`, `connect`, `read`, `write`) and epoll-based I/O multiplexing (e.g, `epoll_wait`) APIs.

As userspace stacks have diverse coverage for Linux (POSIX) socket APIs, we support two policies when handling missing functions calls of certain backends:

* `Abort`: returns a error return value (usually -1) and sets `errno` to `ENOTSUP`, application need to handle failures.
* `Lie`: do nothing and returns a successful return value (usually 0), application may or may not work as expected.

## API Support Matrix

|Operations | Linux | IX | TAS | mTCP |
|:---:|:---:|:---:|:---:|:---:|
| `read` | ✅ | ✅ | ✅ | ✅ |
| `write` | ✅ | ✅ | ✅ | ✅ |
| `shutdown` | ✅ | | | ❌ |
| Non-blocking Read/Write | ✅ | ✅ | ✅ | ✅ |
| `getsockopt` | ✅ | | | ⚠️ |
