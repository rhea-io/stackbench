# Socket MUX

A wrapper library to help port applications on several userspace network stacks published in recent academic conferences. Currently it supports IX, mTCP, TAS and Linux, and implements basic I/O (e.g., `listen`, `accept`, `connect`, `read`, `write`) and epoll-based I/O multiplexing (e.g., `epoll_wait`) APIs.

As userspace stacks have diverse coverage for Linux (POSIX) socket APIs, we support two policies when handling missing function calls of certain backends:

* `Abort`: returns an error return value (usually -1) and sets `errno` to `ENOTSUP`, application needs to handle failures.
* `Lie`: do nothing and returns a successful return value (usually 0), application may or may not work as expected.

## API Support Matrix

| Operation       | IX | mTCP | TAS |
|-----------------|:--:|:----:|:---:|
| `socket`        | ✅ | ✅   | ✅  |
| `bind`          | ✅ | ✅   | ✅  |
| `listen`        | ✅ | ✅   | ✅  |
| `accept`        | ✅ | ✅   | ✅  |
| `connect`       | ✅ | ✅   | ✅  |
| `close`         | ✅ | ✅   | ✅  |
| `shutdown`      | ⚠️ | ❌   | ✅  |
| `read`          | ✅ | ✅   | ✅  |
| `readv`         | ✅ | ✅   | ✅  |
| `recv`          | ✅ | ✅   | ✅  |
| `recvfrom`      | ✅ | ❌   | ✅  |
| `recvmsg`       | ✅ | ❌   | ✅  |
| `write`         | ✅ | ✅   | ✅  |
| `writev`        | ✅ | ✅   | ✅  |
| `send`          | ✅ | ✅   | ✅  |
| `sendto`        | ✅ | ❌   | ✅  |
| `sendmsg`       | ✅ | ⚠️   | ✅  |
| `fcntl`         | ✅ | ⚠️   | ✅  |
| `getsockopt`    | ✅ | ⚠️   | ✅  |
| `setsockopt`    | ✅ | ✅   | ✅  |
| `getsockname`   | ✅ | ✅   | ✅  |
| `getpeername`   | ✅ | ✅   | ✅  |
| `epoll_create`  | ✅ | ✅   | ✅  |
| `epoll_create1` | ⚠️ | ✅   | ✅  |
| `epoll_ctl`     | ✅ | ✅   | ✅  |
| `epoll_wait`    | ✅ | ✅   | ✅  |

**Legend:**
- ✅ Fully supported
- ⚠️ Partial support (limited flags/options)
- ❌ Not supported (returns `ENOTSUP`)
