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

## Experimental Caladan native green-worker backend

`BACKEND=caladan` exports a **notification** backend linked to `Caladan::runtime`.
This is not a drop-in application/H2O lifecycle and adds no benchmark variant.
Use one green thread per explicit application worker, not per connection.
The upstream scheduler and IAS may migrate tasks and change core allocations;
logical worker counts need not equal configured runtime kthread counts.

### Startup and lifetime

```c
char *args[] = {"--config", "/path/to/caladan.config"};
struct mux_initializer init = {.argc = 2, .argv = args};
if (mux_init(&init)) /* report errno */;
/* On main or an application-selected bootstrap pthread: */
if (mux_caladan_run(runtime_main, app_arg)) /* report errno */;
```

`mux_init` validates the exact two-argument syntax and copies the nonempty path
only; the runtime validates the config file during `mux_caladan_run`. Native
`runtime_init` does not return on success. Startup is one-shot and errors after
entering the runtime are terminal. There is no hidden network sidecar, native
worker attachment, physical pinning, or global pthread interposition. Unrelated
control/evaluation pthreads remain native.

`runtime_main` spawns one green thread per requested worker using `thread_spawn`,
then stays alive until those workers finish (for example with a waitgroup).
Inside each worker:

```c
struct caladan_thread_initializer worker = {.index = my_logical_index};
int ret = mux_thread_init(&worker);
if (ret) /* report -ret (positive error number) */;
/* Application event loop. */
if (mux_caladan_worker_fini()) /* report mux_errno() */;
```

Logical indices must be application-unique and fit `int`. The adapter reserves
Caladan's sole `get_uthread_specific`/`set_uthread_specific` slot and rejects a
nonempty slot with `EBUSY`; do not replace it or link the full shim that also uses
it. Worker cleanup closes all owned handles before freeing the context. Handles
and indices follow the green task across kthreads. Outside an initialized green
worker, socket operations fail safely with `EPERM`, without accessing GS on
native pthreads. The only pthread-local adapter state is runtime membership.

Caladan `mux_thread_init` returns zero or **negative errno** because its worker
context may not exist, including on allocation failure. Do not inspect libc
`errno` for this call. Once initialized, failed socket calls return `-1`; read
**`mux_errno()`**, whose last error follows the logical worker across yields and
migration. Native libc `errno` belongs to the kthread and is only best-effort:
another green task may overwrite it. Successful calls do not clear the saved
error. Before worker initialization (and after cleanup), `mux_errno()` falls back
to libc `errno` and is **not** a green-task error channel. Native bootstrap
`mux_init`/`mux_caladan_run` retain `-1`/libc-errno errors. Other backends' inline
`mux_errno()` simply reads libc `errno`.

`mux_caladan_in_runtime()` safely reports whether the caller is a running
Caladan green task, without reading GS on unrelated native pthreads. It does not
imply that `mux_thread_init` has succeeded. Applications may use it for narrow
libc-allocation preemption guards, not to disable preemption around blocking I/O.

The packaged runtime must reject conflicting `runtime_set_initializers` hooks
with `EBUSY`; the adapter installs its membership hook before runtime startup.
Do not install or replace hooks independently. It also requires the runtime
`poll_wait` consumed-trigger reset fix. No scheduler/core-allocation patch is
needed. `mux_fini` returns `ENOTSUP`; process runtime teardown is not supported.

`mux_sync` yields once and returns zero. Every valid `mux_epoll_wait` yields once
for internal progress, even with always-ready sockets. Timeout zero scans but
never parks; `-1` parks until readiness; positive milliseconds park using native
timers. A persistently armed worker trigger prevents snapshot-to-park lost wakes.
Expired/cancelled timer callbacks are joined before returning. Socket I/O remains
nonblocking; native TCP close can cooperatively wait. Do not use native blocking
calls or hold native locks across a yield/wait inside a green worker.

### Supported subset and explicit limitations

- IPv4 TCP only: `AF_INET`, `SOCK_STREAM` (optionally `SOCK_NONBLOCK` and/or
  `SOCK_CLOEXEC`), protocol zero or `IPPROTO_TCP`. All handles are always
  nonblocking and close-on-exec, even when those creation flags are omitted.
- Each socket/epoll handle belongs to its creating worker. Unknown, kernel, and
  other-worker fds fail with `EBADF`; epoll handles are not sockets. There is no
  kernel notification-fd passthrough or cross-worker socket sharing. A real
  `eventfd(EFD_CLOEXEC | EFD_NONBLOCK)` reserves every handle number against
  native-fd collisions. **Never use these descriptors with native I/O, close,
  dup, or native epoll; only use mux wrappers.** The eventfd is a reservation,
  not a notification source. Handle and registration scans are O(n).
- `bind` reserves the port, including ephemeral port allocation. `listen`
  consumes that reservation only on success; closing an unopened socket releases
  it with `tcp_release_port`. Listen requires a positive backlog; changing an
  existing listener's backlog is unsupported.
- Outbound `connect` is supported **only on unbound sockets**. Connecting a bound
  socket fails with `EOPNOTSUPP`, leaving its reservation unchanged. The adapter
  never passes a bind token to dial: upstream dial's late-failure token ownership
  is ambiguous. Nonblocking dial returns `EINPROGRESS`; writable/error readiness
  and `SO_ERROR` report completion. Repeated connect returns `EALREADY` while
  pending and `EISCONN` once connected.
- `accept`, read/write and vectored I/O, recv/send, recvfrom/sendto and
  recvmsg/sendmsg work on owner-worker connections. Accepted sockets are also
  nonblocking/CLOEXEC. Address arguments use `sockaddr_in`; input lengths must
  equal its size, output addresses honor truncation and report full size.
  `recvfrom`/`recvmsg` can report the peer. `sendto`/`sendmsg` require no destination
  address on the already connected stream. Ancillary data is unsupported.
- Receive flags: zero, `MSG_DONTWAIT`, `MSG_PEEK`. Send flags: zero,
  `MSG_DONTWAIT`, `MSG_NOSIGNAL` (Caladan does not generate SIGPIPE). Other flags,
  including `MSG_WAITALL`, `MSG_MORE`, OOB and error queues, fail with
  `EOPNOTSUPP`. Vector counts and total lengths are validated. Connection
  shutdown supports `SHUT_RD`, `SHUT_WR`, `SHUT_RDWR`, propagating runtime errors
  (including `EAGAIN`). Listener shutdown is unsupported.
- Gettable `SOL_SOCKET` options: `SO_ERROR`, `SO_TYPE`, `SO_DOMAIN`, `SO_PROTOCOL`,
  `SO_ACCEPTCONN`, `SO_REUSEPORT`. The only settable option is `SO_REUSEPORT`,
  before bind/listen/connect; this controls the actual port reservation.
  All other options (including `SO_REUSEADDR`, `TCP_NODELAY`, buffer sizing,
  linger and timestamps) fail with `ENOPROTOOPT`. Option values are `int`.
- `SO_ERROR` exposes the actual `tcp_get_status` result as a positive errno:
  **`EINPROGRESS` while pending**, zero when ready, or the runtime's connection
  error (including `EPIPE` after transmit closure). It is a status snapshot,
  **not a read-and-clear POSIX error latch**. `mux_socket_process_error` returns
  that status as zero or `-1`/`mux_errno()`; it does not read timestamp/error queues.
- `fcntl`: `F_GETFL` reports `O_RDWR | O_NONBLOCK`, `F_GETFD` reports `FD_CLOEXEC`.
  `F_SETFL` accepts only `O_NONBLOCK` with optional `O_RDWR`; `F_SETFD` accepts
  only `FD_CLOEXEC`. Blocking mode, clearing CLOEXEC, dup and other commands are
  unsupported. CPU-index helpers report the logical index (`mux_getcpu_index`) or current
  physical CPU (`mux_getcpu`); remote getsockname supports only the same index. Port affinity is unsupported.
- Level-triggered epoll supports `ADD`, `MOD`, `DEL` and `IN`, `OUT`, `RDHUP`,
  `ERR`, `HUP`. Errors/hangups are reported regardless of interest. `EPOLLET`,
  `EPOLLONESHOT`, exclusive/wakeup flags, nested epoll and other event bits are
  unsupported. Ready registrations rotate fairly when `maxevents` truncates
  output. Callbacks are installed when TCP objects are created, not at epoll
  ADD; callbacks update a lock-free atomic mask and trigger the native waiter,
  including when invoked on another kthread. They take no application mutex,
  and no TCP call runs under the waiter lock.
- Close removes callbacks under the TCP lock (joining in-flight callbacks), then
  calls native `tcp_close`/`tcp_qclose`. It removes all epoll references before
  freeing bookkeeping. No deferred external-close queue is used.
- `SO_REUSEPORT` uses native per-worker listen tokens. Caladan transport lookup
  distributes matching listeners by ingress kthread, not logical worker index;
  the adapter adds no fabricated reuse/load-balancing semantics.

Unsupported operations return a clear errno, not fabricated success. Completion
APIs are not part of this backend.

### Build and focused checks

From the repository root, with the parent flake wiring present:

```sh
# path: includes untracked imported sources without staging them.
nix build --no-link --print-out-paths "path:$PWD#frameworks.socket-mux.caladan"
frameworks/socket-mux/tests/run-caladan-contract.sh
```

The contract check uses real public headers and runtime `poll.c`, with a small
scheduler/timer seam and TCP stubs; no hardware is required. It runs with ASan by
default (`TEST_CFLAGS`, `CC`, `CALADAN_SOURCE` may override). It checks wrapper
validation, ownership across task switching and modeled migration, callback
readiness, repeat triggers, lost-wake boundaries, timeouts, cleanup and fairness.
Fault injection checks that allocation/eventfd/close/getcpu failures capture
libc errno before preemption and retain the original error across cleanup.
The modeled contract alone does not prove real scheduling or timer races.
A separate hardware-free integration check uses the actual scheduler, timers,
and signal-driven migration with the runtime's mock IOKernel/KSCHED fixture:

```sh
frameworks/socket-mux/tests/run-caladan-native.sh /path/to/caladan-cmake-build
```

Build the runtime's native `runtime` target first. This check runs 64 logical
workers on two kthreads, checks error isolation through repeated yield/timeout
cycles, and forces migration while retaining a socket, index, and saved error.
Neither check validates live packet I/O, hardware timing, or IAS allocation.

An installed-package consumer and live green-worker probe build separately:

```sh
# Caladan and DPDK/NUMA development dependencies must also be discoverable.
cmake -S frameworks/socket-mux/tests -B /tmp/mux-caladan-checks \
  -DCMAKE_PREFIX_PATH="$SOCKET_MUX_PREFIX" -DCMAKE_BUILD_TYPE=Debug
cmake --build /tmp/mux-caladan-checks
ctest --test-dir /tmp/mux-caladan-checks --output-on-failure
```

CTest runs only the no-hardware link/ABI smoke check. **It never runs the live
probe.** After an operator supplies a configured host, matching IOKernel and
runtime config, they may manually run:

```sh
/tmp/mux-caladan-checks/caladan_echo /path/to/caladan.config 2 9000
```

Main bootstraps native runtime and spawns the requested logical green workers,
independent of the config's kthread count. Workers serve ports 9000 and 9001 and
park while idle. Each handles one connection at a time, including partial writes;
this is a probe limitation, not the adapter's connection model. Connect clients
to both ports on the configured runtime IP. The process lives until terminated;
the probe performs no host setup and is not a benchmark.
