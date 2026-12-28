# Our changes to h2o

We use [h2o at b165770](upstream.json). Both builds serve static files with the authors' HTTP server. The [stock build](stock.nix) runs the authors' event loops on Linux sockets.

## Fixes

### F1 · Resolve a listener's address even when Linux has no such address
- **Problem** — With only a loopback IPv4 address in Linux, `AI_ADDRCONFIG` could hide the IPv4 address that a userspace stack was to serve.
- **Change** — Omit that flag when resolving the configured listener in socket-mux builds.
- **Commit** — [67b75a1](https://github.com/rhea-io/stackbench/commit/67b75a1a4e3662e258792515147a6080194cd52b)

### F2 · Finish shutdown before exiting
- **Change** — Wait for workers to finish and let the controller clean up before exiting. This preserves the exit status and avoids races during thread cleanup.
- **Test** — The [shutdown test](tests/controller-exit.py) checks that workers finish before the final statistics write and that the controller removes the PID file.
- **Commits** — [79ef630](https://github.com/rhea-io/stackbench/commit/79ef630209dde6429c1aa205e165154ce6e40e78), [032f376](https://github.com/rhea-io/stackbench/commit/032f3769c3fb9fee9c2ad0f3a3759dcec294f191)

## Integration

### I1 · Give each worker its own listener
- **Reason** — A stack can move a worker between threads. Its HTTP state must move with it.
- **Change** — Workers use socket-mux for network sockets. Signals stay with the controller. A worker detaches outstanding DNS lookups before destroying its notification queue, so a late answer cannot reach a freed queue.
- **Commits** — [2239ec7](https://github.com/rhea-io/stackbench/commit/2239ec7b147c19705cafc8a3281e40aa3ad89cbf), [624f35b](https://github.com/rhea-io/stackbench/commit/624f35bc00639a77f62e7c05d7fdd96e620c0727), [3aacf44](https://github.com/rhea-io/stackbench/commit/3aacf44ed78ccf2507726bcf0b5676f34dbf5f56)

### I2 · Read static files into memory
- **Change** — For a plain HTTP/1.1 GET on Linux, stock sends the headers and uses `sendfile` for the body. Our [file handler](lib/handler/file.c) uses `pread` and sends the bytes with the headers, even for the 64-byte `/small` file. Our Linux build links jemalloc. Stock uses libc's allocator.
- **Reason** — Both choices were present at import. The original reasons are unknown.
- **Test** — The [loopback test](../../tests/benchmarks/h2o/test_loopback.py) checks the status and every body byte on both builds, on reused and single-request connections.
- **Commits** — [1cfc027](https://github.com/rhea-io/stackbench/commit/1cfc0274a71b3a2f161a9cb91f8e76f8c3da98dc), [0bcc3aa](https://github.com/rhea-io/stackbench/commit/0bcc3aa08d28bc58c2c01b8550558fbf4f7a5626), [98e53e3](https://github.com/rhea-io/stackbench/commit/98e53e3285682b8e7dca00ed44ba99db3076e806)

## Improvements

### P1 · Show how connections are divided among workers
- **Change** — Each worker counts its accepts. When requested, a separate thread writes the counts during service and once more after the workers finish.
- **Commit** — [87f2925](https://github.com/rhea-io/stackbench/commit/87f29257c00aaa13e84459a94f1cf653a8cf248c)
