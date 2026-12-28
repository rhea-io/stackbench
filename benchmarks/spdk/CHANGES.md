# Our changes to SPDK

We use [SPDK v23.05](upstream.json). **Our Linux target runs `nvmf_tgt_userspace` with `utcp`.** The [stock build](stock.nix) runs the authors' `nvmf_tgt` with `posix`.

## Fixes

### F1 · Build and start both Linux targets with DPDK 25.07
- **Problem** — DPDK moved its logging library and power declarations. SPDK v23.05 also rejected this version at startup.
- **Change** — Both builds link `rte_log`, include `rte_power_cpufreq.h` and use the compatible PCI function table. The stock build carries these fixes in [two patches](patches).
- **Commits** — [4e6c947](https://github.com/rhea-io/stackbench/commit/4e6c947cc38a340f3dd34648bfa40d494c541945), [8fb6af3](https://github.com/rhea-io/stackbench/commit/8fb6af34566194e548a11cd2e7420e206dda3f8e), [4d492ee](https://github.com/rhea-io/stackbench/commit/4d492ee965c2d4fe35b6d189e9af38ccb1bf032f)

## Integration

### I1 · Keep each NVMe/TCP connection on the worker that accepted it
- **Reason** — Some stacks cannot pass a socket between workers. Each poll group now has a listener and keeps the queue pairs it accepts. A request to add a listener waits for setup or rollback to finish.
- **Test** — The [NVMe/TCP tests](tests/runtime_smoke.py) check data read back on each reactor, failed binds and immediate reuse of a released port.
- **Commits** — [af935c3](https://github.com/rhea-io/stackbench/commit/af935c367b602ee255943dcbe26697e401549563), [f51cc1b](https://github.com/rhea-io/stackbench/commit/f51cc1bf65a66c2040924e1444e8233831e7e5f1)

### I2 · Use socket-mux through `utcp`
- **Change** — [utcp](src/userspace_tcp/userspace_tcp.c) rejects zero-copy sends and leaves its receive pipe off by default. [posix](upstream/module/sock/posix/posix.c) enables the pipe to read ahead on small requests. It also tries zero-copy sends on supported plain TCP server sockets outside loopback. The original reasons for our defaults are unknown.
- **Stock test** — Our executable also links `posix`. The [test](../../tests/benchmarks/spdk/guest.py) sets `stock=True` for both the [command and socket configuration](../../launch/spdk_server.py). This selects `nvmf_tgt` without `--owners` and selects `posix`. On loopback both stock reactors served I/O and the client read back the bytes it wrote to the memory disk.
- **Measurement** — Both targets charge a [poll's elapsed ticks](upstream/lib/thread/thread.c) to `busy_tsc` for a positive return and `idle_tsc` for zero. A ready socket can count as busy without transferring bytes. A send completion alone can count as idle. The same useful work can give different busy fractions. Reading `thread_get_stats` before load and after drain avoids polling the server during load, but includes time outside the measurement window.
- **Commits** — [1cfc027](https://github.com/rhea-io/stackbench/commit/1cfc0274a71b3a2f161a9cb91f8e76f8c3da98dc), [3c9009d](https://github.com/rhea-io/stackbench/commit/3c9009de8f1b3a0a472a0959acff32a8a529c337), [6692861](https://github.com/rhea-io/stackbench/commit/66928612799a35632781d10a1a3a24916c8c1713)

## Improvements

### P1 · Give ntcp a chance to receive during long writes
- **Problem** — A long send could leave the receive queue unattended until it overflowed.
- **Change** — On ntcp we stop gathering buffers for a send when their combined size reaches or exceeds 256 KiB. Later buffers stay queued for the next call.
- **Commit** — [d59a628](https://github.com/rhea-io/stackbench/commit/d59a628c8fe914d36e9ecf84b38d1fca548b8bf4)
