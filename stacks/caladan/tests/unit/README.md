# Native runtime regression (no hardware)

Build the Caladan `runtime` target, then run:

```sh
./tests/unit/run_native.sh /path/to/caladan-cmake-build
```

The runner links the freshly built `libruntime.a`, `libnet.a`, and `libbase.a`.
It needs the normal x86-64 runtime CPU features, a C compiler, libnuma and
`timeout`; it needs no root privileges, NIC, reserved hugepages or KSCHED module.

Coverage:

- Real `runtime_init`, scheduler assembly, signal cede, work stealing and
  green-thread migration. A simulated KSCHED grant is withheld until the
  other real scheduler steals and resumes the ceded thread (no timing guess).
- 64 logical tasks on two kthreads; yields, actual timer-driven parking,
  repeated wakes through one persistent poll trigger, event coalescing and
  disarming; green-thread-specific data survives scheduling.
- Real TCP segmentation and poll readiness on synthetic connections:
  CLOSE_WAIT, exclusive writers, full windows, shutdown and pre-establishment
  snapshots, accepted-prefix flushing for partial windows/trailing empty iovs,
  allocation-limited short writes with exact byte checks and retry, and native
  abort/close parking behind an active writer.

This is **not a live-network or real IOKernel/KSCHED policy test**. TCP fixtures
intercept the IP handoff and inject allocation failures; no peer handshake,
packet reception, NIC DMA or IAS allocation is claimed.

## Reuse with an application adapter

Link `native_syscalls.c` alongside the application and the three runtime
libraries, using the normal `base/base.ld` linker script and these wrappers:

```
-Wl,--wrap=mem_map_shm_rdonly -Wl,--wrap=connect -Wl,--wrap=open
-Wl,--wrap=ioctl -Wl,--wrap=syscall_ioctl -Wl,--wrap=memfd_create
```

Use a runtime config with two kthreads, two guaranteed kthreads and two
spinning kthreads (see `run_native.sh`). The fixture replaces only shared
IOKernel mappings, registration and KSCHED device calls, and removes explicit
hugepage backing from memfd creation. The registration server is a test-only
pthread. Runtime initialization, scheduling, allocation, timers and TCP code
are unmodified. `native_tcp.c` is optional and separately requires the
`net_tx_alloc_mbuf` and `net_tx_ip` linker wrappers.
