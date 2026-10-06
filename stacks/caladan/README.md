# Caladan in Stackbench

Imported from <https://github.com/shenango/caladan> at
`bdb4ddebc2198cd95991079ed20e44a5f210d6d3` (Apache-2.0; see `LICENSE`).
This package uses the native user-level runtime and upstream IAS scheduler with
Stackbench's shared DPDK 24.11 datapath. Local changes provide Nix/CMake packaging,
feature guards, shared-DPDK compatibility and TCP correctness fixes.

## Build and consume

From the Stackbench repository root (`path:` includes untracked files):

```sh
nix build "path:$PWD#stacks.caladan.default" -L --out-link /tmp/caladan-result
nix develop "path:$PWD#stacks.caladan.default" -c sh stacks/caladan/cmake/verify-installed.sh /tmp/caladan-result
```

The package installs `bin/iokerneld`, `lib{runtime,net,base}.a`, headers under
`include/caladan`, the required `lib/caladan/base.ld` linker script, native test
binaries under `libexec/caladan/tests`, and KSCHED sources under
`share/caladan/ksched`. CMake consumers use `find_package(Caladan CONFIG REQUIRED)`
and `target_link_libraries(app PRIVATE Caladan::runtime)`; pkg-config consumers
use `pkg-config --cflags --libs caladan`. Both propagate NUMA, pthread, CPU flags
and the linker script. Set `CMAKE_PREFIX_PATH` or `PKG_CONFIG_PATH` to the install.
C applications do not require the optional upstream C++ runtime bindings.

Requires x86-64 Linux and CPU support for the emitted instructions (including
FSGSBASE/XSAVEC). UINTR is disabled by default (`uintr = true` enables the optional
experimental instructions). DirectPath, SPDK/storage and hardware timestamps are
explicitly excluded. Native DPDK networking is supported; disabling DirectPath
does not disable the native scheduler or datapath. This build configuration is
not a reproduction of every configuration or result in the original paper.

IAS is required and is the IOKernel default, just as upstream. By default,
`pmu = false` (CMake `CONFIG_PMU=OFF`) disables only IAS memory-bandwidth
measurement and control: queue-based core allocation, HT interference management,
timesharing, KSCHED and the runtime scheduler remain intact. This build excludes
`ias_bw.c`, does not fetch/build/link PCM or link its C++ dependency, defaults to
`nobw`, and rejects `bwlimit`. There are no fake measurements or `simple` fallback.
The upstream `simple` testing and experimental `numa` policies remain explicit
CLI choices. Native tests are built, not automatically run by Nix.

To opt into the original IAS bandwidth controller:

```sh
nix build --impure --expr "(builtins.getFlake \"path:$PWD\").legacyPackages.x86_64-linux.stacks.caladan.make { pmu = true; }" -L --out-link /tmp/caladan-pmu-result
```

Only this configuration fetches `opcm/pcm` at the upstream `deps/pcm` gitlink
`5cb70ffdb6ef6bb5e614a916812526a8104e377a`, applies the unchanged upstream
`build/patches/pcm/0001-PCM-for-Caladan.patch`, and builds `PCM_STATIC`.
It links that archive and `libstdc++`. A standalone CMake PMU build requires
`-DCONFIG_PMU=ON -DPCM_LIBRARY=/path/to/libpcm.a` with the same patched archive;
missing PCM fails configuration. The upstream Makefile behavior is unchanged.

## Native application model

Call `runtime_init(config_path, main_handler, arg)` from the application entry
point. Within the runtime, create application workers with
`thread_spawn(worker_handler, arg)` and use native Caladan TCP and synchronization
APIs. These workers are Caladan user-level threads, not application-owned
pthreads: leave them unpinned and migratable so the runtime can schedule them
across its kernel threads. There is no external attach/poll API or fixed policy.

Application worker count is independent of the runtime's configurable CPU
budget. `runtime_kthreads` sets the maximum kernel-thread count;
`runtime_guaranteed_kthreads` sets the guaranteed allocation and
`runtime_spinning_kthreads` controls spinning. Choose these within the upstream
configuration constraints rather than making all three equal to the number of
application workers. IAS dynamically allocates cores and manages interference;
workers may outnumber the currently allocated cores.

On an already prepared host, start `iokerneld ias [core_list]` (or omit the policy
for IAS defaults), then launch the application with its runtime configuration.
The `noht` option is available for non-SMT hosts. See upstream `sample.config`
and `tests/test_runtime_threads.c` for configuration and native API usage.

## Host preparation (operator-managed)

Building userspace does not build/load KSCHED or configure a NIC. A live run needs
matching kernel build sources/configuration, a compatible KSCHED module and
accessible `/dev/ksched`, suitable hugepages/shared memory, reserved cores, and
a supported DPDK NIC/driver. Opt-in IAS/PCM additionally needs compatible performance
counters and the necessary MSR/PCI access. Check CPU topology, NUMA placement,
permissions and application IP configuration on an isolated test host first.

KSCHED defaults to the read-only load-time parameter `enable_pmu=0`, disabling
PMU setup and sampling. For the PMU-enabled userspace build, the operator must
load KSCHED with `enable_pmu=1`. Matching userspace/module settings are the
operator's responsibility; there is no new capability negotiation or ioctl/API
change. Disabled KSCHED sampling requests remain unacknowledged, not answered
with fake zero measurements. This does not prohibit unrelated MSR accesses,
such as those used by optional UINTR.

To build only the module, copy the installed sources out of the read-only store:

```sh
cp -R /tmp/caladan-result/share/caladan/ksched /tmp/caladan-ksched
chmod -R u+w /tmp/caladan-ksched
cd /tmp/caladan-ksched
make KDIR=/lib/modules/"$(uname -r)"/build
```

`KDIR` must point to the prepared build tree for the **running kernel**, including
its generated headers/config and, when required, `Module.symvers`; a generic
headers-only tree or unrelated nixpkgs kernel is not sufficient. On NixOS obtain
the matching kernel development/build tree from the host configuration. Module
API compatibility must be checked against that kernel. No module installation,
loading, setup script, sysctl modification, or hardware rebinding is performed
by these instructions or the package.

## Verification limits

`cmake/verify-installed.sh` builds and runs tiny consumers through both installed
exports, forcing linkage of `runtime_init` and `thread_spawn` without initializing
the runtime or touching hardware. The hardware-free native runtime/TCP regression
uses simulated kernel/syscall boundaries and intercepted IP handoff:

```sh
nix develop "path:$PWD#stacks.caladan.default" -c sh stacks/caladan/tests/unit/run_native.sh /tmp/caladan-result/lib
```

The PMU CLI check intercepts `getuid` without acquiring privileges and terminates
at `uname`, before subsystem initialization:

```sh
nix develop "path:$PWD#stacks.caladan.default" -c sh stacks/caladan/tests/unit/run_pmu_cli.sh /tmp/caladan-result/bin/iokerneld /tmp/caladan-pmu-result/bin/iokerneld
```

The second (PMU-enabled) binary is optional. Installed upstream runtime tests require a prepared host; build success and
simulated regression success are not live scheduling or networking tests.

No native NIC traffic, IAS hardware-counter operation, throughput, latency or
live KSCHED behavior has been verified here. Hardware-free regression checks
cannot establish those properties.
