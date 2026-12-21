# StackBench

StackBench is a benchmarking suite for evaluating high-performance network stacks. It provides a collection of benchmarks and several kernel-bypass network stacks baselines to facilitate performance comparisons and optimizations.

## Architecture

```
┌───────────────────────────────────────────────────────────┐
│                        Benchmarks                         │
└─────────────────────────────┬─────────────────────────────┘
                              │
                              ▼
┌───────────────────────────────────────────────────────────┐
│                        Socket-Mux                         │
│           (Unified socket API abstraction layer)          │
└─────┬─────────────┬─────────────┬─────────────┬───────────┘
      │             │             │             │
      ▼             ▼             ▼             ▼
┌───────────┐ ┌───────────┐ ┌───────────┐ ┌───────────┐
│   Linux   │ │    IX     │ │   mTCP    │ │    TAS    │
└─────┬─────┘ └─────┬─────┘ └─────┬─────┘ └─────┬─────┘
      │             │             │             │
      │             └─────────────┼─────────────┘
      │                           │
      │                           ▼
      │           ┌───────────────────────────────┐
      │           │             DPDK              │
      │           │    (Userspace NIC drivers)    │
      │           └───────────────┬───────────────┘
      │                           │
      ▼                           ▼
┌───────────────────────────────────────────────────────────┐
│                           NIC                             │
└───────────────────────────────────────────────────────────┘
```

## Contents

### Benchmark Suites

| Benchmark | Description                                                       | Linux | IX | mTCP | TAS |
|-----------|-------------------------------------------------------------------|-------|----|------|-----|
| Masstree  | A high-performance in-memory key-value store                      | ✓     | ✓  | ✓    | ✓   |
| Redis     | The most popular in-memory NoSQL database                         | ✓     |    |      |     |
| Iperf     | A popular bulk data transfer network performance measurement tool | ✓     | ✓  | ✓    | ✓   |

### H2O and SPDK

H2O and the SPDK NVMe-oF target/client live in `benchmarks/h2o` and
`benchmarks/spdk`. Both use this monorepo's socket-mux and evalsync; SPDK also
uses the shared DPDK build. SPDK's sources are vendored in full in
`benchmarks/spdk`, with their upstream base recorded in `upstream.json`.

```sh
nix build .#benchmarks.h2o.default
nix build .#benchmarks.spdk.default
```

The original repositories, including their branch history, are archived at
[rhea-io/h2o](https://github.com/rhea-io/h2o) and
[rhea-io/spdk-userspace](https://github.com/rhea-io/spdk-userspace).

### Network Stacks

| Network Stack | Description                                        |
|---------------|----------------------------------------------------|
| Linux         |                                                    |
| IX            | A unikernel-inspired kernel-bypass network stack   |
| mTCP          | An exokernel-inspired kernel-bypass network stack  |
| TAS           | A microkernel-inspired kernel-bypass network stack |
| Caladan       | Experimental native green-worker TCP backend; see [runtime](stacks/caladan/README.md) and [socket-mux](frameworks/socket-mux/README.md) |

Caladan packages are exposed as `stacks.caladan.default` and
`frameworks.socket-mux.caladan`. Application workers run as migratable green
threads under Caladan's native runtime and IAS IOKernel, rather than being pinned
one per core. A compatible KSCHED module is required for live operation;
live NIC/TCP and dynamic core-allocation validation remain pending.
`benchmarks.masstree.caladan` is the first experimental application port, retaining
one green task per logical TCP worker and its existing multiplexed event loop.
See [Masstree's Caladan usage and restrictions](benchmarks/masstree/README.md).
