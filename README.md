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
uses the shared DPDK build. The pinned upstream SPDK library is fetched at build
time, with the benchmark's patches maintained here.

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
