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

### Network Stacks

| Network Stack | Description                                        |
|---------------|----------------------------------------------------|
| Linux         |                                                    |
| IX            | A unikernel-inspired kernel-bypass network stack   |
| mTCP          | An exokernel-inspired kernel-bypass network stack  |
| TAS           | A microkernel-inspired kernel-bypass network stack |
